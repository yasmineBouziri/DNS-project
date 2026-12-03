#!/usr/bin/env python3
"""Générateur de scénarios DNS instrumentés côté client (Tâche 6).

Exécute de vraies requêtes DNS (classic, dot ou doh) vers le résolveur du lab,
mesure la taille réelle des réponses DNS (wire-format en octets), la latence
client et le ratio de domaines uniques par fenêtre alignée de 15s.

Dépendances : bibliothèque standard Python pour classic/dot ;
python3-httpx et python3-h2 requis pour DoH (HTTP/2 sur Unbound).
"""

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import socket
import ssl
import string
import struct
import time
import urllib.parse
import urllib.request

DEFAULT_TARGET = "10.10.10.20"
DEFAULT_PROM_URL = "http://10.10.30.50:9090"
DEFAULT_OUTPUT = "/home/vagrant/dns-supervision/data/client_scenarios.csv"

QTYPE_MAP = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "DNSKEY": 48,
}


def measure_clock_offset(prom_url: str) -> tuple[float, float]:
    """Mesure l'écart d'horloge (client - Prometheus) via /api/v1/query?query=time()."""
    params = urllib.parse.urlencode({"query": "time()"})
    url = f"{prom_url.rstrip('/')}/api/v1/query?{params}"
    t0 = time.time()
    with urllib.request.urlopen(url, timeout=3.0) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    t1 = time.time()
    if payload.get("status") != "success":
        raise RuntimeError(f"Réponse Prometheus invalide pour time(): {payload}")
    prom_time = float(payload["data"]["result"][0])
    client_mid = (t0 + t1) / 2.0
    offset_s = client_mid - prom_time
    rtt_ms = (t1 - t0) * 1000.0
    return offset_s, rtt_ms


def get_prometheus_scrape_anchor(prom_url: str) -> float | None:
    """Récupère le timestamp réel du dernier scrape Unbound dans Prometheus."""
    if not prom_url:
        return None
    params = urllib.parse.urlencode({"query": "max(timestamp(unbound_queries_total))"})
    url = f"{prom_url.rstrip('/')}/api/v1/query?{params}"
    try:
        with urllib.request.urlopen(url, timeout=3.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        if payload.get("status") != "success":
            return None
        res = payload.get("data", {}).get("result", [])
        if not res:
            return None
        return float(res[0]["value"][1])
    except Exception:
        return None


def build_dns_query(qname: str, qtype: int = 1, dnssec_ok: bool = False, txid: int | None = None) -> bytes:
    """Construit une requête DNS wire-format (RFC 1035) avec OPT EDNS0 si dnssec_ok."""
    if txid is None:
        txid = random.randint(0, 65535)
    flags = 0x0100  # RD=1
    qdcount = 1
    arcount = 1 if dnssec_ok else 0
    header = struct.pack("!HHHHHH", txid, flags, qdcount, 0, 0, arcount)

    labels = [part.encode("ascii") for part in qname.strip(".").split(".") if part]
    question = b"".join(struct.pack("!B", len(lbl)) + lbl for lbl in labels) + b"\x00"
    question += struct.pack("!HH", qtype, 1)  # QCLASS=IN

    if not dnssec_ok:
        return header + question

    # OPT pseudo-RR (type 41): UDP payload 4096, DO bit = 0x8000
    opt_rr = b"\x00" + struct.pack("!HHIH", 41, 4096, 0x00008000, 0)
    return header + question + opt_rr


def parse_dns_response(data: bytes, expected_txid: int | None = None) -> dict:
    """Extrait rcode, flag AD et taille wire-format d'une réponse DNS."""
    if len(data) < 12:
        raise ValueError(f"Réponse DNS trop courte ({len(data)} octets)")
    txid, flags, _, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    if expected_txid is not None and txid != expected_txid:
        raise ValueError(f"TXID inattendu (reçu={txid:#06x}, attendu={expected_txid:#06x})")
    rcode = flags & 0x000F
    ad_flag = bool(flags & 0x0020)
    return {
        "txid": txid,
        "rcode": rcode,
        "ad_flag": ad_flag,
        "ancount": ancount,
        "size_bytes": len(data),
    }


def _build_ssl_context(ca_file: str | None = None) -> ssl.SSLContext:
    if ca_file:
        return ssl.create_default_context(cafile=ca_file)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _recv_exact(sock: socket.socket, nbytes: int) -> bytes:
    chunks = []
    remaining = nbytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise RuntimeError("Connexion DoT fermée prématurément")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class ClassicSession:
    """Session UDP réutilisable pour DNS classique (port 53)."""

    def __init__(self, target: str):
        self.target = target

    def send(self, query: bytes, timeout: float = 3.0) -> bytes:
        return send_classic(self.target, query, timeout=timeout)

    def close(self) -> None:
        return None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class DotSession:
    """Session TLS persistante pour DoT (port 853), évitant un handshake par requête."""

    def __init__(self, target: str, ca_file: str | None = None, tls_hostname: str | None = None):
        self.target = target
        self._ctx = _build_ssl_context(ca_file=ca_file)
        self._server_hostname = tls_hostname or target
        self._sock: ssl.SSLSocket | None = None

    def _connect(self, timeout: float) -> ssl.SSLSocket:
        self.close()
        raw_sock = socket.create_connection((self.target, 853), timeout=timeout)
        try:
            raw_sock.settimeout(timeout)
            self._sock = self._ctx.wrap_socket(raw_sock, server_hostname=self._server_hostname)
            self._sock.settimeout(timeout)
            return self._sock
        except Exception:
            raw_sock.close()
            raise

    def send(self, query: bytes, timeout: float = 3.0) -> bytes:
        framed = struct.pack("!H", len(query)) + query
        last_exc: Exception | None = None
        for attempt in range(2):
            reused = self._sock is not None
            try:
                sock = self._sock or self._connect(timeout)
                sock.settimeout(timeout)
                sock.sendall(framed)
                (resp_len,) = struct.unpack("!H", _recv_exact(sock, 2))
                return _recv_exact(sock, resp_len)
            except (TimeoutError, socket.timeout):
                self.close()
                raise
            except (BrokenPipeError, ConnectionResetError, EOFError, ssl.SSLEOFError, RuntimeError) as exc:
                last_exc = exc
                self.close()
                if not reused or attempt == 1:
                    raise
            except Exception:
                self.close()
                raise
        raise last_exc or RuntimeError("Échec DoT")

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class DohSession:
    """Session HTTP/2 persistante pour DoH (port 443, RFC 8484)."""

    def __init__(self, target: str, ca_file: str | None = None, tls_hostname: str | None = None):
        try:
            import httpx  # type: ignore
            import h2  # type: ignore  # noqa: F401
        except ImportError as exc:
            raise RuntimeError(
                "Le transport DoH (HTTP/2 requis par Unbound) nécessite 'httpx' et 'h2' "
                "(ex. sudo apt-get install -y python3-httpx python3-h2)."
            ) from exc

        self._httpx = httpx
        self._ca_file = ca_file
        self._tls_hostname = tls_hostname
        self.url = f"https://{target}/dns-query"
        self._extensions = {"sni_hostname": tls_hostname} if tls_hostname else None
        self._client = self._new_client()

    def _new_client(self):
        headers = {
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
        }
        if self._tls_hostname:
            headers["Host"] = self._tls_hostname
        return self._httpx.Client(
            http2=True,
            verify=self._ca_file if self._ca_file else False,
            headers=headers,
        )

    def send(self, query: bytes, timeout: float = 3.0) -> bytes:
        for attempt in range(2):
            try:
                kwargs = {"content": query, "timeout": timeout}
                if self._extensions:
                    kwargs["extensions"] = self._extensions
                resp = self._client.post(self.url, **kwargs)
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code} reçu sur DoH /dns-query")
                return resp.content
            except (self._httpx.TimeoutException, RuntimeError):
                raise
            except self._httpx.HTTPError:
                if attempt == 1:
                    raise
                self.close()
                self._client = self._new_client()
        raise RuntimeError("Échec DoH")

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def create_session(
    transport: str,
    target: str,
    ca_file: str | None = None,
    tls_hostname: str | None = None,
):
    if transport == "classic":
        return ClassicSession(target)
    if transport == "dot":
        return DotSession(target, ca_file=ca_file, tls_hostname=tls_hostname)
    if transport == "doh":
        return DohSession(target, ca_file=ca_file, tls_hostname=tls_hostname)
    raise ValueError(f"Transport inconnu : {transport}")


def send_classic(target: str, query: bytes, timeout: float = 3.0) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(query, (target, 53))
        resp, _ = sock.recvfrom(4096)
        return resp


def send_dot(
    target: str,
    query: bytes,
    timeout: float = 3.0,
    ca_file: str | None = None,
    tls_hostname: str | None = None,
) -> bytes:
    with DotSession(target, ca_file=ca_file, tls_hostname=tls_hostname) as session:
        return session.send(query, timeout=timeout)


def send_doh(
    target: str,
    query: bytes,
    timeout: float = 3.0,
    ca_file: str | None = None,
    tls_hostname: str | None = None,
) -> bytes:
    with DohSession(target, ca_file=ca_file, tls_hostname=tls_hostname) as session:
        return session.send(query, timeout=timeout)


SENDERS = {
    "classic": send_classic,
    "dot": send_dot,
    "doh": send_doh,
}


def verify_preconditions(
    target: str,
    transport: str,
    dnssec: int,
    dnssec_mode_verified: bool = False,
    ca_file: str | None = None,
    tls_hostname: str | None = None,
) -> tuple[bool, str]:
    """Vérifie le transport et distingue le mode DNSSEC activé du résultat de validation."""
    txid = random.randint(0, 65535)
    probe = build_dns_query("www.lab.test", dnssec_ok=bool(dnssec), txid=txid)
    try:
        with create_session(transport, target, ca_file=ca_file, tls_hostname=tls_hostname) as session:
            raw = session.send(probe, timeout=3.0)
        parsed = parse_dns_response(raw, expected_txid=txid)
    except Exception as exc:
        return False, f"Transport '{transport}' indisponible sur {target}: {exc}"

    if dnssec == 1:
        if parsed["ad_flag"]:
            return (
                True,
                f"Transport '{transport}' vérifié | mode DNSSEC=1 actif et validation réussie (AD=True, rcode={parsed['rcode']})",
            )
        if parsed["rcode"] == 2 and dnssec_mode_verified:
            return (
                True,
                f"Transport '{transport}' vérifié | mode DNSSEC=1 vérifié malgré échec de validation (SERVFAIL, AD=False)",
            )
        if dnssec_mode_verified:
            return (
                True,
                f"Transport '{transport}' vérifié | mode DNSSEC=1 forcé par vérification externe (AD={parsed['ad_flag']}, rcode={parsed['rcode']})",
            )
        return (
            False,
            f"DNSSEC=1 demandé mais non confirmé sur {target} (rcode={parsed['rcode']}, AD={parsed['ad_flag']}). "
            "Zone lab.test non signée / domain-insecure (Tâche 4 non intégrée), ou passez --dnssec-mode-verified après contrôle de la config Unbound.",
        )

    return True, f"Transport '{transport}' vérifié (size={parsed['size_bytes']}B, rcode={parsed['rcode']}, AD={parsed['ad_flag']})"


def build_domain_pool(unique_count: int, nxdomain_ratio: float) -> list[str]:
    """Construit un pool de domaines réels du lab + domaines inexistants contrôlés."""
    base_valid = ["www.lab.test", "ns1.lab.test", "ns2.lab.test", "mail.lab.test", "lab.test"]
    pool = []
    n_nx = int(round(unique_count * nxdomain_ratio))
    n_ok = max(1, unique_count - n_nx)
    for i in range(n_ok):
        pool.append(base_valid[i % len(base_valid)] if i < len(base_valid) else f"host{i}.lab.test")
    for i in range(n_nx):
        pool.append(f"nonexistent-{i}.lab.test")
    return pool


def resolve_query_domain(base_domain: str, random_subdomain: bool) -> str:
    """Ajoute éventuellement un sous-domaine aléatoire (ex. test tunneling/flood)."""
    if not random_subdomain:
        return base_domain
    label = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    return f"{label}.{base_domain}"


def select_pool_domain(pool: list[str], selection_mode: str, query_index: int) -> str:
    """Sélectionne le domaine de base dans le pool selon le mode configuré."""
    if not pool:
        raise ValueError("Le pool de domaines ne peut pas être vide.")
    if selection_mode == "round-robin":
        return pool[query_index % len(pool)]
    if selection_mode == "random":
        return random.choice(pool)
    raise ValueError(f"Mode de sélection invalide : {selection_mode}")


def main():
    parser = argparse.ArgumentParser(description="Exécution de scénarios DNS instrumentés (Tâche 6)")
    parser.add_argument("--target", default=DEFAULT_TARGET, help="IP du résolveur DNS")
    parser.add_argument("--transport", required=True, choices=["classic", "dot", "doh"], help="Transport DNS")
    parser.add_argument("--dnssec", required=True, type=int, choices=[0, 1], help="Mode DNSSEC attendu (0 ou 1)")
    parser.add_argument("--duration", type=int, default=45, help="Durée totale du scénario en secondes")
    parser.add_argument("--qps", type=float, default=4.0, help="Débit cible approximatif (req/s)")
    parser.add_argument("--step", type=int, default=15, help="Fenêtre d'agrégation en secondes (alignée Prometheus)")
    parser.add_argument("--unique-pool", type=int, default=6, help="Nombre de domaines distincts dans le pool")
    parser.add_argument("--nxdomain-ratio", type=float, default=0.2, help="Part de domaines NXDOMAIN dans le pool")
    parser.add_argument("--qtype", default="A", choices=sorted(QTYPE_MAP), help="Type de requête DNS (défaut: A)")
    parser.add_argument(
        "--selection-mode",
        choices=["random", "round-robin"],
        default="random",
        help="Mode de sélection des domaines dans le pool (défaut: random)",
    )
    parser.add_argument(
        "--random-subdomain",
        action="store_true",
        help="Préfixe un sous-domaine aléatoire à chaque requête",
    )
    parser.add_argument(
        "--ca-file",
        default=None,
        help="Chemin optionnel vers ca.crt pour vérifier le certificat serveur en DoT/DoH",
    )
    parser.add_argument(
        "--tls-hostname",
        default=None,
        help="Nom TLS attendu pour la vérification du certificat en DoT/DoH (défaut: --target)",
    )
    parser.add_argument("--scenario-id", default=None, help="Identifiant de scénario (auto si omis)")
    parser.add_argument(
        "--dnssec-mode-verified",
        action="store_true",
        help="Confirme que DNSSEC est activé sur le résolveur même si la validation échoue (SERVFAIL / scénario dnssec_failure)",
    )
    parser.add_argument(
        "--prom-url",
        default=DEFAULT_PROM_URL,
        help="URL Prometheus pour synchroniser les fenêtres sur la phase réelle de scrape ('' pour désactiver)",
    )
    parser.add_argument(
        "--max-clock-offset",
        type=float,
        default=0.25,
        help="Écart d'horloge maximal toléré (en secondes) entre le client et Prometheus (défaut: 0.25s)",
    )
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Fichier CSV de sortie")
    args = parser.parse_args()

    ok, msg = verify_preconditions(
        args.target,
        args.transport,
        args.dnssec,
        dnssec_mode_verified=args.dnssec_mode_verified,
        ca_file=args.ca_file,
        tls_hostname=args.tls_hostname,
    )
    print(f"[PRECHECK] {msg}")
    if not ok:
        raise SystemExit(2)

    clock_offset_s: float | str = ""
    if args.prom_url:
        try:
            offset_s, rtt_ms = measure_clock_offset(args.prom_url)
            clock_offset_s = round(offset_s, 6)
            print(
                f"[CLOCK] Écart client - Prometheus = {offset_s:+.6f}s (RTT={rtt_ms:.2f}ms, max=±{args.max_clock_offset:.2f}s)"
            )
            if abs(offset_s) > args.max_clock_offset:
                print(
                    f"[CLOCK] REFUS : écart d'horloge ({abs(offset_s):.3f}s) > {args.max_clock_offset:.2f}s. "
                    "Synchronisez les horloges via NTP (timedatectl set-ntp true) avant de lancer le scénario."
                )
                raise SystemExit(3)
        except SystemExit:
            raise
        except Exception as exc:
            print(f"[CLOCK] REFUS : impossible de mesurer l'heure Prometheus ({exc}).")
            raise SystemExit(3)

    scenario_id = args.scenario_id or f"{args.transport}_dnssec{args.dnssec}_{int(time.time())}"
    qtype_code = QTYPE_MAP[args.qtype]
    pool = build_domain_pool(args.unique_pool, args.nxdomain_ratio)

    # Synchroniser les bornes de fenêtres avec la phase réelle de scrape Prometheus si disponible
    anchor = get_prometheus_scrape_anchor(args.prom_url)
    now = time.time()
    if anchor is not None:
        steps_ahead = int((now + 0.5 - anchor) // args.step) + 1
        start_aligned = anchor + max(1, steps_ahead) * args.step
        prom_synced = True
        anchor_str = datetime.fromtimestamp(start_aligned, tz=timezone.utc).strftime("%H:%M:%S.%f")[:-3]
        print(f"Synchronisation Prometheus active : prochaine borne à {anchor_str} UTC")
    else:
        start_aligned = float((int(now) // args.step + 1) * args.step)
        prom_synced = False
        print("Prometheus non interrogé/indisponible : alignement horloge système.")

    wait_s = start_aligned - time.time()
    if wait_s > 0:
        print(f"Attente de la borne de début ({wait_s:.2f}s)...")
        time.sleep(wait_s)

    n_windows = max(1, round(args.duration / args.step))
    interval = 1.0 / max(args.qps, 0.2)
    guard_s = min(0.25, args.step * 0.05)
    records = []
    query_index = 0

    print(f"Exécution scénario {scenario_id} ({n_windows} fenêtres x {args.step}s @ ~{args.qps} req/s, qtype={args.qtype})...")
    with create_session(args.transport, args.target, ca_file=args.ca_file, tls_hostname=args.tls_hostname) as session:
        for win_idx in range(n_windows):
            win_start = start_aligned + win_idx * args.step
            win_end = win_start + args.step
            active_start = win_start + guard_s
            active_end = win_end - guard_s

            wait_active = active_start - time.time()
            if wait_active > 0:
                time.sleep(wait_active)

            while time.time() < active_end:
                t0 = time.perf_counter()
                base_domain = select_pool_domain(pool, args.selection_mode, query_index)
                query_index += 1
                domain = resolve_query_domain(base_domain, args.random_subdomain)
                txid = random.randint(0, 65535)
                query = build_dns_query(domain, qtype=qtype_code, dnssec_ok=bool(args.dnssec), txid=txid)
                try:
                    raw_resp = session.send(query, timeout=min(2.0, max(0.2, active_end - time.time())))
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    parsed = parse_dns_response(raw_resp, expected_txid=txid)
                    records.append(
                        {
                            "win_start": win_start,
                            "win_end": win_end,
                            "domain": domain,
                            "latency_ms": latency_ms,
                            "size_bytes": parsed["size_bytes"],
                            "rcode": parsed["rcode"],
                            "ad_flag": parsed["ad_flag"],
                            "ok": True,
                        }
                    )
                except Exception:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    records.append(
                        {
                            "win_start": win_start,
                            "win_end": win_end,
                            "domain": domain,
                            "latency_ms": latency_ms,
                            "size_bytes": float("nan"),
                            "rcode": -1,
                            "ad_flag": False,
                            "ok": False,
                        }
                    )
                elapsed = time.perf_counter() - t0
                if elapsed < interval and (time.time() + (interval - elapsed)) < active_end:
                    time.sleep(interval - elapsed)
                elif elapsed < interval:
                    break

    if not records:
        raise RuntimeError("Aucune requête exécutée.")

    grouped = defaultdict(list)
    for rec in records:
        grouped[(rec["win_start"], rec["win_end"])].append(rec)

    window_rows = []
    for win_start, win_end in sorted(grouped):
        grp = grouped[(win_start, win_end)]
        total_q = len(grp)
        uniq_q = len({r["domain"] for r in grp})
        valid_sizes = [r["size_bytes"] for r in grp if r["ok"]]
        avg_response_size = round(sum(valid_sizes) / len(valid_sizes), 3) if valid_sizes else ""
        mean_lat = sum(r["latency_ms"] for r in grp) / total_q
        ad_count = sum(1 for r in grp if r["ad_flag"])
        servfail_count = sum(1 for r in grp if r["rcode"] == 2)
        if int(args.dnssec) == 0:
            val_state = "not_requested"
        elif ad_count > 0 and servfail_count == 0:
            val_state = "validated"
        elif ad_count > 0 and servfail_count > 0:
            val_state = "partial_validation"
        elif servfail_count > 0:
            val_state = "validation_failed_servfail"
        else:
            val_state = "unverified_no_ad"

        win_seconds = round(win_end - win_start, 3)
        start_iso = datetime.fromtimestamp(win_start, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "+00:00"
        end_iso = datetime.fromtimestamp(win_end, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] + "+00:00"

        window_rows.append(
            {
                "timestamp": end_iso,
                "window_start": start_iso,
                "window_end": end_iso,
                "window_seconds": win_seconds,
                "prom_synced": prom_synced,
                "clock_offset_s": clock_offset_s,
                "scenario_id": scenario_id,
                "transport": args.transport,
                "dnssec": int(args.dnssec),
                "dnssec_ad_count": int(ad_count),
                "dnssec_ad_ratio": round(ad_count / total_q, 6),
                "dnssec_validation_state": val_state,
                "total_queries": int(total_q),
                "unique_domains": int(uniq_q),
                "unique_domain_ratio": round(uniq_q / total_q, 6),
                "avg_response_size": avg_response_size,
                "client_avg_latency_ms": round(mean_lat, 3),
                "client_query_rate": round(total_q / win_seconds, 4),
                "client_noerror_count": sum(1 for r in grp if r["rcode"] == 0),
                "client_nxdomain_count": sum(1 for r in grp if r["rcode"] == 3),
                "client_servfail_count": servfail_count,
                "client_error_count": sum(1 for r in grp if not r["ok"]),
            }
        )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(window_rows[0].keys())
    existing = {}
    if out_path.exists():
        with out_path.open("r", newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for col in (reader.fieldnames or []):
                if col not in fieldnames:
                    fieldnames.append(col)
            for row in reader:
                existing[(row["timestamp"], row["scenario_id"])] = row
    for row in window_rows:
        existing[(row["timestamp"], row["scenario_id"])] = row

    merged_rows = [existing[k] for k in sorted(existing)]
    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(merged_rows)

    print(f"Scénario terminé : {len(window_rows)} fenêtres enregistrées dans {out_path}")
    print(json.dumps(window_rows[0], indent=2))


if __name__ == "__main__":
    main()
