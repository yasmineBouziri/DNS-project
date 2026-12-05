"""lab_modules_service.py

Domain service layer for:
- Infrastructure network checks, BIND9 (primary/secondary) replication & SOA, and Unbound control
- DNSSEC validation inspection, dig +dnssec/+cd testing, and confirmed tamper/restore drills
- DoT / DoH live testing (via kdig on client VM), public certificate metadata, and historical vs live comparisons

Reuses ``vm_service`` and ``dns_resolver`` without duplicating SSH logic.
Never exposes private keys or executes arbitrary shell input.
"""

import csv
import math
import re
import shlex
import statistics
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dns_resolver import SUPPORTED_RDTYPES, is_valid_domain
from ui_service import check_vagrant_statuses
from vm_service import vm_service

BASE_DIR = Path(__file__).resolve().parent.parent

# Strict allowlists for service control
_CONTROL_TARGETS: Dict[str, tuple[str, str]] = {
    "primary": ("primary", "named"),
    "secondary": ("secondary", "named"),
    "resolver": ("resolver", "unbound"),
}
_CONTROL_ACTIONS = frozenset({"status", "reload", "restart", "flush_cache"})
_ALLOWED_PROTOCOLS = ("classic", "dot", "doh")
_DOT_DOH_CA_VM = "/vagrant/dot-doh-certificats/pki/ca.crt"
_DOT_DOH_HOSTNAME = "resolver.lab.test"

# Live DoT/DoH test & benchmark session store (explicitly separate from historical CSVs)
_LIVE_DOT_DOH_LOCK = threading.Lock()
_LIVE_DOT_DOH_TESTS: List[Dict[str, Any]] = []
_LIVE_DOT_DOH_BENCHMARKS: List[Dict[str, Any]] = []


# ===================================================================
# Infrastructure, BIND9 & Unbound
# ===================================================================

def parse_soa_record(raw_soa: str) -> Optional[Dict[str, Any]]:
    """Parse ``dig ... lab.test SOA +short`` output."""
    text = (raw_soa or "").strip()
    if not text:
        return None
    parts = text.splitlines()[0].split()
    if len(parts) < 7:
        return None
    try:
        return {
            "mname": parts[0],
            "rname": parts[1],
            "serial": int(parts[2]),
            "refresh": int(parts[3]),
            "retry": int(parts[4]),
            "expire": int(parts[5]),
            "minimum": int(parts[6]),
            "raw": text.splitlines()[0],
        }
    except ValueError:
        return {"raw": text.splitlines()[0]}


def get_bind9_status() -> Dict[str, Any]:
    """Inspect real BIND9 primary/secondary service status, config, resolution & SOA replication."""
    servers: Dict[str, Dict[str, Any]] = {}
    for role, ip in (("primary", "10.10.20.30"), ("secondary", "10.10.20.31")):
        entry: Dict[str, Any] = {
            "vm": role,
            "ip": ip,
            "active": False,
            "state": "unavailable",
            "soa": None,
            "www_a": None,
            "config_ok": None,
            "error": None,
        }
        try:
            rc, out, err = vm_service.run_allow_nonzero(role, "systemctl is-active named", timeout=15)
            state = out.splitlines()[-1].strip() if out else (err or "unknown")
            entry["state"] = state
            entry["active"] = (rc == 0 and state == "active")

            rc_soa, out_soa, _ = vm_service.run_allow_nonzero(
                role, "dig @127.0.0.1 lab.test SOA +short", timeout=15
            )
            if rc_soa == 0 and out_soa:
                entry["soa"] = parse_soa_record(out_soa)

            rc_a, out_a, _ = vm_service.run_allow_nonzero(
                role, "dig @127.0.0.1 www.lab.test A +short", timeout=15
            )
            if rc_a == 0 and out_a:
                entry["www_a"] = [ln.strip() for ln in out_a.splitlines() if ln.strip()]

            if role == "primary":
                rc_cfg, out_cfg, err_cfg = vm_service.run_allow_nonzero(
                    role, "sudo named-checkconf && echo CONFIG_OK", timeout=15
                )
                entry["config_ok"] = (rc_cfg == 0 and "CONFIG_OK" in out_cfg)
                if not entry["config_ok"] and err_cfg:
                    entry["config_error"] = err_cfg
        except RuntimeError as exc:
            entry["error"] = str(exc)
        servers[role] = entry

    p_serial = (servers["primary"].get("soa") or {}).get("serial")
    s_serial = (servers["secondary"].get("soa") or {}).get("serial")
    both_active = servers["primary"]["active"] and servers["secondary"]["active"]
    in_sync = bool(both_active and p_serial is not None and p_serial == s_serial)

    return {
        "checked_at": datetime.now().isoformat(),
        "servers": servers,
        "replication": {
            "primary_serial": p_serial,
            "secondary_serial": s_serial,
            "in_sync": in_sync,
            "status": (
                "Synchronisée"
                if in_sync
                else ("Désynchronisée" if (p_serial is not None and s_serial is not None) else "Indisponible")
            ),
        },
    }


def get_unbound_details() -> Dict[str, Any]:
    """Inspect real Unbound service, listening sockets (53, 853, 443) and status."""
    result: Dict[str, Any] = {
        "checked_at": datetime.now().isoformat(),
        "vm": "resolver",
        "ip": "10.10.10.20",
        "active": False,
        "state": "unavailable",
        "ports": {"53": False, "853": False, "443": False},
        "control_status": "",
        "error": None,
    }
    try:
        rc, out, err = vm_service.run_allow_nonzero("resolver", "systemctl is-active unbound", timeout=15)
        state = out.splitlines()[-1].strip() if out else (err or "unknown")
        result["state"] = state
        result["active"] = (rc == 0 and state == "active")

        _, ss_out, _ = vm_service.run_allow_nonzero(
            "resolver", "sudo ss -tlun | grep -E ':(53|853|443) ' || true", timeout=15
        )
        for port in ("53", "853", "443"):
            result["ports"][port] = bool(re.search(rf":{port}\b", ss_out))

        rc_ctl, out_ctl, _ = vm_service.run_allow_nonzero(
            "resolver", "sudo unbound-control status", timeout=15
        )
        if rc_ctl == 0:
            result["control_status"] = out_ctl
    except RuntimeError as exc:
        result["error"] = str(exc)
    return result


def control_dns_service(target: str, action: str) -> Dict[str, Any]:
    """Safely control BIND9 (primary/secondary) or Unbound (resolver) via allowlist."""
    if target not in _CONTROL_TARGETS:
        raise ValueError(f"Cible non autorisée : {target!r}")
    if action not in _CONTROL_ACTIONS:
        raise ValueError(f"Action non autorisée : {action!r}")

    vm, unit = _CONTROL_TARGETS[target]
    if action == "flush_cache":
        if target != "resolver":
            raise ValueError("Le vidage du cache DNS n'est supporté que sur le résolveur Unbound.")
        cmd = "sudo unbound-control flush_zone lab.test && sudo unbound-control flush_bogus"
    elif action == "status":
        cmd = f"systemctl is-active {unit}"
    else:
        cmd = f"sudo systemctl {action} {unit} && systemctl is-active {unit}"

    rc, out, err = vm_service.run_allow_nonzero(vm, cmd, timeout=25)
    _, active_out, _ = vm_service.run_allow_nonzero(vm, f"systemctl is-active {unit}", timeout=15)
    state = active_out.splitlines()[-1].strip() if active_out else "unknown"
    return {
        "ok": rc == 0 and (action != "status" or state == "active"),
        "target": target,
        "vm": vm,
        "unit": unit,
        "action": action,
        "active": state == "active",
        "state": state,
        "output": out or err,
        "checked_at": datetime.now().isoformat(),
    }


def verify_network_zones() -> Dict[str, Any]:
    """Verify real inter-zone routing and TTL behavior (mirrors all 11 checks of scripts/test-network.sh)."""
    if hasattr(vm_service, "prefetch_ssh_configs"):
        vm_service.prefetch_ssh_configs(["client", "primary", "secondary", "resolver", "supervision", "router"])
    checks = [
        ("client", "10.10.10.1", 64, "client → router (zone-clients)"),
        ("client", "10.10.10.20", 64, "client → resolver (zone-clients)"),
        ("primary", "10.10.20.1", 64, "primary → router (zone-dns)"),
        ("secondary", "10.10.20.30", 64, "secondary → primary (zone-dns)"),
        ("supervision", "10.10.30.1", 64, "supervision → router (zone-supervision)"),
        ("client", "10.10.20.30", 63, "client → primary (inter-zone via router)"),
        ("client", "10.10.30.50", 63, "client → supervision (inter-zone via router)"),
        ("resolver", "10.10.20.31", 63, "resolver → secondary (inter-zone via router)"),
        ("primary", "10.10.10.20", 63, "primary → resolver (inter-zone via router)"),
        ("supervision", "10.10.20.30", 63, "supervision → primary (inter-zone via router)"),
        ("supervision", "10.10.10.10", 63, "supervision → client (inter-zone via router)"),
    ]
    results: List[Dict[str, Any]] = []
    passed = 0
    for src_vm, dst_ip, expected_ttl, label in checks:
        item = {
            "source": src_vm,
            "destination": dst_ip,
            "expected_ttl": expected_ttl,
            "label": label,
            "passed": False,
            "observed_ttl": None,
            "error": None,
        }
        try:
            rc, out, err = vm_service.run_allow_nonzero(
                src_vm, f"ping -c 1 -W 2 {shlex.quote(dst_ip)}", timeout=12
            )
            m = re.search(r"ttl=(\d+)", out, re.IGNORECASE)
            if m:
                item["observed_ttl"] = int(m.group(1))
            ok = (rc == 0 and item["observed_ttl"] == expected_ttl and "0% packet loss" in out)
            item["passed"] = ok
            if ok:
                passed += 1
            elif err:
                item["error"] = err
        except RuntimeError as exc:
            item["error"] = str(exc)
        results.append(item)

    ip_forward = None
    try:
        fwd = vm_service.run("router", "cat /proc/sys/net/ipv4/ip_forward", timeout=15).strip()
        ip_forward = (fwd == "1")
    except RuntimeError:
        ip_forward = None

    return {
        "checked_at": datetime.now().isoformat(),
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
        "router_ip_forward": ip_forward,
        "checks": results,
    }


# ===================================================================
# DNSSEC (Task 4)
# ===================================================================

def _read_public_ds_anchor() -> Optional[str]:
    """Read only the public DS record (never private keys)."""
    local_ds = BASE_DIR / "dnssec" / "generated" / "lab.test.ds"
    if local_ds.is_file():
        return local_ds.read_text(encoding="utf-8", errors="replace").strip()
    return None


def get_dnssec_status() -> Dict[str, Any]:
    """Inspect real DNSSEC state across primary, secondary, and resolver."""
    status: Dict[str, Any] = {
        "checked_at": datetime.now().isoformat(),
        "zone": "lab.test",
        "primary_ok": False,
        "secondary_ok": False,
        "resolver_ok": False,
        "zone_verified": False,
        "tampered": False,
        "dnskeys": [],
        "ds_anchor": _read_public_ds_anchor(),
        "primary_rrsig": [],
        "secondary_rrsig": [],
        "domain_insecure_present": None,
        "errors": [],
    }

    try:
        rc_dk, out_dk, _ = vm_service.run_allow_nonzero(
            "primary", "dig @127.0.0.1 lab.test DNSKEY +short", timeout=15
        )
        if rc_dk == 0 and out_dk:
            for line in out_dk.splitlines():
                ln = line.strip()
                if not ln:
                    continue
                parts = ln.split()
                if len(parts) >= 4:
                    flags = parts[0]
                    role_label = "KSK (257)" if flags == "257" else ("ZSK (256)" if flags == "256" else f"Flag {flags}")
                    status["dnskeys"].append({
                        "flags": flags,
                        "role": role_label,
                        "protocol": parts[1],
                        "algorithm": parts[2],
                        "algorithm_name": "ECDSAP256SHA256" if parts[2] == "13" else f"Algo {parts[2]}",
                        "public_key_preview": parts[3][:36] + "…" if len(parts[3]) > 36 else parts[3],
                    })

        rc_sig, out_sig, _ = vm_service.run_allow_nonzero(
            "primary", "dig @127.0.0.1 www.lab.test A +dnssec +short", timeout=15
        )
        if rc_sig == 0 and out_sig:
            status["primary_rrsig"] = [ln.strip() for ln in out_sig.splitlines() if ln.strip().startswith("A ")]

        rc_ver, out_ver, err_ver = vm_service.run_allow_nonzero(
            "primary",
            "sudo dnssec-verify -q -o lab.test /etc/bind/zones/db.lab.test.signed && echo VERIFY_OK",
            timeout=15,
        )
        status["zone_verified"] = (rc_ver == 0 and "VERIFY_OK" in out_ver)
        if not status["zone_verified"] and err_ver:
            status["errors"].append(f"dnssec-verify: {err_ver}")

        rc_tmp, out_tmp, _ = vm_service.run_allow_nonzero(
            "primary", "test -e /etc/bind/zones/db.lab.test.signed.orig && echo TAMPERED || echo CLEAN", timeout=10
        )
        status["tampered"] = (rc_tmp == 0 and "TAMPERED" in out_tmp)
        status["primary_ok"] = bool(status["dnskeys"] and status["primary_rrsig"])
    except RuntimeError as exc:
        status["errors"].append(f"primary: {exc}")

    try:
        rc_sec, out_sec, _ = vm_service.run_allow_nonzero(
            "secondary", "dig @127.0.0.1 www.lab.test A +dnssec +short", timeout=15
        )
        if rc_sec == 0 and out_sec:
            status["secondary_rrsig"] = [ln.strip() for ln in out_sec.splitlines() if ln.strip().startswith("A ")]
            status["secondary_ok"] = bool(status["secondary_rrsig"])
    except RuntimeError as exc:
        status["errors"].append(f"secondary: {exc}")

    try:
        rc_unb, out_unb, _ = vm_service.run_allow_nonzero("resolver", "systemctl is-active unbound", timeout=15)
        unbound_active = (rc_unb == 0 and out_unb.strip() == "active")
        _, out_ds, _ = vm_service.run_allow_nonzero(
            "resolver", "sudo cat /etc/unbound/lab.test.ds 2>/dev/null || true", timeout=10
        )
        if out_ds.strip() and not status["ds_anchor"]:
            status["ds_anchor"] = out_ds.strip()
        _, out_insec, _ = vm_service.run_allow_nonzero(
            "resolver", "sudo grep -r 'domain-insecure' /etc/unbound/ 2>/dev/null || true", timeout=10
        )
        status["domain_insecure_present"] = bool(out_insec.strip())
        status["resolver_ok"] = bool(unbound_active and status["ds_anchor"] and not status["domain_insecure_present"])
    except RuntimeError as exc:
        status["errors"].append(f"resolver: {exc}")

    return status


def parse_dig_dnssec_output(raw: str, domain: str, rdtype: str, check_disabled: bool) -> Dict[str, Any]:
    """Parse full ``dig +dnssec`` output and distinguish validated / unvalidated / rejected."""
    status_match = re.search(r"status:\s*([A-Z]+)", raw)
    dns_status = status_match.group(1) if status_match else "UNKNOWN"

    flags_match = re.search(r"flags:\s*([^;]+);", raw)
    flags = flags_match.group(1).split() if flags_match else []

    qtime_match = re.search(r";;\s*Query time:\s*(\d+)\s*msec", raw)
    query_ms = float(qtime_match.group(1)) if qtime_match else None

    answers: List[str] = []
    rrsigs: List[str] = []
    nsecs: List[str] = []
    section = None
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith(";; ANSWER SECTION:"):
            section = "answer"
            continue
        if s.startswith(";; AUTHORITY SECTION:"):
            section = "authority"
            continue
        if s.startswith(";; ") or not s:
            if s.startswith(";;"):
                section = None
            continue
        if section == "answer":
            if "\tRRSIG\t" in line or " RRSIG " in line:
                rrsigs.append(s)
            else:
                answers.append(s)
        elif section == "authority":
            if "\tRRSIG\t" in line or " RRSIG " in line:
                rrsigs.append(s)
            elif "\tNSEC" in line or " NSEC" in line:
                nsecs.append(s)

    if dns_status == "SERVFAIL":
        outcome = "rejected"
        outcome_label = "Rejetée par Unbound (SERVFAIL — signature invalide ou absente)"
    elif dns_status in ("NOERROR", "NXDOMAIN") and "ad" in flags and not check_disabled:
        outcome = "validated"
        outcome_label = "Validée cryptographiquement (AD + RRSIG)"
    elif dns_status in ("NOERROR", "NXDOMAIN"):
        outcome = "unvalidated"
        outcome_label = (
            "Non validée (+cd activé — validation contournée)"
            if check_disabled
            else "Réponse reçue sans flag AD (non validée)"
        )
    else:
        outcome = "error"
        outcome_label = f"Échec ({dns_status})"

    return {
        "domain": domain,
        "rdtype": rdtype,
        "check_disabled": check_disabled,
        "dns_status": dns_status,
        "flags": flags,
        "ad_flag": "ad" in flags,
        "cd_flag": "cd" in flags,
        "outcome": outcome,
        "outcome_label": outcome_label,
        "answers": answers,
        "rrsigs": rrsigs,
        "nsecs": nsecs,
        "query_ms": query_ms,
        "raw_output": raw,
        "timestamp": datetime.now().isoformat(),
    }


def run_dnssec_query(domain: str, rdtype: str = "A", check_disabled: bool = False) -> Dict[str, Any]:
    """Run a real ``dig @10.10.10.20 <domain> <rdtype> +dnssec`` query from ``client``."""
    dom = (domain or "").strip()
    rt = (rdtype or "A").strip().upper()
    if not is_valid_domain(dom):
        raise ValueError(f"Nom de domaine invalide : {domain!r}")
    if rt not in SUPPORTED_RDTYPES:
        raise ValueError(f"Type DNS non supporté : {rt!r}")

    cd_flag = " +cd" if check_disabled else ""
    cmd = (
        "(resolvectl flush-caches >/dev/null 2>&1 || true) && "
        f"dig @10.10.10.20 {shlex.quote(dom)} {shlex.quote(rt)} +dnssec{cd_flag}"
    )
    rc, out, err = vm_service.run_allow_nonzero("client", cmd, timeout=20)
    if not out and rc != 0:
        raise RuntimeError(err or f"dig DNSSEC a échoué (code {rc})")
    return parse_dig_dnssec_output(out, dom, rt, check_disabled)


def run_dnssec_tamper(action: str, confirmed: bool = False) -> Dict[str, Any]:
    """Execute existing ``03-tamper-zone.sh`` (break/restore) safely with confirmation."""
    if action not in ("break", "restore"):
        raise ValueError(f"Action DNSSEC non autorisée : {action!r}")
    if action == "break" and not confirmed:
        raise ValueError(
            "Confirmation explicite requise pour falsifier temporairement www.lab.test (break)."
        )

    rc, out, err = vm_service.run_allow_nonzero(
        "primary", f"sudo bash /vagrant/dnssec/scripts/03-tamper-zone.sh {action}", timeout=20
    )
    if rc != 0:
        raise RuntimeError(err or out or f"03-tamper-zone.sh {action} a échoué")

    vm_service.run_allow_nonzero(
        "resolver",
        "sudo unbound-control flush_zone lab.test >/dev/null 2>&1; "
        "sudo unbound-control flush_bogus >/dev/null 2>&1; true",
        timeout=15,
    )
    verification = run_dnssec_query("www.lab.test", "A", check_disabled=False)
    return {
        "action": action,
        "script_output": out,
        "verification": verification,
        "tampered": action == "break",
        "timestamp": datetime.now().isoformat(),
    }


# ===================================================================
# DoT / DoH (Task 5)
# ===================================================================

def _inspect_local_cert_info(cert_path: Path) -> Optional[Dict[str, Any]]:
    """Read public certificate metadata via openssl x509 (never reads private keys)."""
    if not cert_path.is_file():
        return None
    try:
        proc = subprocess.run(
            [
                "openssl", "x509", "-in", str(cert_path), "-noout",
                "-subject", "-issuer", "-dates", "-fingerprint", "-sha256",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            info: Dict[str, Any] = {"file": cert_path.name}
            for line in proc.stdout.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k.strip().lower().replace(" ", "_")] = v.strip()
            return info
    except (subprocess.SubprocessError, OSError):
        pass
    return {"file": cert_path.name, "present": True}


def get_historical_dot_doh_data() -> Dict[str, Any]:
    """Load real saved benchmark data from ``dot-doh-certificats/mesures/``."""
    mesures_dir = BASE_DIR / "dot-doh-certificats" / "mesures"
    temps_csv = mesures_dir / "temps.csv"
    cpu_csv = mesures_dir / "cpu_ms.csv"
    resume_md = mesures_dir / "resume.md"

    by_proto: Dict[str, List[float]] = {"classique": [], "dot": [], "doh": []}
    if temps_csv.is_file():
        with temps_csv.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                p = (row.get("protocole") or "").strip().lower()
                if p in by_proto:
                    try:
                        by_proto[p].append(float(row["ms"]))
                    except (ValueError, KeyError):
                        pass

    latency_summary: List[Dict[str, Any]] = []
    for p in ("classique", "dot", "doh"):
        vals = by_proto[p]
        if vals:
            latency_summary.append({
                "protocol": "classic" if p == "classique" else p,
                "label": "DNS classique" if p == "classique" else p.upper(),
                "count": len(vals),
                "min_ms": round(min(vals), 2),
                "avg_ms": round(statistics.mean(vals), 2),
                "median_ms": round(statistics.median(vals), 2),
                "max_ms": round(max(vals), 2),
                "series": vals,
            })

    cpu_summary: List[Dict[str, Any]] = []
    if cpu_csv.is_file():
        with cpu_csv.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                try:
                    cpu_summary.append({
                        "mode": row["mode"],
                        "ticks": int(row["ticks"]),
                        "cpu_total_ms": float(row["cpu_total_ms"]),
                        "cpu_per_query_ms": float(row["cpu_par_requete_ms"]),
                    })
                except (ValueError, KeyError):
                    pass

    return {
        "source": "historical",
        "is_historical": True,
        "note": "Mesures historiques enregistrées dans dot-doh-certificats/mesures/ (example.com via 127.0.0.1, 50 requêtes/protocole).",
        "resume_markdown": resume_md.read_text(encoding="utf-8", errors="replace").strip() if resume_md.is_file() else "",
        "latency_summary": latency_summary,
        "cpu_summary": cpu_summary,
    }


def get_dot_doh_status() -> Dict[str, Any]:
    """Inspect live resolver DoT/DoH ports, public certs, historical measures, and live session history."""
    ports = {"53": False, "853": False, "443": False}
    unbound_active = False
    resolver_error = None
    cert_info = None

    try:
        rc, out, _ = vm_service.run_allow_nonzero("resolver", "systemctl is-active unbound", timeout=15)
        unbound_active = (rc == 0 and out.strip() == "active")
        _, ss_out, _ = vm_service.run_allow_nonzero(
            "resolver", "sudo ss -tln | grep -E ':(53|853|443) ' || true", timeout=15
        )
        for port in ("53", "853", "443"):
            ports[port] = bool(re.search(rf":{port}\b", ss_out))

        rc_cert, out_cert, _ = vm_service.run_allow_nonzero(
            "resolver",
            "sudo openssl x509 -in /etc/unbound/certs/dns.crt -noout -subject -issuer -dates -fingerprint -sha256",
            timeout=15,
        )
        if rc_cert == 0 and out_cert:
            cert_info = {"source": "resolver:/etc/unbound/certs/dns.crt"}
            for line in out_cert.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    cert_info[k.strip().lower().replace(" ", "_")] = v.strip()
    except RuntimeError as exc:
        resolver_error = str(exc)

    if cert_info is None:
        cert_info = _inspect_local_cert_info(BASE_DIR / "dot-doh-certificats" / "pki" / "dns.crt")

    ca_local_info = _inspect_local_cert_info(BASE_DIR / "dot-doh-certificats" / "pki" / "ca.crt")

    with _LIVE_DOT_DOH_LOCK:
        live_tests = list(_LIVE_DOT_DOH_TESTS)
        live_benchmarks = list(_LIVE_DOT_DOH_BENCHMARKS)

    return {
        "checked_at": datetime.now().isoformat(),
        "resolver_active": unbound_active,
        "resolver_error": resolver_error,
        "ports": ports,
        "tls_hostname": _DOT_DOH_HOSTNAME,
        "certificate": cert_info,
        "ca_certificate": ca_local_info,
        "historical": get_historical_dot_doh_data(),
        "live_tests": live_tests,
        "live_benchmarks": live_benchmarks,
    }


def parse_kdig_output(raw: str, protocol: str, domain: str, rdtype: str, rc: int) -> Dict[str, Any]:
    """Parse real ``kdig`` output for classic, DoT, and DoH."""
    tls_match = re.search(r";;\s*TLS session\s*(.+)", raw)
    http_match = re.search(r";;\s*HTTP session\s*(.+)", raw)
    status_match = re.search(r"status:\s*([A-Z]+)", raw)
    flags_match = re.search(r"Flags:\s*([^;]+);", raw)
    recv_match = re.search(r";;\s*Received\s+(\d+)\s*B", raw)
    time_match = re.search(r";;\s*From\s+\S+\s+in\s+([\d.]+)\s*ms", raw)

    answers: List[str] = []
    in_answer = False
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith(";; ANSWER SECTION:"):
            in_answer = True
            continue
        if s.startswith(";; ") or not s:
            if s.startswith(";;"):
                in_answer = False
            continue
        if in_answer:
            answers.append(s)

    dns_status = status_match.group(1) if status_match else None
    flags = flags_match.group(1).split() if flags_match else []
    latency_ms = float(time_match.group(1)) if time_match else None
    bytes_received = int(recv_match.group(1)) if recv_match else None
    tls_session = tls_match.group(1).strip() if tls_match else None
    http_session = http_match.group(1).strip() if http_match else None

    ok = (rc == 0 and dns_status in ("NOERROR", "NXDOMAIN"))
    error = None
    if not ok:
        err_lines = [ln.strip() for ln in raw.splitlines() if "ERROR:" in ln or "WARNING:" in ln]
        error = " | ".join(err_lines) if err_lines else (f"Échec kdig ({dns_status or f'code {rc}'})")

    return {
        "protocol": protocol,
        "protocol_label": "DNS classique (UDP/53)" if protocol == "classic" else (
            "DoT (TLS TCP/853)" if protocol == "dot" else "DoH (HTTPS TCP/443)"
        ),
        "domain": domain,
        "rdtype": rdtype,
        "ok": ok,
        "dns_status": dns_status or "ERROR",
        "flags": flags,
        "ad_flag": "ad" in flags,
        "tls_session": tls_session,
        "http_session": http_session,
        "latency_ms": latency_ms,
        "bytes_received": bytes_received,
        "answers": answers,
        "error": error,
        "raw_output": raw,
    }


def _build_kdig_cmd(protocol: str, domain: str, rdtype: str, verify_ca: bool = True) -> str:
    ca_opt = f" +tls-ca={_DOT_DOH_CA_VM}" if verify_ca else ""
    if protocol == "classic":
        return f"kdig @10.10.10.20 {shlex.quote(domain)} {shlex.quote(rdtype)} +time=5 +retry=0"
    if protocol == "dot":
        return (
            f"kdig +tls @10.10.10.20 {shlex.quote(domain)} {shlex.quote(rdtype)}"
            f"{ca_opt} +tls-hostname={_DOT_DOH_HOSTNAME} +time=5 +retry=0"
        )
    if protocol == "doh":
        return (
            f"kdig +https=/dns-query @10.10.10.20 {shlex.quote(domain)} {shlex.quote(rdtype)}"
            f"{ca_opt} +tls-hostname={_DOT_DOH_HOSTNAME} +time=5 +retry=0"
        )
    raise ValueError(f"Protocole non supporté : {protocol!r}")


def run_dot_doh_test(
    domain: str,
    rdtype: str = "A",
    protocols: Optional[List[str]] = None,
    verify_ca: bool = True,
) -> Dict[str, Any]:
    """Run live classic/DoT/DoH resolution tests from ``client`` VM via ``kdig``."""
    dom = (domain or "").strip()
    rt = (rdtype or "A").strip().upper()
    if not is_valid_domain(dom):
        raise ValueError(f"Nom de domaine invalide : {domain!r}")
    if rt not in SUPPORTED_RDTYPES:
        raise ValueError(f"Type DNS non supporté : {rt!r}")

    selected = protocols if protocols else list(_ALLOWED_PROTOCOLS)
    invalid = [p for p in selected if p not in _ALLOWED_PROTOCOLS]
    if invalid:
        raise ValueError(f"Protocole(s) non autorisé(s) : {invalid}")

    results: List[Dict[str, Any]] = []
    for proto in selected:
        cmd = _build_kdig_cmd(proto, dom, rt, verify_ca=verify_ca)
        rc, out, err = vm_service.run_allow_nonzero("client", cmd, timeout=20)
        combined = "\n".join(part for part in (out, err) if part)
        results.append(parse_kdig_output(combined, proto, dom, rt, rc))

    record = {
        "source": "live",
        "is_historical": False,
        "timestamp": datetime.now().isoformat(),
        "domain": dom,
        "rdtype": rt,
        "verify_ca": verify_ca,
        "results": results,
    }
    with _LIVE_DOT_DOH_LOCK:
        _LIVE_DOT_DOH_TESTS.insert(0, record)
        del _LIVE_DOT_DOH_TESTS[15:]
    return record


def run_dot_doh_benchmark(domain: str = "www.lab.test", count: int = 8) -> Dict[str, Any]:
    """Run a live mini-benchmark across classic, DoT, and DoH on ``client`` VM."""
    dom = (domain or "").strip()
    if not is_valid_domain(dom):
        raise ValueError(f"Nom de domaine invalide : {domain!r}")
    n = max(3, min(20, int(count)))

    summary: List[Dict[str, Any]] = []
    for proto in _ALLOWED_PROTOCOLS:
        # Warm-up query to prime Unbound cache (mirrors bench.sh methodology)
        warm_cmd = _build_kdig_cmd(proto, dom, "A", verify_ca=True)
        vm_service.run_allow_nonzero("client", warm_cmd, timeout=15)

        loop_cmd = (
            f"for i in $(seq 1 {n}); do "
            f"{warm_cmd} 2>&1 | grep -E ';; From .* in [0-9.]+ ms|status:' || true; "
            "done"
        )
        _, out, _ = vm_service.run_allow_nonzero("client", loop_cmd, timeout=max(30, n * 4))
        latencies = [float(m.group(1)) for m in re.finditer(r"in\s+([\d.]+)\s*ms", out)]
        if latencies:
            summary.append({
                "protocol": proto,
                "label": "DNS classique" if proto == "classic" else proto.upper(),
                "count": len(latencies),
                "requested": n,
                "min_ms": round(min(latencies), 2),
                "avg_ms": round(statistics.mean(latencies), 2),
                "median_ms": round(statistics.median(latencies), 2),
                "max_ms": round(max(latencies), 2),
                "series": latencies,
                "ok": True,
            })
        else:
            summary.append({
                "protocol": proto,
                "label": "DNS classique" if proto == "classic" else proto.upper(),
                "count": 0,
                "requested": n,
                "min_ms": None,
                "avg_ms": None,
                "median_ms": None,
                "max_ms": None,
                "series": [],
                "ok": False,
            })

    bench = {
        "source": "live",
        "is_historical": False,
        "timestamp": datetime.now().isoformat(),
        "domain": dom,
        "count": n,
        "summary": summary,
    }
    with _LIVE_DOT_DOH_LOCK:
        _LIVE_DOT_DOH_BENCHMARKS.insert(0, bench)
        del _LIVE_DOT_DOH_BENCHMARKS[10:]
    return bench


# ===================================================================
# VM Lifecycle Management (Idempotent + Confirmed) & Service Logs
# ===================================================================

_ALLOWED_VM_TARGETS = frozenset({"router", "client", "resolver", "primary", "secondary", "supervision", "attacker"})
_CORE_VM_LIST = ("router", "primary", "secondary", "resolver", "client", "supervision")
_ALLOWED_VM_ACTIONS = frozenset({"up", "halt", "reload"})

_LOG_SOURCES: Dict[str, tuple[str, str, str]] = {
    "bind9_primary": ("primary", "BIND9 Primary (named)", "sudo journalctl -u named -n {n} --no-pager"),
    "bind9_secondary": ("secondary", "BIND9 Secondary (named)", "sudo journalctl -u named -n {n} --no-pager"),
    "unbound": ("resolver", "Unbound (resolver)", "sudo journalctl -u unbound -n {n} --no-pager"),
    "prometheus": ("supervision", "Prometheus", "sudo journalctl -u prometheus -n {n} --no-pager"),
    "grafana": ("supervision", "Grafana", "sudo journalctl -u grafana-server -n {n} --no-pager"),
    "collector": (
        "supervision",
        "Collecteur Tâche 6 (cron)",
        "tail -n {n} /home/vagrant/dns-supervision/collector.log 2>/dev/null || echo 'Aucun journal collector.log'",
    ),
}


def get_service_logs(source: str, lines: int = 40) -> Dict[str, Any]:
    """Read recent journal/log lines from an allowlisted lab service without user shell injection."""
    if source not in _LOG_SOURCES:
        raise ValueError(f"Source de journaux non autorisée : {source!r}")
    n = max(10, min(200, int(lines)))
    vm, label, template = _LOG_SOURCES[source]
    cmd = template.format(n=n)
    rc, out, err = vm_service.run_allow_nonzero(vm, cmd, timeout=20)
    return {
        "source": source,
        "label": label,
        "vm": vm,
        "lines": n,
        "ok": rc == 0,
        "output": out or err or "(aucune ligne)",
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def list_log_sources() -> List[Dict[str, str]]:
    return [{"key": k, "vm": v[0], "label": v[1]} for k, v in _LOG_SOURCES.items()]


class VMLifecycleManager:
    """Asynchronous, idempotent Vagrant VM start/stop/reload manager."""

    def __init__(self, lab_cache=None):
        self._lab_cache = lab_cache
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def start_action(self, target: str, action: str, confirmed: bool = False) -> Dict[str, Any]:
        tgt = (target or "").strip().lower()
        act = (action or "").strip().lower()
        if act not in _ALLOWED_VM_ACTIONS:
            raise ValueError(f"Action VM non autorisée : {action!r}")

        if tgt == "core":
            targets = list(_CORE_VM_LIST)
        elif tgt in _ALLOWED_VM_TARGETS:
            targets = [tgt]
        else:
            raise ValueError(f"VM non autorisée : {target!r}")

        if (act in ("halt", "reload") or tgt == "core") and not confirmed:
            raise ValueError(
                f"Confirmation explicite requise pour '{act}' sur '{tgt}' (opération susceptible d'interrompre le laboratoire)."
            )

        job_id = "vm_" + uuid.uuid4().hex[:10]
        job = {
            "job_id": job_id,
            "target": tgt,
            "targets": targets,
            "action": act,
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "started_monotonic": time.monotonic(),
            "finished_at": None,
            "elapsed_s": 0.0,
            "message": f"Exécution de vagrant {act} {' '.join(targets)}…",
            "output": "",
            "error": None,
            "skipped_idempotent": False,
        }
        with self._lock:
            self._jobs[job_id] = job

        t = threading.Thread(target=self._run_worker, args=(job_id, targets, act), daemon=True)
        t.start()
        return self.get_job(job_id)  # type: ignore[return-value]

    def _run_worker(self, job_id: str, targets: List[str], action: str) -> None:
        try:
            current = check_vagrant_statuses(timeout=25)
            vms_state = current.get("vms", {}) if current.get("ok") else {}

            filtered_targets = list(targets)
            if action == "up" and vms_state:
                filtered_targets = [vm for vm in targets if vms_state.get(vm) != "running"]
                if not filtered_targets:
                    self._finish(
                        job_id,
                        message="Aucune action requise : toutes les VMs ciblées sont déjà démarrées (idempotent).",
                        output="",
                        skipped=True,
                    )
                    return
            elif action == "halt" and vms_state:
                stopped_states = ("poweroff", "stopped", "aborted", "not_created", "not created")
                filtered_targets = [vm for vm in targets if vms_state.get(vm) not in stopped_states]
                if not filtered_targets:
                    self._finish(
                        job_id,
                        message="Aucune action requise : toutes les VMs ciblées sont déjà arrêtées (idempotent).",
                        output="",
                        skipped=True,
                    )
                    return

            cmd = ["vagrant", action, *filtered_targets]
            proc = subprocess.run(
                cmd,
                cwd=str(BASE_DIR),
                capture_output=True,
                text=True,
                timeout=420,
                check=False,
            )
            combined = "\n".join(p for p in (proc.stdout.strip(), proc.stderr.strip()) if p)
            if proc.returncode != 0:
                raise RuntimeError(combined or f"vagrant {action} a échoué (code {proc.returncode})")

            if self._lab_cache is not None:
                self._lab_cache.trigger_refresh(force=True)

            self._finish(
                job_id,
                message=f"vagrant {action} {' '.join(filtered_targets)} terminé avec succès.",
                output=combined[-4000:],
                skipped=False,
            )
        except Exception as exc:
            with self._lock:
                job = self._jobs[job_id]
                job["status"] = "error"
                job["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                job["elapsed_s"] = round(time.monotonic() - job["started_monotonic"], 2)
                job["error"] = str(exc)
                job["message"] = f"Échec : {exc}"

    def _finish(self, job_id: str, message: str, output: str, skipped: bool) -> None:
        with self._lock:
            job = self._jobs[job_id]
            job["status"] = "completed"
            job["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            job["elapsed_s"] = round(time.monotonic() - job["started_monotonic"], 2)
            job["message"] = message
            job["output"] = output
            job["skipped_idempotent"] = skipped

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return None
            return self._view(job)

    def list_jobs(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = [self._view(j) for j in self._jobs.values()]
        items.sort(key=lambda j: j["started_at"], reverse=True)
        return items

    @staticmethod
    def _view(job: Dict[str, Any]) -> Dict[str, Any]:
        elapsed = job["elapsed_s"]
        if job["status"] == "running":
            elapsed = round(time.monotonic() - job["started_monotonic"], 1)
        return {
            "job_id": job["job_id"],
            "target": job["target"],
            "targets": job["targets"],
            "action": job["action"],
            "status": job["status"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
            "elapsed_s": elapsed,
            "message": job["message"],
            "output": job["output"],
            "error": job["error"],
            "skipped_idempotent": job["skipped_idempotent"],
        }
