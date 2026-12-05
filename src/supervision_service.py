"""supervision_service.py

Task 6 (Supervision, collection & dataset preparation) integration layer.

Reuses ``vm_service`` and ``scripts/collect_data.py`` (``QUERIES``) to:
- Query real Prometheus targets, instant metrics, and range time series on ``supervision``.
- Inspect Grafana health and provisioned dashboard panels (``dns-supervision-dashboard.json``).
- Inspect archived datasets in ``data/`` separately from live VM datasets under
  ``/home/vagrant/dns-supervision/data/``.
- Run background ``collect_data.py`` and ``run_dns_scenario.py`` jobs with strict parameter
  allowlists and without modifying tracked local datasets.
"""

import csv
import io
import json
import math
import re
import shlex
import statistics
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from vm_service import vm_service

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
LIVE_CAMPAIGNS_DIR = BASE_DIR / "data" / "live_campaigns"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from collect_data import QUERIES  # noqa: E402

_ALLOWED_SCENARIO_TRANSPORTS = frozenset({"classic", "dot", "doh"})
_ALLOWED_SCENARIO_QTYPES = frozenset({"A", "AAAA", "TXT", "NS", "MX", "DNSKEY"})
_ALLOWED_SOURCE_VMS = frozenset({"client", "attacker"})
_SAFE_CAMPAIGN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")

ATTACKER_PROFILES: Dict[str, Dict[str, Any]] = {
    "nxdomain_burst": {
        "label": "Rafale NXDOMAIN / DGA simulée",
        "description": "Envoie une rafale de requêtes vers des sous-domaines inexistants (85% NXDOMAIN, 20 req/s) depuis attacker (10.10.10.40).",
        "transport": "classic",
        "dnssec": 0,
        "qps": 20.0,
        "qtype": "A",
        "unique_pool": 80,
        "nxdomain_ratio": 0.85,
        "random_subdomain": True,
    },
    "flood_udp": {
        "label": "Surcharge DNS classique UDP/53",
        "description": "Génère un pic soutenu à 20 req/s en UDP/53 depuis attacker pour tester la résilience du résolveur Unbound.",
        "transport": "classic",
        "dnssec": 0,
        "qps": 20.0,
        "qtype": "A",
        "unique_pool": 20,
        "nxdomain_ratio": 0.3,
        "random_subdomain": True,
    },
    "dns_tunneling": {
        "label": "Tunneling / Exfiltration TXT suspecte",
        "description": "Multiplie les requêtes TXT vers des sous-domaines aléatoires (16 req/s) pour simuler un canal caché DNS.",
        "transport": "classic",
        "dnssec": 0,
        "qps": 16.0,
        "qtype": "TXT",
        "unique_pool": 100,
        "nxdomain_ratio": 0.5,
        "random_subdomain": True,
    },
    "dot_flood": {
        "label": "Stress DoT chiffré (TLS/853)",
        "description": "Sollicite Unbound sur le port DoT 853 (15 req/s, 60% NXDOMAIN) depuis la VM attacker.",
        "transport": "dot",
        "dnssec": 0,
        "qps": 15.0,
        "qtype": "A",
        "unique_pool": 50,
        "nxdomain_ratio": 0.6,
        "random_subdomain": True,
    },
}


def list_attacker_profiles() -> List[Dict[str, Any]]:
    """Return available isolated attack simulation profiles for the attacker VM."""
    return [{"key": k, **v} for k, v in ATTACKER_PROFILES.items()]


def _prom_batch_instant(queries: Dict[str, str], timeout: int = 20) -> Dict[str, Optional[float]]:
    """Query multiple Prometheus instant expressions in a single SSH call."""
    py_script = "\n".join([
        "import json, math, sys, urllib.parse, urllib.request",
        "queries = json.loads(sys.argv[1])",
        "out = {}",
        "for k, expr in queries.items():",
        "  try:",
        "    url = 'http://localhost:9090/api/v1/query?' + urllib.parse.urlencode({'query': expr})",
        "    with urllib.request.urlopen(url, timeout=5) as r:",
        "      payload = json.loads(r.read().decode())",
        "    res = payload.get('data', {}).get('result', [])",
        "    v = float(res[0]['value'][1]) if res else float('nan')",
        "    out[k] = None if (math.isnan(v) or math.isinf(v)) else round(v, 4)",
        "  except Exception:",
        "    out[k] = None",
        "print(json.dumps(out))",
    ])
    cmd = f"python3 -c {shlex.quote(py_script)} {shlex.quote(json.dumps(queries))}"
    rc, out, err = vm_service.run_allow_nonzero("supervision", cmd, timeout=timeout)
    if rc != 0 or not out:
        raise RuntimeError(err or f"Erreur batch Prometheus (code {rc})")
    return json.loads(out)


def _prom_batch_range(
    queries: Dict[str, str], start_ts: int, end_ts: int, step_s: int, timeout: int = 25
) -> Dict[str, List[Dict[str, Any]]]:
    """Query multiple Prometheus range expressions in a single SSH call."""
    py_script = "\n".join([
        "import datetime, json, math, sys, urllib.parse, urllib.request",
        "queries = json.loads(sys.argv[1])",
        "start_ts, end_ts, step_s = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])",
        "out = {}",
        "for k, expr in queries.items():",
        "  pts = []",
        "  try:",
        "    url = 'http://localhost:9090/api/v1/query_range?' + urllib.parse.urlencode({'query': expr, 'start': start_ts, 'end': end_ts, 'step': step_s})",
        "    with urllib.request.urlopen(url, timeout=8) as r:",
        "      payload = json.loads(r.read().decode())",
        "    res = payload.get('data', {}).get('result', [])",
        "    if res:",
        "      for ts_v, raw_v in res[0].get('values', []):",
        "        v = float(raw_v)",
        "        if not math.isnan(v) and not math.isinf(v):",
        "          t_str = datetime.datetime.fromtimestamp(float(ts_v), tz=datetime.timezone.utc).strftime('%H:%M:%S')",
        "          pts.append({'ts': int(ts_v), 'time': t_str, 'value': round(v, 3)})",
        "  except Exception:",
        "    pass",
        "  out[k] = pts",
        "print(json.dumps(out))",
    ])
    cmd = f"python3 -c {shlex.quote(py_script)} {shlex.quote(json.dumps(queries))} {start_ts} {end_ts} {step_s}"
    rc, out, err = vm_service.run_allow_nonzero("supervision", cmd, timeout=timeout)
    if rc != 0 or not out:
        raise RuntimeError(err or f"Erreur batch query_range Prometheus (code {rc})")
    return json.loads(out)


def _prom_get_json(endpoint: str, params: Optional[Dict[str, Any]] = None, timeout: int = 15) -> Dict[str, Any]:
    """Query Prometheus HTTP API on ``supervision`` VM (localhost:9090) safely."""
    qs = f"?{urllib.parse.urlencode(params)}" if params else ""
    url = f"http://localhost:9090{endpoint}{qs}"
    cmd = f"curl -sS -m 10 {shlex.quote(url)}"
    rc, out, err = vm_service.run_allow_nonzero("supervision", cmd, timeout=timeout)
    if rc != 0 or not out:
        raise RuntimeError(err or f"Prometheus inaccessible sur la VM supervision (code {rc})")
    try:
        payload = json.loads(out)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Réponse Prometheus JSON invalide : {exc}") from exc
    if payload.get("status") != "success":
        raise RuntimeError(payload.get("error") or "Erreur API Prometheus")
    return payload


def _extract_instant_scalar(payload: Dict[str, Any]) -> Optional[float]:
    results = payload.get("data", {}).get("result", [])
    if not results:
        return None
    raw = results[0].get("value", [None, None])[1]
    try:
        val = float(raw)
        if math.isnan(val) or math.isinf(val):
            return None
        return round(val, 4)
    except (TypeError, ValueError):
        return None


def get_grafana_dashboard_info() -> Dict[str, Any]:
    """Read real provisioned Grafana dashboard metadata from ``dns-supervision-dashboard.json``."""
    dash_path = BASE_DIR / "dns-supervision-dashboard.json"
    if not dash_path.is_file():
        return {"present": False, "panels": []}
    try:
        data = json.loads(dash_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"present": False, "panels": []}
    panels = []
    for p in data.get("panels", []):
        targets = [t.get("expr", "") for t in p.get("targets", []) if t.get("expr")]
        panels.append({
            "id": p.get("id"),
            "title": p.get("title"),
            "type": p.get("type"),
            "exprs": targets,
        })
    return {
        "present": True,
        "uid": data.get("uid"),
        "title": data.get("title"),
        "url": "http://10.10.30.50:3000",
        "dashboard_url": f"http://10.10.30.50:3000/d/{data.get('uid', 'dns-supervision-tache6')}",
        "panels": panels,
    }


def get_supervision_overview() -> Dict[str, Any]:
    """Fetch real Prometheus targets, instant metrics, services status & Grafana health."""
    services: Dict[str, Dict[str, Any]] = {}
    targets: List[Dict[str, Any]] = []
    instant_metrics: Dict[str, Optional[float]] = {}
    prom_error: Optional[str] = None
    grafana_health: Dict[str, Any] = {"active": False, "status": "unavailable"}

    try:
        _, svc_out, _ = vm_service.run_allow_nonzero(
            "supervision",
            "for s in prometheus grafana-server prometheus-node-exporter cron; do "
            "echo \"$s=$(systemctl is-active $s 2>/dev/null || echo inactive)\"; done",
            timeout=15,
        )
        for line in svc_out.splitlines():
            if "=" in line:
                name, state = line.split("=", 1)
                state = state.strip()
                services[name.strip()] = {"active": state == "active", "state": state}

        rc_gf, out_gf, _ = vm_service.run_allow_nonzero(
            "supervision", "curl -sS -m 5 http://localhost:3000/api/health", timeout=10
        )
        if rc_gf == 0 and out_gf:
            try:
                gf = json.loads(out_gf)
                grafana_health = {
                    "active": services.get("grafana-server", {}).get("active", False),
                    "status": gf.get("database", "ok"),
                    "version": gf.get("version"),
                }
            except json.JSONDecodeError:
                pass
    except RuntimeError as exc:
        prom_error = str(exc)

    if prom_error is None:
        try:
            tgt_payload = _prom_get_json("/api/v1/targets")
            for item in tgt_payload.get("data", {}).get("activeTargets", []):
                labels = item.get("labels", {})
                targets.append({
                    "job": labels.get("job", "?"),
                    "vm": labels.get("vm", "?"),
                    "role": labels.get("role", "?"),
                    "instance": labels.get("instance", item.get("scrapeUrl", "?")),
                    "scrape_url": item.get("scrapeUrl", ""),
                    "health": item.get("health", "unknown"),
                    "last_scrape": item.get("lastScrape"),
                    "last_error": item.get("lastError") or "",
                })
        except RuntimeError as exc:
            prom_error = str(exc)

    # Fetch key instant metrics via a single remote python/curl batch or individual queries
    key_instant_queries = {
        "unbound_up": QUERIES["unbound_available"],
        "bind_up_primary": QUERIES["bind_up_primary"],
        "bind_up_secondary": QUERIES["bind_up_secondary"],
        "unbound_qps": 'rate(unbound_queries_total[1m])',
        "unbound_cache_hits_s": 'rate(unbound_cache_hits_total[1m])',
        "unbound_cache_misses_s": 'rate(unbound_cache_misses_total[1m])',
        "unbound_noerror_s": 'rate(unbound_answers_noerror_total[1m])',
        "unbound_nxdomain_s": 'rate(unbound_answers_nxdomain_total[1m])',
        "unbound_servfail_s": 'rate(unbound_answers_servfail_total[1m])',
        "unbound_latency_ms": 'unbound_recursion_time_avg_seconds * 1000',
        "bind_qps": QUERIES["bind_queries_per_second"],
        "resolver_cpu": QUERIES["resolver_cpu_usage_percent"],
        "resolver_mem": QUERIES["resolver_memory_usage_percent"],
        "primary_cpu": QUERIES["primary_cpu_usage_percent"],
        "primary_mem": QUERIES["primary_memory_usage_percent"],
        "supervision_cpu": QUERIES["supervision_cpu_usage_percent"],
        "supervision_mem": QUERIES["supervision_memory_usage_percent"],
    }

    if prom_error is None:
        try:
            instant_metrics = _prom_batch_instant(key_instant_queries, timeout=20)
        except (RuntimeError, json.JSONDecodeError) as exc:
            prom_error = prom_error or str(exc)
            instant_metrics = {k: None for k in key_instant_queries}

    up_count = sum(1 for t in targets if t["health"] == "up")
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "live_prometheus",
        "prometheus_ok": prom_error is None and services.get("prometheus", {}).get("active", False),
        "error": prom_error,
        "services": services,
        "targets": targets,
        "targets_up": up_count,
        "targets_total": len(targets),
        "metrics": instant_metrics,
        "grafana": {**grafana_health, **get_grafana_dashboard_info()},
    }


def get_prometheus_timeseries(minutes: int = 30, step: int = 15) -> Dict[str, Any]:
    """Fetch real ``query_range`` time series from Prometheus for UI charts."""
    mins = max(5, min(180, int(minutes)))
    step_s = max(15, min(120, int(step)))
    end_ts = int(time.time())
    start_ts = end_ts - mins * 60

    series_queries = {
        "unbound_qps": 'rate(unbound_queries_total[1m])',
        "unbound_hits": 'rate(unbound_cache_hits_total[1m])',
        "unbound_misses": 'rate(unbound_cache_misses_total[1m])',
        "unbound_latency_ms": 'unbound_recursion_time_avg_seconds * 1000',
        "bind_qps": 'sum(rate(bind_incoming_queries_total[1m]))',
        "resolver_cpu": QUERIES["resolver_cpu_usage_percent"],
        "primary_cpu": QUERIES["primary_cpu_usage_percent"],
        "resolver_mem": QUERIES["resolver_memory_usage_percent"],
    }

    series_out: Dict[str, List[Dict[str, Any]]] = {}
    error_msg: Optional[str] = None
    try:
        series_out = _prom_batch_range(series_queries, start_ts, end_ts, step_s, timeout=25)
    except (RuntimeError, json.JSONDecodeError) as exc:
        series_out = {k: [] for k in series_queries}
        error_msg = str(exc)

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "live_prometheus",
        "minutes": mins,
        "step_seconds": step_s,
        "series": series_out,
        "error": error_msg,
    }


def _inspect_local_csv(path: Path, category: str, label: str, description: str) -> Dict[str, Any]:
    if not path.is_file():
        return {
            "name": path.name,
            "path": str(path.relative_to(BASE_DIR)),
            "category": category,
            "label": label,
            "description": description,
            "exists": False,
        }
    rows = 0
    cols: List[str] = []
    first_ts = None
    last_ts = None
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        cols = list(reader.fieldnames or [])
        for row in reader:
            rows += 1
            ts = row.get("timestamp")
            if ts:
                if first_ts is None:
                    first_ts = ts
                last_ts = ts
    return {
        "name": path.name,
        "path": str(path.relative_to(BASE_DIR)),
        "category": category,
        "label": label,
        "description": description,
        "exists": True,
        "size_bytes": path.stat().st_size,
        "rows": rows,
        "columns": cols,
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
    }


def get_datasets_overview() -> Dict[str, Any]:
    """Inspect historical local datasets and live VM supervision datasets separately."""
    historical = [
        _inspect_local_csv(
            BASE_DIR / "data" / "dns_dataset_raw_recupere.csv",
            "historical",
            "Archive brute (récupérée)",
            "Données brutes historiques archivées (intactes pour traçabilité).",
        ),
        _inspect_local_csv(
            BASE_DIR / "data" / "dns_dataset_recupere.csv",
            "historical",
            "Archive préparée (récupérée)",
            "Jeu historique préparé (attention : CPU/RAM reflètent localhost supervision).",
        ),
        _inspect_local_csv(
            BASE_DIR / "data" / "client_scenarios_v4.csv",
            "historical",
            "Scénarios client v4",
            "Mesures client v4 validées (classic, dnssec=0, fenêtres de 15 s).",
        ),
        _inspect_local_csv(
            BASE_DIR / "data" / "dns_dataset_ml_ready_v4.csv",
            "historical",
            "Dataset ML-ready v4",
            "Dataset normalisé 12 colonnes validé pour Tâche 7 (4 fenêtres).",
        ),
    ]

    adapter_report = None
    rep_path = BASE_DIR / "data" / "ml_adapter_report_v4.json"
    if rep_path.is_file():
        try:
            adapter_report = json.loads(rep_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            adapter_report = None

    live_vm_files: List[Dict[str, Any]] = []
    vm_data_error: Optional[str] = None
    try:
        py_snippet = "\n".join([
            "import csv, json, os",
            "base='/home/vagrant/dns-supervision/data'",
            "out=[]",
            "for fn in ('dns_dataset_raw.csv', 'dns_dataset_prepared.csv'):",
            "  p=os.path.join(base, fn)",
            "  if os.path.isfile(p):",
            "    with open(p, newline='') as f:",
            "      r=list(csv.DictReader(f))",
            "      out.append({'name':fn,'exists':True,'rows':len(r),'size_bytes':os.path.getsize(p),'first_timestamp':r[0].get('timestamp') if r else None,'last_timestamp':r[-1].get('timestamp') if r else None})",
            "  else:",
            "    out.append({'name':fn,'exists':False})",
            "print(json.dumps(out))",
        ])
        rc, out, err = vm_service.run_allow_nonzero(
            "supervision", f"python3 -c {shlex.quote(py_snippet)}", timeout=15
        )
        if rc == 0 and out:
            live_vm_files = json.loads(out)
        else:
            vm_data_error = err or "Impossible de lister /home/vagrant/dns-supervision/data"
    except (RuntimeError, json.JSONDecodeError) as exc:
        vm_data_error = str(exc)

    return {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "historical_datasets": historical,
        "adapter_report_v4": adapter_report,
        "live_vm_datasets": live_vm_files,
        "live_vm_error": vm_data_error,
    }


def sync_vm_clock(vm: str, force_restart: bool = False) -> None:
    """Ensure systemd-timesyncd has completed an NTP packet sync before timed scenarios."""
    force_flag = "1" if force_restart else "0"
    script = (
        f"if [ '{force_flag}' = '1' ] "
        "|| [ \"$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo no)\" != \"yes\" ] "
        "|| ! timedatectl timesync-status 2>/dev/null | grep -Eq '^\\s*Packet count:\\s*[1-9][0-9]*'; then "
        "sudo timedatectl set-ntp true >/dev/null 2>&1 || true; "
        "sudo systemctl restart systemd-timesyncd >/dev/null 2>&1 || true; "
        "for _ in $(seq 1 15); do "
        "if [ \"$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo no)\" = \"yes\" ] "
        "&& timedatectl timesync-status 2>/dev/null | grep -Eq '^\\s*Packet count:\\s*[1-9][0-9]*'; then break; fi; "
        "sleep 1; done; fi"
    )
    vm_service.run_allow_nonzero(vm, script, timeout=25)


def run_scenario_with_ntp_retry(
    src_vm: str,
    cmd: str,
    *,
    timeout: int,
) -> Tuple[int, str, str]:
    """Run ``run_dns_scenario.py`` and auto-resync NTP + retry once on ``[CLOCK] REFUS``."""
    if src_vm == "attacker":
        sync_vm_clock(src_vm, force_restart=False)

    rc, out, err = vm_service.run_allow_nonzero(src_vm, cmd, timeout=timeout)
    combined = f"{err}\n{out}"
    if rc != 0 and "[CLOCK] REFUS" in combined:
        sync_vm_clock(src_vm, force_restart=True)
        rc, out, err = vm_service.run_allow_nonzero(src_vm, cmd, timeout=timeout)
    return rc, out, err


# ===================================================================
# Background Job Manager for collect_data.py & run_dns_scenario.py
# ===================================================================

class SupervisionJobManager:
    """Runs Task 6 Prometheus collection and client DNS scenarios asynchronously."""

    def __init__(self) -> None:
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def start_collect_job(self, window: int = 300, step: int = 15) -> Dict[str, Any]:
        win = max(60, min(3600, int(window)))
        st = max(15, min(60, int(step)))
        return self._spawn(
            kind="collect",
            params={"window": win, "step": st},
            target=self._run_collect,
        )

    def start_scenario_job(
        self,
        transport: str = "classic",
        dnssec: int = 0,
        duration: int = 15,
        qps: float = 4.0,
        qtype: str = "A",
        unique_pool: int = 6,
        nxdomain_ratio: float = 0.2,
        random_subdomain: bool = False,
        source_vm: str = "client",
        attack_profile: Optional[str] = None,
    ) -> Dict[str, Any]:
        tr = (transport or "classic").strip().lower()
        if tr not in _ALLOWED_SCENARIO_TRANSPORTS:
            raise ValueError(f"Transport non autorisé : {transport!r}")
        src_vm = (source_vm or "client").strip().lower()
        if src_vm not in _ALLOWED_SOURCE_VMS:
            raise ValueError(f"Machine source non autorisée : {source_vm!r}")
        if src_vm == "attacker" and tr == "doh":
            raise ValueError(
                "Le transport DoH n'est pas provisionné sur la VM attacker "
                "(utilisez classic UDP/53 ou dot TLS/853, ou la VM client)."
            )
        ds = int(dnssec)
        if ds not in (0, 1):
            raise ValueError("dnssec doit valoir 0 ou 1")
        qt = (qtype or "A").strip().upper()
        if qt not in _ALLOWED_SCENARIO_QTYPES:
            raise ValueError(f"Type DNS scénario non autorisé : {qtype!r}")
        dur = max(15, min(60, int(duration)))
        qps_val = max(1.0, min(20.0, float(qps)))
        pool = max(1, min(100, int(unique_pool)))
        nx_ratio = max(0.0, min(1.0, float(nxdomain_ratio)))

        params: Dict[str, Any] = {
            "transport": tr,
            "dnssec": ds,
            "duration": dur,
            "qps": qps_val,
            "qtype": qt,
            "unique_pool": pool,
            "nxdomain_ratio": nx_ratio,
            "random_subdomain": bool(random_subdomain),
            "source_vm": src_vm,
        }
        if attack_profile:
            params["attack_profile"] = attack_profile

        return self._spawn(
            kind="attack" if attack_profile else "scenario",
            params=params,
            target=self._run_scenario,
        )

    def start_attack_job(self, profile: str, duration: int = 30) -> Dict[str, Any]:
        """Launch an allowlisted isolated DNS stress/attack profile from the attacker VM."""
        prof_key = (profile or "").strip().lower()
        if prof_key not in ATTACKER_PROFILES:
            raise ValueError(f"Profil d'attaque inconnu : {profile!r}")
        cfg = ATTACKER_PROFILES[prof_key]
        return self.start_scenario_job(
            transport=cfg["transport"],
            dnssec=cfg["dnssec"],
            duration=duration,
            qps=cfg["qps"],
            qtype=cfg["qtype"],
            unique_pool=cfg["unique_pool"],
            nxdomain_ratio=cfg["nxdomain_ratio"],
            random_subdomain=cfg["random_subdomain"],
            source_vm="attacker",
            attack_profile=prof_key,
        )

    def _spawn(self, kind: str, params: Dict[str, Any], target) -> Dict[str, Any]:
        job_id = uuid.uuid4().hex[:12]
        job = {
            "job_id": job_id,
            "kind": kind,
            "params": params,
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "started_monotonic": time.monotonic(),
            "finished_at": None,
            "elapsed_s": 0.0,
            "result": None,
            "error": None,
        }
        with self._lock:
            self._jobs[job_id] = job
        t = threading.Thread(target=target, args=(job_id, params), daemon=True)
        t.start()
        return self._view(job)

    def _run_collect(self, job_id: str, params: Dict[str, Any]) -> None:
        try:
            cmd = (
                "python3 /vagrant/scripts/collect_data.py "
                "--data-dir /home/vagrant/dns-supervision/data "
                f"--window {params['window']} --step {params['step']}"
            )
            rc, out, err = vm_service.run_allow_nonzero(
                "supervision", cmd, timeout=60
            )
            if rc != 0:
                raise RuntimeError(err or out or f"collect_data.py a échoué (code {rc})")
            datasets = get_datasets_overview()
            self._finish(job_id, {
                "stdout": out,
                "datasets": datasets,
            })
        except Exception as exc:
            self._fail(job_id, str(exc))

    def _run_scenario(self, job_id: str, params: Dict[str, Any]) -> None:
        try:
            src_vm = params.get("source_vm", "client")
            max_offset = "1.2" if src_vm == "attacker" else "0.5"
            remote_csv = f"/tmp/t6_gui_scenario_{job_id}.csv"
            parts = [
                "python3 /vagrant/scripts/run_dns_scenario.py",
                "--target 10.10.10.20",
                "--prom-url http://10.10.30.50:9090",
                f"--max-clock-offset {max_offset}",
                f"--transport {shlex.quote(params['transport'])}",
                f"--dnssec {params['dnssec']}",
                f"--duration {params['duration']}",
                f"--qps {params['qps']}",
                f"--qtype {shlex.quote(params['qtype'])}",
                f"--unique-pool {params['unique_pool']}",
                f"--nxdomain-ratio {params['nxdomain_ratio']}",
                "--selection-mode round-robin",
                f"--scenario-id {shlex.quote(('atk_' if params.get('attack_profile') else 'gui_') + job_id)}",
                f"--output {shlex.quote(remote_csv)}",
            ]
            if params["transport"] in ("dot", "doh"):
                parts.append("--ca-file /vagrant/dot-doh-certificats/pki/ca.crt")
                parts.append("--tls-hostname resolver.lab.test")
            if params["random_subdomain"]:
                parts.append("--random-subdomain")

            cmd = " ".join(parts)
            rc, out, err = run_scenario_with_ntp_retry(
                src_vm, cmd, timeout=params["duration"] + 45
            )
            if rc != 0:
                raise RuntimeError(err or out or f"run_dns_scenario.py a échoué sur {src_vm} (code {rc})")

            csv_text = vm_service.run(src_vm, f"cat {shlex.quote(remote_csv)}", timeout=15)
            windows = list(csv.DictReader(csv_text.splitlines()))
            saved_dir = LIVE_CAMPAIGNS_DIR / job_id
            saved_dir.mkdir(parents=True, exist_ok=True)
            local_csv = saved_dir / "client_scenario.csv"
            local_csv.write_text(csv_text + ("\n" if csv_text and not csv_text.endswith("\n") else ""), encoding="utf-8")
            record_campaign_summary(job_id, params, windows, local_csv)
            self._finish(job_id, {
                "stdout": out,
                "source_vm": src_vm,
                "windows": windows,
                "remote_csv": remote_csv,
                "local_csv": str(local_csv.relative_to(BASE_DIR)),
            })
        except Exception as exc:
            self._fail(job_id, str(exc))

    def _finish(self, job_id: str, result: Dict[str, Any]) -> None:
        with self._lock:
            job = self._jobs[job_id]
            job["status"] = "completed"
            job["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            job["elapsed_s"] = round(time.monotonic() - job["started_monotonic"], 2)
            job["result"] = result

    def _fail(self, job_id: str, error: str) -> None:
        with self._lock:
            job = self._jobs[job_id]
            job["status"] = "error"
            job["finished_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            job["elapsed_s"] = round(time.monotonic() - job["started_monotonic"], 2)
            job["error"] = error

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return self._view(job) if job else None

    def list_jobs(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = [self._view(j) for j in self._jobs.values()]
        jobs_sorted = sorted(items, key=lambda j: j["started_at"], reverse=True)
        return jobs_sorted

    @staticmethod
    def _view(job: Dict[str, Any]) -> Dict[str, Any]:
        elapsed = job["elapsed_s"]
        if job["status"] == "running":
            elapsed = round(time.monotonic() - job["started_monotonic"], 1)
        return {
            "job_id": job["job_id"],
            "kind": job["kind"],
            "params": job["params"],
            "status": job["status"],
            "started_at": job["started_at"],
            "finished_at": job["finished_at"],
            "elapsed_s": elapsed,
            "result": job["result"],
            "error": job["error"],
        }


# ===================================================================
# Campaign Persistence, Protocol Comparison, Degradations & Export
# ===================================================================

_CAMPAIGNS_LOCK = threading.Lock()


def _campaigns_index_path(campaigns_dir: Path = LIVE_CAMPAIGNS_DIR) -> Path:
    return campaigns_dir / "campaigns.json"


def _safe_float(val: Any) -> Optional[float]:
    try:
        if val is None or val == "":
            return None
        f = float(val)
        return None if (math.isnan(f) or math.isinf(f)) else f
    except (TypeError, ValueError):
        return None


def _safe_int(val: Any) -> int:
    try:
        return int(float(val))
    except (TypeError, ValueError):
        return 0


def record_campaign_summary(
    campaign_id: str,
    params: Dict[str, Any],
    windows: List[Dict[str, Any]],
    local_csv: Path,
    campaigns_dir: Path = LIVE_CAMPAIGNS_DIR,
) -> Dict[str, Any]:
    """Persist metadata and aggregated KPIs for a completed DNS scenario campaign."""
    latencies = [v for v in (_safe_float(w.get("client_avg_latency_ms")) for w in windows) if v is not None]
    qps_vals = [v for v in (_safe_float(w.get("client_query_rate")) for w in windows) if v is not None]
    sizes = [v for v in (_safe_float(w.get("avg_response_size")) for w in windows) if v is not None]
    total_q = sum(_safe_int(w.get("total_queries")) for w in windows)
    nx_cnt = sum(_safe_int(w.get("client_nxdomain_count")) for w in windows)
    sf_cnt = sum(_safe_int(w.get("client_servfail_count")) for w in windows)
    err_cnt = sum(_safe_int(w.get("client_error_count")) for w in windows)

    entry = {
        "campaign_id": campaign_id,
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "params": params,
        "windows_count": len(windows),
        "total_queries": total_q,
        "avg_latency_ms": round(statistics.mean(latencies), 3) if latencies else None,
        "avg_qps": round(statistics.mean(qps_vals), 3) if qps_vals else None,
        "avg_response_size": round(statistics.mean(sizes), 1) if sizes else None,
        "nxdomain_count": nx_cnt,
        "servfail_count": sf_cnt,
        "error_count": err_cnt,
        "window_start": windows[0].get("window_start") if windows else None,
        "window_end": windows[-1].get("window_end") if windows else None,
        "csv_path": str(local_csv),
        "windows": windows,
    }
    index_path = _campaigns_index_path(campaigns_dir)
    with _CAMPAIGNS_LOCK:
        campaigns_dir.mkdir(parents=True, exist_ok=True)
        existing: List[Dict[str, Any]] = []
        if index_path.is_file():
            try:
                existing = json.loads(index_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                existing = []
        existing = [c for c in existing if c.get("campaign_id") != campaign_id]
        existing.insert(0, entry)
        del existing[30:]
        index_path.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
    return entry


def get_campaigns_comparison(campaigns_dir: Path = LIVE_CAMPAIGNS_DIR) -> Dict[str, Any]:
    """Return recorded live campaigns and per-protocol comparison metrics."""
    index_path = _campaigns_index_path(campaigns_dir)
    campaigns: List[Dict[str, Any]] = []
    if index_path.is_file():
        try:
            campaigns = json.loads(index_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            campaigns = []

    by_protocol: Dict[str, Dict[str, Any]] = {}
    for proto in ("classic", "dot", "doh"):
        matching = [c for c in campaigns if (c.get("params") or {}).get("transport") == proto]
        lats = [c["avg_latency_ms"] for c in matching if c.get("avg_latency_ms") is not None]
        qpss = [c["avg_qps"] for c in matching if c.get("avg_qps") is not None]
        szs = [c["avg_response_size"] for c in matching if c.get("avg_response_size") is not None]
        by_protocol[proto] = {
            "transport": proto,
            "runs": len(matching),
            "avg_latency_ms": round(statistics.mean(lats), 2) if lats else None,
            "avg_qps": round(statistics.mean(qpss), 2) if qpss else None,
            "avg_response_size": round(statistics.mean(szs), 1) if szs else None,
            "total_errors": sum((c.get("error_count", 0) + c.get("servfail_count", 0)) for c in matching),
        }

    compact = [{k: v for k, v in c.items() if k != "windows"} for c in campaigns]
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "campaigns": compact,
        "by_protocol": list(by_protocol.values()),
    }


def fetch_live_prepared_csv(dest_path: Path) -> Path:
    """Download ``/home/vagrant/dns-supervision/data/dns_dataset_prepared.csv`` safely."""
    content = vm_service.run(
        "supervision",
        "cat /home/vagrant/dns-supervision/data/dns_dataset_prepared.csv",
        timeout=25,
    )
    if not content.strip():
        raise RuntimeError("Le fichier dns_dataset_prepared.csv sur la VM supervision est vide.")
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_text(content + "\n", encoding="utf-8")
    return dest_path


def detect_degradation_periods_from_rows(rows: List[Dict[str, Any]], source_label: str) -> Dict[str, Any]:
    """Identify real failure, gap, counter-reset, or high-error windows from prepared Prometheus rows."""
    events: List[Dict[str, Any]] = []
    for row in rows:
        reasons: List[str] = []
        severity = "warn"
        if str(row.get("has_gap", "")).lower() == "true":
            reasons.append("Coupure temporelle de collecte (has_gap)")
        if str(row.get("unbound_counter_reset", "")).lower() == "true":
            reasons.append("Redémarrage/reset des compteurs Unbound")
        unb_up = _safe_float(row.get("unbound_available"))
        if unb_up is not None and unb_up < 1.0:
            reasons.append("Unbound indisponible (unbound_up=0)")
            severity = "err"
        bp_up = _safe_float(row.get("bind_up_primary"))
        if bp_up is not None and bp_up < 1.0:
            reasons.append("BIND9 Primary indisponible")
            severity = "err"
        bs_up = _safe_float(row.get("bind_up_secondary"))
        if bs_up is not None and bs_up < 1.0:
            reasons.append("BIND9 Secondary indisponible")
            severity = "err"
        err_pct = _safe_float(row.get("unbound_error_percent"))
        if err_pct is not None and err_pct > 0.0:
            reasons.append(f"Erreurs DNS {err_pct:.1f}%")
            if err_pct >= 20.0:
                severity = "err"
        sf_pct = _safe_float(row.get("unbound_servfail_percent"))
        if sf_pct is not None and sf_pct > 0.0:
            reasons.append(f"SERVFAIL {sf_pct:.1f}%")
            if sf_pct >= 15.0:
                severity = "err"
        nx_pct = _safe_float(row.get("unbound_nxdomain_percent"))
        if nx_pct is not None and nx_pct >= 25.0:
            reasons.append(f"NXDOMAIN élevé {nx_pct:.1f}%")

        if reasons:
            events.append({
                "timestamp": row.get("timestamp"),
                "severity": severity,
                "reasons": reasons,
                "qps": _safe_float(row.get("unbound_query_rate_per_sec")),
                "latency_ms": _safe_float(row.get("unbound_avg_latency_ms")),
                "error_percent": err_pct,
                "servfail_percent": sf_pct,
                "nxdomain_percent": nx_pct,
                "resolver_cpu": _safe_float(row.get("resolver_cpu_usage_percent")),
            })

    return {
        "source": source_label,
        "total_windows_inspected": len(rows),
        "degradation_count": len(events),
        "events": list(reversed(events[-60:])),
    }


def get_degradation_periods() -> Dict[str, Any]:
    """Inspect live VM ``dns_dataset_prepared.csv`` (fallback: historical prepared CSV) for degradations."""
    try:
        csv_text = vm_service.run(
            "supervision",
            "tail -n 121 /home/vagrant/dns-supervision/data/dns_dataset_prepared.csv",
            timeout=15,
        )
        # Ensure header is present if tail truncated it
        header = vm_service.run(
            "supervision",
            "head -n 1 /home/vagrant/dns-supervision/data/dns_dataset_prepared.csv",
            timeout=10,
        ).strip()
        lines = [ln for ln in csv_text.splitlines() if ln.strip()]
        if lines and lines[0].strip() != header:
            lines.insert(0, header)
        rows = list(csv.DictReader(lines))
        return detect_degradation_periods_from_rows(rows, "live_vm:/home/vagrant/dns-supervision/data/dns_dataset_prepared.csv")
    except RuntimeError as exc:
        return {
            "source": "unavailable",
            "total_windows_inspected": 0,
            "degradation_count": 0,
            "events": [],
            "error": str(exc),
        }


def export_supervision_data(kind: str, fmt: str = "json", campaigns_dir: Path = LIVE_CAMPAIGNS_DIR) -> tuple[str, str, str]:
    """Export supervision/campaign data as CSV or JSON for reports.

    Returns ``(content_text, mimetype, filename)``.
    """
    if fmt not in ("json", "csv"):
        raise ValueError(f"Format d'export non supporté : {fmt!r}")
    if kind not in ("campaigns", "live_prepared", "prometheus"):
        raise ValueError(f"Type d'export non supporté : {kind!r}")

    if kind == "campaigns":
        data = get_campaigns_comparison(campaigns_dir=campaigns_dir)
        if fmt == "json":
            return json.dumps(data, indent=2, ensure_ascii=False), "application/json", "dns_campaigns_report.json"
        buf = io.StringIO()
        cols = [
            "campaign_id", "recorded_at", "transport", "dnssec", "qtype",
            "windows_count", "total_queries", "avg_latency_ms", "avg_qps",
            "avg_response_size", "nxdomain_count", "servfail_count", "error_count",
        ]
        writer = csv.DictWriter(buf, fieldnames=cols)
        writer.writeheader()
        for c in data["campaigns"]:
            p = c.get("params") or {}
            writer.writerow({
                "campaign_id": c.get("campaign_id"),
                "recorded_at": c.get("recorded_at"),
                "transport": p.get("transport"),
                "dnssec": p.get("dnssec"),
                "qtype": p.get("qtype"),
                "windows_count": c.get("windows_count"),
                "total_queries": c.get("total_queries"),
                "avg_latency_ms": c.get("avg_latency_ms"),
                "avg_qps": c.get("avg_qps"),
                "avg_response_size": c.get("avg_response_size"),
                "nxdomain_count": c.get("nxdomain_count"),
                "servfail_count": c.get("servfail_count"),
                "error_count": c.get("error_count"),
            })
        return buf.getvalue(), "text/csv", "dns_campaigns_report.csv"

    if kind == "live_prepared":
        raw_csv = vm_service.run(
            "supervision",
            "cat /home/vagrant/dns-supervision/data/dns_dataset_prepared.csv",
            timeout=25,
        )
        if fmt == "csv":
            return raw_csv, "text/csv", "dns_dataset_prepared_live.csv"
        rows = list(csv.DictReader(raw_csv.splitlines()))
        return json.dumps({"source": "live_vm", "rows": rows}, indent=2, ensure_ascii=False), "application/json", "dns_dataset_prepared_live.json"

    overview = get_supervision_overview()
    if fmt == "json":
        return json.dumps(overview, indent=2, ensure_ascii=False), "application/json", "prometheus_snapshot.json"
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["metric", "value"])
    for k, v in (overview.get("metrics") or {}).items():
        writer.writerow([k, v])
    return buf.getvalue(), "text/csv", "prometheus_snapshot.csv"
