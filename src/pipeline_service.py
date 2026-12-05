"""pipeline_service.py

Verifiable 11-step End-to-End Pipeline connecting all 8 tasks of the DNS lab:
  1. vms_ready          -> Check (and optionally start) core Vagrant VMs
  2. dns_services       -> Verify BIND9 Primary/Secondary, Unbound, and live dig
  3. scenario_campaign  -> Run scripts/run_dns_scenario.py on client VM
  4. prometheus_collect -> Wait for Prometheus scrape & run scripts/collect_data.py
  5. prepare_data       -> Run scripts/prepare_ml_dataset.py + validate_data + sklearn check
  6. ml_detect          -> Run existing model via final/src/detect.py (no retraining)
  7. alerts_generated   -> Inspect generated alerts.json (never fabricates anomalies)
  8. relay_alerts       -> Relay real alerts via agent-ia/agent/relay_alerts.py
  9. agent_analyze      -> Analyze relayed alerts & compute dry-run proposals
 10. human_validation   -> Pause for explicit human Approve/Refuse decisions
 11. history_recorded   -> Persist dry-run decisions & archive completed alerts
"""

from __future__ import annotations

import csv
import json
import shlex
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = BASE_DIR / "scripts"
LIVE_CAMPAIGNS_DIR = BASE_DIR / "data" / "live_campaigns"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import prepare_ml_dataset  # noqa: E402
from dns_resolver import is_valid_domain, resolve_domain_on_vm  # noqa: E402
from ml_agent_service import (  # noqa: E402
    AgentIAService,
    run_ml_detection,
    validate_ml_dataset_file,
)
from supervision_service import (  # noqa: E402
    _ALLOWED_SCENARIO_QTYPES,
    _ALLOWED_SCENARIO_TRANSPORTS,
    _ALLOWED_SOURCE_VMS,
    fetch_live_prepared_csv,
    record_campaign_summary,
    run_scenario_with_ntp_retry,
)
from ui_service import check_dns_services_status, check_vagrant_statuses  # noqa: E402
from vm_service import vm_service  # noqa: E402

CORE_VMS = ("router", "primary", "secondary", "resolver", "client", "supervision")
_ALLOWED_CAPTURE_MODES = frozenset({"auto", "interactive"})
_RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

PIPELINE_STEP_DEFS = [
    ("vms_ready", "1. Démarrer / vérifier le laboratoire"),
    ("dns_services", "2. Vérifier les services DNS"),
    ("scenario_campaign", "3. Lancer une campagne de requêtes"),
    ("prometheus_collect", "4. Collecter les métriques Prometheus"),
    ("prepare_data", "5. Préparer et valider les données ML"),
    ("ml_detect", "6. Exécuter le modèle ML existant"),
    ("alerts_generated", "7. Générer les alertes réelles"),
    ("relay_alerts", "8. Transmettre au relais"),
    ("agent_analyze", "9. Analyser par l'Agent IA"),
    ("human_validation", "10. Validation humaine (dry-run)"),
    ("history_recorded", "11. Enregistrer dans l'historique"),
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def prepare_ml_from_live_data(
    run_dir: Path,
    supervision_csv: Path,
    scenario_csv: Path,
    max_offset_seconds: float = 1.5,
) -> Dict[str, Any]:
    """Run ``prepare_ml_dataset.build_ml_dataset`` and validate compatibility with Task 7."""
    sup_df = pd.read_csv(supervision_csv)
    scen_df = pd.read_csv(scenario_csv)
    trace_out: List[Dict[str, Any]] = []
    used_offset = max_offset_seconds
    valid_df, rejected = prepare_ml_dataset.build_ml_dataset(
        sup_df,
        scenario_df=scen_df,
        step=15,
        max_offset_seconds=used_offset,
        allow_missing_response_size=True,
        trace_out=trace_out,
    )
    # Absorb minor VirtualBox Prometheus scrape jitter (1.5-4.0s) without jumping a 15s boundary
    if len(valid_df) == 0 and used_offset < 4.0 and rejected:
        retry_trace: List[Dict[str, Any]] = []
        retry_valid, retry_rejected = prepare_ml_dataset.build_ml_dataset(
            sup_df,
            scenario_df=scen_df,
            step=15,
            max_offset_seconds=4.0,
            allow_missing_response_size=True,
            trace_out=retry_trace,
        )
        if len(retry_valid) > 0:
            used_offset = 4.0
            valid_df, rejected, trace_out = retry_valid, retry_rejected, retry_trace

    ml_csv = run_dir / "ml_ready.csv"
    report_path = run_dir / "ml_adapter_report.json"
    run_dir.mkdir(parents=True, exist_ok=True)
    valid_df.to_csv(ml_csv, index=False)

    report = {
        "supervision_csv": str(supervision_csv),
        "scenario_csv": str(scenario_csv),
        "max_offset_seconds": used_offset,
        "accepted_rows": int(len(valid_df)),
        "rejected_rows": int(len(rejected)),
        "matched_windows": trace_out,
        "rejected_details": rejected,
    }
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    validation = validate_ml_dataset_file(ml_csv, model_key="lab_without_memory_usage")
    preview_rows = json.loads(valid_df.head(6).to_json(orient="records", date_format="iso"))
    return {
        "ml_csv": str(ml_csv),
        "report_path": str(report_path),
        "accepted_rows": int(len(valid_df)),
        "rejected_rows": int(len(rejected)),
        "rejected_details": rejected,
        "matched_windows": trace_out,
        "ml_rows_preview": preview_rows,
        "validation": validation,
    }


class PipelineManager:
    """Thread-safe manager for full 11-step verifiable lab pipeline runs."""

    def __init__(
        self,
        agent_service: Optional[AgentIAService] = None,
        campaigns_dir: Path = LIVE_CAMPAIGNS_DIR,
    ):
        self._agent = agent_service or AgentIAService()
        self._campaigns_dir = Path(campaigns_dir)
        self._runs: Dict[str, Dict[str, Any]] = {}
        self._interactive_events: Dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    def start_pipeline(
        self,
        *,
        transport: str = "classic",
        dnssec: int = 0,
        duration: int = 30,
        qps: float = 4.0,
        qtype: str = "A",
        unique_pool: int = 6,
        nxdomain_ratio: float = 0.2,
        random_subdomain: bool = False,
        source_vm: str = "client",
        capture_mode: str = "auto",
        auto_start_vms: bool = False,
        confirmed: bool = False,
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
        mode = (capture_mode or "auto").strip().lower()
        if mode not in _ALLOWED_CAPTURE_MODES:
            raise ValueError(f"Mode d'étape 3 non autorisé : {capture_mode!r}")
        ds = int(dnssec)
        if ds not in (0, 1):
            raise ValueError("dnssec doit valoir 0 ou 1")
        qt = (qtype or "A").strip().upper()
        if qt not in _ALLOWED_SCENARIO_QTYPES:
            raise ValueError(f"Type DNS non autorisé : {qtype!r}")
        dur = max(15, min(90, int(duration)))
        qps_val = max(1.0, min(20.0, float(qps)))
        pool = max(1, min(100, int(unique_pool)))
        nx_ratio = max(0.0, min(1.0, float(nxdomain_ratio)))
        if auto_start_vms and not confirmed:
            raise ValueError("Confirmation requise pour démarrer automatiquement les VMs manquantes.")

        run_id = "pipe_" + uuid.uuid4().hex[:10]
        params = {
            "transport": tr,
            "dnssec": ds,
            "duration": dur,
            "qps": qps_val,
            "qtype": qt,
            "unique_pool": pool,
            "nxdomain_ratio": nx_ratio,
            "random_subdomain": bool(random_subdomain),
            "source_vm": src_vm,
            "capture_mode": mode,
            "auto_start_vms": bool(auto_start_vms),
        }
        steps = [
            {
                "id": sid,
                "label": label,
                "status": "pending",
                "message": "En attente",
                "started_at": None,
                "finished_at": None,
                "details": None,
            }
            for sid, label in PIPELINE_STEP_DEFS
        ]
        run_obj = {
            "run_id": run_id,
            "status": "running",
            "started_at": _utc_now(),
            "finished_at": None,
            "params": params,
            "steps": steps,
            "current_step": "vms_ready",
            "error": None,
            "failed_step": None,
            "artifacts": {},
            "interactive_queries": [],
            "pending_alerts": [],
            "relayed_filename": None,
        }
        with self._lock:
            self._runs[run_id] = run_obj
            self._interactive_events[run_id] = threading.Event()

        t = threading.Thread(target=self._execute_run, args=(run_id,), daemon=True)
        t.start()
        return self.get_run(run_id)  # type: ignore[return-value]

    @staticmethod
    def _collect_prometheus_csv(
        params: Dict[str, Any],
        last_win_end_ts: Optional[float],
        sup_csv: Path,
    ) -> tuple[int, List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Wait for Prometheus scrape + 15s collect_data.py grid and fetch prepared CSV."""
        if last_win_end_ts is not None:
            deadline = time.monotonic() + 28.0
            grid_end_ts = ((int(last_win_end_ts) // 15) + 1) * 15
            while time.monotonic() < deadline:
                rc_ts, out_ts, _ = vm_service.run_allow_nonzero(
                    "supervision",
                    "python3 -c \"import json,time,urllib.request; "
                    "r=json.loads(urllib.request.urlopen('http://localhost:9090/api/v1/query?query=max(timestamp(unbound_queries_total))',timeout=4).read()); "
                    "res=r['data']['result']; print(res[0]['value'][1] if res else '0', int(time.time()))\"",
                    timeout=10,
                )
                scrape_ts = 0.0
                vm_now = time.time()
                if rc_ts == 0 and out_ts.strip():
                    parts_ts = out_ts.strip().split()
                    try:
                        scrape_ts = float(parts_ts[0])
                    except (ValueError, IndexError):
                        scrape_ts = 0.0
                    if len(parts_ts) >= 2:
                        try:
                            vm_now = float(parts_ts[1])
                        except ValueError:
                            pass
                if scrape_ts >= last_win_end_ts - 0.5 and vm_now >= grid_end_ts:
                    break
                time.sleep(2.0)

        collect_window = max(300, int(params["duration"]) + 120)
        rc_c, out_c, err_c = vm_service.run_allow_nonzero(
            "supervision",
            f"python3 /vagrant/scripts/collect_data.py --data-dir /home/vagrant/dns-supervision/data --window {collect_window} --step 15",
            timeout=60,
        )
        if rc_c != 0:
            raise RuntimeError(err_c or out_c or f"collect_data.py a échoué (code {rc_c})")
        fetch_live_prepared_csv(sup_csv)
        sup_rows: List[Dict[str, Any]] = []
        if sup_csv.is_file():
            with sup_csv.open("r", encoding="utf-8", errors="replace", newline="") as sfh:
                sup_rows = list(csv.DictReader(sfh))
        complete_sup = [
            r for r in sup_rows
            if (r.get("timestamp") or "").strip() and (r.get("unbound_query_rate_per_sec") or "").strip() != ""
        ]
        recent_sup = [
            {
                "timestamp": r.get("prom_window_end") or r.get("timestamp"),
                "unbound_qps": r.get("unbound_query_rate_per_sec"),
                "nxdomain_pct": r.get("unbound_nxdomain_percent"),
                "servfail_pct": r.get("unbound_servfail_percent"),
                "error_pct": r.get("unbound_error_percent"),
                "cpu_pct": r.get("resolver_cpu_usage_percent"),
                "ram_pct": r.get("resolver_memory_usage_percent"),
            }
            for r in (complete_sup or sup_rows)[-4:]
        ]
        return collect_window, sup_rows, recent_sup

    @staticmethod
    def _bucket_interactive_queries(
        run_id: str,
        params: Dict[str, Any],
        user_queries: List[Dict[str, Any]],
        sup_rows: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """Aggregate real user-triggered DNS queries onto Prometheus 15s scrape windows."""
        prom_buckets: List[Dict[str, Any]] = []
        for r in sup_rows:
            p_s = (r.get("prom_window_start") or "").strip()
            p_e = (r.get("prom_window_end") or "").strip()
            if not p_s or not p_e:
                continue
            try:
                ts_s = datetime.fromisoformat(p_s.replace("Z", "+00:00")).timestamp()
                ts_e = datetime.fromisoformat(p_e.replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
            if ts_e > ts_s:
                prom_buckets.append({"p_s": p_s, "p_e": p_e, "ts_s": ts_s, "ts_e": ts_e, "qs": []})

        if not prom_buckets:
            raise RuntimeError("Aucune fenêtre prom_window_start/prom_window_end valide trouvée dans Prometheus.")

        for q in user_queries:
            q_ts = float(q["sent_at"])
            matched = next((b for b in prom_buckets if b["ts_s"] <= q_ts <= b["ts_e"]), None)
            if matched is None:
                best = min(prom_buckets, key=lambda b: min(abs(q_ts - b["ts_s"]), abs(q_ts - b["ts_e"])))
                if min(abs(q_ts - best["ts_s"]), abs(q_ts - best["ts_e"])) <= 1.5:
                    matched = best
            if matched is not None:
                matched["qs"].append(q)

        active = [b for b in prom_buckets if b["qs"]]
        if not active:
            raise RuntimeError(
                "Les requêtes manuelles n'ont pas encore pu être alignées sur une fenêtre Prometheus complète."
            )

        out_rows: List[Dict[str, Any]] = []
        for b in active:
            qs = b["qs"]
            win_sec = max(1.0, b["ts_e"] - b["ts_s"])
            tot = len(qs)
            uniq = len({q["domain"] for q in qs})
            lats = [float(q["latency_ms"]) for q in qs if q.get("latency_ms") is not None]
            sizes = [float(q["size_bytes"]) for q in qs if q.get("size_bytes") is not None]
            noerr = sum(1 for q in qs if q.get("rcode") == 0)
            nxd = sum(1 for q in qs if q.get("rcode") == 3)
            servf = sum(1 for q in qs if q.get("rcode") == 2)
            errc = sum(1 for q in qs if q.get("error") or q.get("rcode") not in (0, 2, 3))
            ad_c = sum(1 for q in qs if q.get("ad_flag"))
            tr_used = qs[-1].get("transport") or params["transport"]
            ds_used = int(qs[-1].get("dnssec", params["dnssec"]))
            out_rows.append({
                "timestamp": b["p_e"],
                "window_start": b["p_s"],
                "window_end": b["p_e"],
                "window_seconds": round(win_sec, 3),
                "prom_synced": "True",
                "clock_offset_s": "0.0",
                "scenario_id": run_id,
                "transport": tr_used,
                "dnssec": str(ds_used),
                "dnssec_ad_count": str(ad_c),
                "dnssec_ad_ratio": str(round(ad_c / tot, 6)),
                "dnssec_validation_state": "validated" if ds_used and ad_c > 0 else "not_requested",
                "total_queries": str(tot),
                "unique_domains": str(uniq),
                "unique_domain_ratio": str(round(uniq / tot, 6)),
                "client_query_rate": str(round(tot / win_sec, 4)),
                "client_avg_latency_ms": str(round(sum(lats) / len(lats), 3)) if lats else "0.0",
                "avg_response_size": str(round(sum(sizes) / len(sizes), 3)) if sizes else "",
                "client_noerror_count": str(noerr),
                "client_nxdomain_count": str(nxd),
                "client_servfail_count": str(servf),
                "client_error_count": str(errc),
            })
        return out_rows

    def send_interactive_queries(
        self,
        run_id: str,
        *,
        domain: str,
        rdtype: str = "A",
        transport: Optional[str] = None,
        dnssec: Optional[int] = None,
        count: int = 1,
        random_subdomain: bool = False,
    ) -> Dict[str, Any]:
        """Send 1..50 real DNS queries from the run's source VM during interactive Step 3."""
        with self._lock:
            run = self._runs.get(run_id)
            if not run:
                raise FileNotFoundError(f"Pipeline introuvable : {run_id}")
            if run["status"] != "awaiting_user_queries":
                raise RuntimeError(f"Ce run n'est pas en attente de requêtes manuelles (état : {run['status']}).")
            params = dict(run["params"])

        dom = (domain or "").strip()
        if not is_valid_domain(dom):
            raise ValueError(f"Nom de domaine invalide : {domain!r}")
        qt = (rdtype or "A").strip().upper()
        if qt not in _ALLOWED_SCENARIO_QTYPES:
            raise ValueError(f"Type DNS non autorisé : {rdtype!r}")
        src_vm = params.get("source_vm", "client")
        tr = (transport or params["transport"]).strip().lower()
        if tr not in _ALLOWED_SCENARIO_TRANSPORTS:
            raise ValueError(f"Transport non autorisé : {tr!r}")
        if src_vm == "attacker" and tr == "doh":
            raise ValueError("DoH non disponible sur attacker (utilisez classic ou dot, ou la VM client).")
        ds = int(params["dnssec"] if dnssec is None else dnssec)
        if ds not in (0, 1):
            raise ValueError("dnssec doit valoir 0 ou 1")
        cnt = max(1, min(50, int(count)))

        cfg_json = json.dumps({
            "domain": dom,
            "rdtype": qt,
            "transport": tr,
            "dnssec": ds,
            "count": cnt,
            "random_subdomain": bool(random_subdomain),
        })
        py_snippet = "\n".join([
            "import json, random, socket, string, sys, time",
            "sys.path.insert(0, '/vagrant/scripts')",
            "import run_dns_scenario as rds",
            f"cfg = json.loads({cfg_json!r})",
            "qtype_code = rds.QTYPE_MAP[cfg['rdtype']]",
            "ca = '/vagrant/dot-doh-certificats/pki/ca.crt' if cfg['transport'] in ('dot','doh') else None",
            "host = 'resolver.lab.test' if cfg['transport'] in ('dot','doh') else None",
            "out = []",
            "with rds.create_session(cfg['transport'], '10.10.10.20', ca_file=ca, tls_hostname=host) as sess:",
            "  if cfg['transport'] == 'dot' and hasattr(sess, '_connect'):",
            "    sess._connect(4.0)",
            "    try: sess._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)",
            "    except Exception: pass",
            "  elif cfg['transport'] == 'doh' and hasattr(sess, '_client'):",
            "    try: sess._client.get('https://10.10.10.20/', extensions=getattr(sess, '_extensions', None), timeout=2.0)",
            "    except Exception: pass",
            "  for _ in range(cfg['count']):",
            "    qname = (''.join(random.choices(string.ascii_lowercase + string.digits, k=8)) + '.' + cfg['domain'].lstrip('.')) if cfg['random_subdomain'] else cfg['domain']",
            "    txid = random.randint(0, 65535)",
            "    pkt = rds.build_dns_query(qname, qtype=qtype_code, dnssec_ok=bool(cfg['dnssec']), txid=txid)",
            "    sent_at = time.time()",
            "    t0 = time.perf_counter()",
            "    try:",
            "      raw = sess.send(pkt, timeout=4.0)",
            "      lat = round((time.perf_counter() - t0) * 1000.0, 2)",
            "      parsed = rds.parse_dns_response(raw, expected_txid=txid)",
            "      out.append({'domain': qname, 'rdtype': cfg['rdtype'], 'transport': cfg['transport'], 'dnssec': cfg['dnssec'], 'sent_at': sent_at, 'latency_ms': lat, 'rcode': parsed['rcode'], 'ad_flag': parsed['ad_flag'], 'size_bytes': parsed['size_bytes'], 'error': None})",
            "    except Exception as exc:",
            "      lat = round((time.perf_counter() - t0) * 1000.0, 2)",
            "      out.append({'domain': qname, 'rdtype': cfg['rdtype'], 'transport': cfg['transport'], 'dnssec': cfg['dnssec'], 'sent_at': sent_at, 'latency_ms': lat, 'rcode': -1, 'ad_flag': False, 'size_bytes': None, 'error': str(exc)})",
            "    if cfg['count'] > 1: time.sleep(0.03)",
            "print(json.dumps(out))",
        ])
        raw_out = vm_service.run(src_vm, f"python3 -c {shlex.quote(py_snippet)}", timeout=45)
        batch = json.loads(raw_out)
        for rec in batch:
            rec["rcode_name"] = "ERROR" if rec.get("error") else _RCODE_NAMES.get(rec.get("rcode"), f"RCODE_{rec.get('rcode')}")
            rec["sent_iso"] = datetime.fromtimestamp(float(rec["sent_at"]), tz=timezone.utc).isoformat(timespec="seconds")

        with self._lock:
            run = self._runs[run_id]
            run["interactive_queries"].extend(batch)
            all_qs = list(run["interactive_queries"])

        self._set_step(
            run_id,
            "scenario_campaign",
            "running",
            f"Mode interactif : {len(all_qs)} requête(s) envoyée(s) depuis {src_vm}. Clôturez pour lancer l'analyse.",
            details={
                "interactive_mode": True,
                "source_vm": src_vm,
                "queries_count": len(all_qs),
                "queries_preview": all_qs[-25:],
            },
        )
        return {"sent": batch, "total_queries": len(all_qs), "run": self.get_run(run_id)}

    def finish_interactive_queries(self, run_id: str) -> Dict[str, Any]:
        """Close interactive Step 3 window and resume Steps 4 -> 11 on real user queries."""
        with self._lock:
            run = self._runs.get(run_id)
            if not run:
                raise FileNotFoundError(f"Pipeline introuvable : {run_id}")
            if run["status"] != "awaiting_user_queries":
                raise RuntimeError(f"Ce run n'attend pas de clôture interactive (état : {run['status']}).")
            if not run.get("interactive_queries"):
                raise ValueError("Envoyez au moins une requête DNS avant de clôturer la fenêtre.")
            run["status"] = "running"
            ev = self._interactive_events.get(run_id)
        self._set_step(
            run_id,
            "scenario_campaign",
            "running",
            "Clôture de la fenêtre interactive et alignement sur le scrape Prometheus...",
        )
        if ev is not None:
            ev.set()
        return self.get_run(run_id)  # type: ignore[return-value]

    def _set_step(
        self,
        run_id: str,
        step_id: str,
        status: str,
        message: str,
        details: Any = None,
    ) -> None:
        with self._lock:
            run = self._runs[run_id]
            run["current_step"] = step_id
            for st in run["steps"]:
                if st["id"] == step_id:
                    if status == "running" and st["started_at"] is None:
                        st["started_at"] = _utc_now()
                    if status in ("completed", "error", "skipped"):
                        st["finished_at"] = _utc_now()
                    st["status"] = status
                    st["message"] = message
                    if details is not None:
                        st["details"] = details
                    break

    def _fail_run(self, run_id: str, step_id: str, err: str) -> None:
        self._set_step(run_id, step_id, "error", err)
        with self._lock:
            run = self._runs[run_id]
            run["status"] = "error"
            run["failed_step"] = step_id
            run["error"] = err
            run["finished_at"] = _utc_now()

    def _execute_run(self, run_id: str) -> None:
        with self._lock:
            params = dict(self._runs[run_id]["params"])
        run_dir = self._campaigns_dir / run_id
        run_dir.mkdir(parents=True, exist_ok=True)

        # ------------------------------------------------------------------
        # Step 1: VMs ready
        # ------------------------------------------------------------------
        required_vms = list(CORE_VMS)
        if params.get("source_vm") == "attacker" and "attacker" not in required_vms:
            required_vms.append("attacker")
        self._set_step(
            run_id,
            "vms_ready",
            "running",
            f"Vérification de l'état des {len(required_vms)} VMs requises...",
        )
        try:
            st = check_vagrant_statuses(timeout=45)
            if not st.get("ok"):
                raise RuntimeError(st.get("error") or "Impossible d'interroger vagrant status.")
            vms_map = st.get("vms", {})
            not_running = [vm for vm in required_vms if vms_map.get(vm) != "running"]
            if not_running and params.get("auto_start_vms"):
                self._set_step(
                    run_id,
                    "vms_ready",
                    "running",
                    f"Démarrage idempotent des VMs manquantes : {', '.join(not_running)}...",
                )
                proc = subprocess.run(
                    ["vagrant", "up", *not_running],
                    cwd=str(BASE_DIR),
                    capture_output=True,
                    text=True,
                    timeout=360,
                    check=False,
                )
                if proc.returncode != 0:
                    raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "Échec vagrant up")
                st = check_vagrant_statuses(timeout=45)
                vms_map = st.get("vms", {})
                not_running = [vm for vm in required_vms if vms_map.get(vm) != "running"]

            if not_running:
                raise RuntimeError(
                    f"VMs non démarrées : {', '.join(not_running)}. "
                    "Démarrez-les depuis Automatisation ou activez l'option de démarrage."
                )
            self._set_step(
                run_id,
                "vms_ready",
                "completed",
                f"{len(required_vms)} / {len(required_vms)} VMs requises opérationnelles.",
                details={"vms": {vm: vms_map.get(vm) for vm in required_vms}},
            )
        except Exception as exc:
            self._fail_run(run_id, "vms_ready", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 2: DNS services check
        # ------------------------------------------------------------------
        self._set_step(run_id, "dns_services", "running", "Vérification BIND9 Primary/Secondary, Unbound et résolution...")
        try:
            svc = check_dns_services_status()
            svcs = svc.get("services", {})
            inactive = [k for k in ("primary", "secondary", "resolver") if not (svcs.get(k) or {}).get("active")]
            if inactive:
                raise RuntimeError(f"Services DNS inactifs : {', '.join(inactive)}")
            dig_res = resolve_domain_on_vm("www.lab.test", vm="client", rdtype="A", nameserver="10.10.10.20")
            if dig_res.get("status") != "success":
                raise RuntimeError(dig_res.get("error") or "Échec de résolution test www.lab.test")
            self._set_step(
                run_id,
                "dns_services",
                "completed",
                f"BIND9 & Unbound actifs — www.lab.test → {', '.join(dig_res.get('addresses', []))}",
                details={"services": svcs, "probe_dns": dig_res},
            )
        except Exception as exc:
            self._fail_run(run_id, "dns_services", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 3: Scenario campaign (automated OR interactive user queries)
        # ------------------------------------------------------------------
        src_vm = params.get("source_vm", "client")
        max_offset = "1.2" if src_vm == "attacker" else "0.5"
        remote_csv = f"/tmp/t6_pipe_{run_id}.csv"
        scenario_csv = run_dir / "client_scenario.csv"
        sup_csv = run_dir / "supervision_prepared.csv"
        last_win_end_ts: Optional[float] = None
        precollected_sup: Optional[tuple[int, List[Dict[str, Any]], List[Dict[str, Any]]]] = None
        try:
            if params.get("capture_mode") == "interactive":
                with self._lock:
                    self._runs[run_id]["status"] = "awaiting_user_queries"
                    ev = self._interactive_events[run_id]
                self._set_step(
                    run_id,
                    "scenario_campaign",
                    "running",
                    f"Mode interactif prêt sur {src_vm} : envoyez vos requêtes DNS ci-dessous puis cliquez sur « Clôturer la fenêtre ».",
                    details={"interactive_mode": True, "source_vm": src_vm, "queries_count": 0, "queries_preview": []},
                )
                if not ev.wait(timeout=600):
                    raise RuntimeError("Délai d'attente de 10 min dépassé en mode interactif.")

                with self._lock:
                    user_qs = list(self._runs[run_id]["interactive_queries"])
                if not user_qs:
                    raise RuntimeError("Aucune requête envoyée pendant la fenêtre interactive.")

                last_q_ts = max(float(q["sent_at"]) for q in user_qs)
                precollected_sup = self._collect_prometheus_csv(params, last_q_ts, sup_csv)
                _, sup_rows_pre, _ = precollected_sup
                windows = self._bucket_interactive_queries(run_id, params, user_qs, sup_rows_pre)
                fieldnames = list(windows[0].keys())
                with scenario_csv.open("w", encoding="utf-8", newline="") as cfh:
                    writer = csv.DictWriter(cfh, fieldnames=fieldnames)
                    writer.writeheader()
                    writer.writerows(windows)
            else:
                self._set_step(
                    run_id,
                    "scenario_campaign",
                    "running",
                    f"Exécution sur {src_vm} ({params['transport']}, {params['duration']}s, {params['qps']} req/s)...",
                )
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
                    f"--scenario-id {shlex.quote(run_id)}",
                    f"--output {shlex.quote(remote_csv)}",
                ]
                if params["transport"] in ("dot", "doh"):
                    parts.append("--ca-file /vagrant/dot-doh-certificats/pki/ca.crt")
                    parts.append("--tls-hostname resolver.lab.test")
                if params["random_subdomain"]:
                    parts.append("--random-subdomain")
                if params["dnssec"] == 1:
                    parts.append("--dnssec-mode-verified")

                cmd = " ".join(parts)
                rc, out, err = run_scenario_with_ntp_retry(
                    src_vm, cmd, timeout=params["duration"] + 50
                )
                if rc != 0:
                    raise RuntimeError(err or out or f"run_dns_scenario.py a échoué sur {src_vm} (code {rc})")

                csv_text = vm_service.run(src_vm, f"cat {shlex.quote(remote_csv)}", timeout=15)
                scenario_csv.write_text(csv_text + ("\n" if csv_text and not csv_text.endswith("\n") else ""), encoding="utf-8")
                windows = list(csv.DictReader(csv_text.splitlines()))
                if not windows:
                    raise RuntimeError("Le scénario n'a produit aucune fenêtre dans le CSV client.")

            record_campaign_summary(run_id, params, windows, scenario_csv, campaigns_dir=self._campaigns_dir)
            last_end_str = windows[-1].get("window_end") or windows[-1].get("timestamp")
            if last_end_str:
                last_win_end_ts = datetime.fromisoformat(str(last_end_str).replace("Z", "+00:00")).timestamp()
            total_q = sum(int(float(w.get("total_queries") or 0)) for w in windows)
            avg_lat = round(
                sum(float(w.get("client_avg_latency_ms") or 0) for w in windows) / len(windows),
                2,
            )
            avg_qps = round(
                sum(float(w.get("client_query_rate") or 0) for w in windows) / len(windows),
                2,
            )
            total_nx = sum(int(float(w.get("client_nxdomain_count") or 0)) for w in windows)
            total_ad = sum(int(float(w.get("dnssec_ad_count") or 0)) for w in windows)
            total_err = sum(
                int(float(w.get("client_error_count") or 0)) + int(float(w.get("client_servfail_count") or 0))
                for w in windows
            )
            self._set_step(
                run_id,
                "scenario_campaign",
                "completed",
                f"{len(windows)} fenêtre(s) de 15 s générée(s) depuis {src_vm} ({total_q} req., latence moy. {avg_lat} ms).",
                details={
                    "source_vm": src_vm,
                    "interactive_mode": params.get("capture_mode") == "interactive",
                    "windows_count": len(windows),
                    "total_queries": total_q,
                    "avg_latency_ms": avg_lat,
                    "avg_qps": avg_qps,
                    "total_nxdomain": total_nx,
                    "total_ad": total_ad,
                    "total_errors": total_err,
                    "windows_preview": windows[:8],
                    "scenario_csv": str(scenario_csv),
                },
            )
        except Exception as exc:
            self._fail_run(run_id, "scenario_campaign", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 4: Wait for Prometheus scrape & collect_data.py
        # ------------------------------------------------------------------
        self._set_step(
            run_id,
            "prometheus_collect",
            "running",
            "Attente du scrape Prometheus puis exécution de collect_data.py...",
        )
        try:
            if precollected_sup is not None:
                collect_window, sup_rows, recent_sup = precollected_sup
            else:
                collect_window, sup_rows, recent_sup = self._collect_prometheus_csv(
                    params, last_win_end_ts, sup_csv
                )
            self._set_step(
                run_id,
                "prometheus_collect",
                "completed",
                f"Métriques Prometheus collectées ({len(sup_rows)} fenêtre(s) sur {collect_window} s).",
                details={
                    "supervision_csv": str(sup_csv),
                    "rows_count": len(sup_rows),
                    "recent_windows": recent_sup,
                },
            )
        except Exception as exc:
            self._fail_run(run_id, "prometheus_collect", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 5: Prepare & validate ML dataset (prepare_ml_dataset.py)
        # ------------------------------------------------------------------
        self._set_step(
            run_id,
            "prepare_data",
            "running",
            "Alignement Prometheus ↔ scénario client et validation du schéma 12 colonnes...",
        )
        try:
            prep = prepare_ml_from_live_data(run_dir, sup_csv, scenario_csv)
            if prep["accepted_rows"] == 0 or not prep["validation"]["valid"]:
                reasons_preview = "; ".join(
                    str(r.get("reasons")) for r in prep.get("rejected_details", [])[:3]
                )
                err_txt = "; ".join(prep["validation"].get("errors") or [])
                raise RuntimeError(
                    f"Aucune fenêtre valide après alignement (rejetées: {prep['rejected_rows']}). "
                    f"Détails: {reasons_preview or err_txt}"
                )
            self._set_step(
                run_id,
                "prepare_data",
                "completed",
                f"{prep['accepted_rows']} fenêtre(s) validée(s) ({prep['rejected_rows']} rejetée(s)), schéma Tâche 7 OK.",
                details=prep,
            )
        except Exception as exc:
            self._fail_run(run_id, "prepare_data", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 6: Execute existing ML model (detect.py)
        # ------------------------------------------------------------------
        self._set_step(
            run_id,
            "ml_detect",
            "running",
            "Exécution du modèle LOF existant (final/src/detect.py, sans réentraînement)...",
        )
        try:
            ml_res = run_ml_detection(
                dataset_key=f"live:{run_id}",
                model_key="lab_without_memory_usage",
                out_dir_override=run_dir / "ml_out",
                campaigns_dir=self._campaigns_dir,
            )
            with self._lock:
                self._runs[run_id]["artifacts"]["ml_run"] = {
                    k: v for k, v in ml_res.items() if k != "alerts"
                }
            det_preview: List[Dict[str, Any]] = []
            det_path = Path(ml_res.get("detections_path") or "")
            if det_path.is_file():
                with det_path.open("r", encoding="utf-8", errors="replace", newline="") as dfh:
                    for idx_d, drow in enumerate(csv.DictReader(dfh)):
                        if idx_d >= 8:
                            break
                        det_preview.append({
                            "timestamp": drow.get("timestamp"),
                            "prediction": drow.get("prediction"),
                            "anomaly_detected": drow.get("anomaly_detected"),
                            "score": drow.get("anomaly_score"),
                            "threshold": drow.get("anomaly_threshold"),
                            "anomaly_type": drow.get("anomaly_type"),
                            "severity": drow.get("severity"),
                            "anomaly_detail": drow.get("anomaly_detail"),
                            "qps": drow.get("query_rate"),
                            "nxdomain_rate": drow.get("nxdomain_rate"),
                            "latency": drow.get("avg_latency"),
                            "cpu_usage": drow.get("cpu_usage"),
                        })
            self._set_step(
                run_id,
                "ml_detect",
                "completed",
                f"Détection terminée : {ml_res['anomalies_detected']} anomalie(s) / {ml_res['total_observations']} observation(s).",
                details={
                    "total_observations": ml_res["total_observations"],
                    "anomalies_detected": ml_res["anomalies_detected"],
                    "normal_observations": ml_res.get("normal_observations", 0),
                    "summary": ml_res["summary"],
                    "detections_preview": det_preview,
                    "alerts_path": ml_res["alerts_path"],
                },
            )
        except Exception as exc:
            self._fail_run(run_id, "ml_detect", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 7: Alerts generated
        # ------------------------------------------------------------------
        alerts_file = Path(ml_res["alerts_path"])
        alerts_list = json.loads(alerts_file.read_text(encoding="utf-8")) if alerts_file.is_file() else []
        if not alerts_list:
            self._set_step(
                run_id,
                "alerts_generated",
                "completed",
                "0 anomalie détectée sur cette campagne (trafic jugé normal par le modèle LOF).",
                details={"anomalies": 0},
            )
            for skip_id, skip_msg in (
                ("relay_alerts", "Ignoré : aucune alerte ML générée."),
                ("agent_analyze", "Ignoré : aucune alerte à analyser."),
                ("human_validation", "Ignoré : aucune validation requise."),
                ("history_recorded", "Pipeline terminé sans alerte (aucune anomalie fabriquée)."),
            ):
                self._set_step(run_id, skip_id, "skipped", skip_msg)
            with self._lock:
                self._runs[run_id]["status"] = "completed_no_alerts"
                self._runs[run_id]["finished_at"] = _utc_now()
            return

        self._set_step(
            run_id,
            "alerts_generated",
            "completed",
            f"{len(alerts_list)} alerte(s) réelle(s) générée(s) au format JSON Schema Tâche 7/8.",
            details={"anomalies": len(alerts_list), "alerts": alerts_list[:20]},
        )

        # ------------------------------------------------------------------
        # Step 8: Relay alerts
        # ------------------------------------------------------------------
        self._set_step(run_id, "relay_alerts", "running", "Transmission atomique via relay_alerts.py...")
        try:
            relay_res = self._agent.relay_from_source("", custom_path=alerts_file, allowed_base=self._campaigns_dir)
            out_file = relay_res.get("output_file")
            out_name = Path(out_file).name if out_file else None
            self._set_step(
                run_id,
                "relay_alerts",
                "completed",
                f"Relais OK : {relay_res['transmitted']} transmise(s), {relay_res['duplicates_skipped']} doublon(s).",
                details=relay_res,
            )
        except Exception as exc:
            self._fail_run(run_id, "relay_alerts", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 9: Agent IA analysis
        # ------------------------------------------------------------------
        self._set_step(run_id, "agent_analyze", "running", "Analyse des alertes relayées et génération des propositions (dry-run)...")
        try:
            state = self._agent.get_state(max_pending=200, target_filename=out_name)
            matching_pending = [
                p for p in state.get("pending_alerts", [])
                if (out_name is None or p.get("filename") == out_name)
            ]
            if not matching_pending and relay_res.get("transmitted", 0) == 0:
                self._set_step(
                    run_id,
                    "agent_analyze",
                    "completed",
                    "Toutes les alertes étaient déjà connues (déduplication SHA-256).",
                )
                self._set_step(run_id, "human_validation", "skipped", "Aucune nouvelle alerte en attente.")
                self._set_step(run_id, "history_recorded", "completed", "Déduplication vérifiée sans doublon.")
                with self._lock:
                    self._runs[run_id]["status"] = "completed"
                    self._runs[run_id]["finished_at"] = _utc_now()
                return

            self._set_step(
                run_id,
                "agent_analyze",
                "completed",
                f"{len(matching_pending)} alerte(s) analysée(s) — propositions prêtes (dry-run strict).",
                details={
                    "pending_count": len(matching_pending),
                    "filename": out_name,
                    "proposals_preview": [
                        {
                            "alert_id": p["alert"].get("alert_id"),
                            "severity": p["alert"].get("severity"),
                            "anomaly_type": p["alert"].get("anomaly_type"),
                            "protected_ip": p.get("protected_ip"),
                            "proposals": p.get("proposals", []),
                        }
                        for p in matching_pending[:10]
                    ],
                },
            )
        except Exception as exc:
            self._fail_run(run_id, "agent_analyze", str(exc))
            return

        # ------------------------------------------------------------------
        # Step 10: Awaiting Human Validation
        # ------------------------------------------------------------------
        with self._lock:
            run = self._runs[run_id]
            run["status"] = "awaiting_human"
            run["pending_alerts"] = matching_pending
            run["relayed_filename"] = out_name
        self._set_step(
            run_id,
            "human_validation",
            "running",
            f"En attente de validation humaine (Approuver / Refuser) pour {len(matching_pending)} alerte(s).",
            details={"pending_alerts": matching_pending},
        )

    def submit_pipeline_decision(
        self,
        run_id: str,
        filename: str,
        index: int,
        decisions: List[bool],
        real: bool = False,
    ) -> Dict[str, Any]:
        """Forward explicit human validation to AgentIAService and update Steps 10-11."""
        with self._lock:
            run = self._runs.get(run_id)
            if not run:
                raise FileNotFoundError(f"Pipeline introuvable : {run_id}")
            relayed_file = run.get("relayed_filename")

        res = self._agent.submit_human_decision(
            filename=filename,
            index=index,
            decisions=decisions,
            real=real,
        )

        # Refresh remaining pending alerts for this pipeline's relayed file
        state = self._agent.get_state(max_pending=200, target_filename=relayed_file)
        remaining = [
            p for p in state.get("pending_alerts", [])
            if (relayed_file is None or p.get("filename") == relayed_file)
        ]

        with self._lock:
            run = self._runs[run_id]
            run["pending_alerts"] = remaining

        if not remaining:
            self._set_step(
                run_id,
                "human_validation",
                "completed",
                "Toutes les alertes du pipeline ont été validées par l'opérateur (dry-run).",
                details={"last_decision": res},
            )
            self._set_step(
                run_id,
                "history_recorded",
                "completed",
                f"Décisions journalisées dans agent-ia/journal/actions.jsonl (archive: {res.get('file_archived_to') or 'en cours'}).",
                details={"last_decision": res},
            )
            with self._lock:
                run = self._runs[run_id]
                run["status"] = "completed"
                run["finished_at"] = _utc_now()
        else:
            self._set_step(
                run_id,
                "human_validation",
                "running",
                f"{len(remaining)} alerte(s) restante(s) à valider.",
                details={"pending_alerts": remaining},
            )
        return {"decision": res, "run": self.get_run(run_id)}

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            run = self._runs.get(run_id)
            if not run:
                return None
            return json.loads(json.dumps(run))

    def list_runs(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = [json.loads(json.dumps(r)) for r in self._runs.values()]
        items.sort(key=lambda r: r["started_at"], reverse=True)
        return items
