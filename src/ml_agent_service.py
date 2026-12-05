"""ml_agent_service.py

Task 7 (ML Anomaly Detection) and Agent IA (dry-run supervised response) integration.

- Reuses the real lab model in ``final/models/lab/`` and runs ``final/src/detect.py``
  against allowlisted datasets into isolated temporary directories (never overwriting
  the delivered ``final/results/lab_alerts/alerts.json``).
- Clearly separates historical delivered alerts from new detection runs.
- Integrates ``agent-ia/agent/agent.py`` and ``agent-ia/agent/relay_alerts.py`` directly,
  preserving human validation, ``PROTECTED_IPS`` safeguards, checkpoints, JSONL logs,
  and strict dry-run mode (``real=False`` always; any attempt to enable real execution
  is rejected).
"""

import csv
import json
import re
import subprocess
import sys
import tempfile
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent.parent
AGENT_DIR = BASE_DIR / "agent-ia" / "agent"
FINAL_SRC_DIR = BASE_DIR / "final" / "src"
LIVE_CAMPAIGNS_DIR = BASE_DIR / "data" / "live_campaigns"
ML_RUNS_DIR = BASE_DIR / "data" / "ml_runs"
for _p in (AGENT_DIR, FINAL_SRC_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import agent as ia_agent  # noqa: E402
import pandas as pd  # noqa: E402
import relay_alerts as ia_relay  # noqa: E402
import sklearn  # noqa: E402
from jsonschema import ValidationError  # noqa: E402
from validate_data import REQUIRED_COLUMNS, validate_data  # noqa: E402

_SAFE_LIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


# ===================================================================
# Task 7 — ML Anomaly Detection
# ===================================================================

_LAB_MODELS: Dict[str, Dict[str, Any]] = {
    "lab_without_memory_usage": {
        "key": "lab_without_memory_usage",
        "label": "LOF Lab (sans memory_usage — recommandé)",
        "model_path": BASE_DIR / "final" / "models" / "lab" / "dns_detector_lab_without_memory_usage.joblib",
        "meta_path": BASE_DIR / "final" / "models" / "lab" / "dns_detector_lab_without_memory_usage.json",
    },
    "lab_full": {
        "key": "lab_full",
        "label": "LOF Lab (complet avec memory_usage)",
        "model_path": BASE_DIR / "final" / "models" / "lab" / "dns_detector_lab.joblib",
        "meta_path": BASE_DIR / "final" / "models" / "lab" / "dns_detector_lab.json",
    },
}

_ML_DATASETS: Dict[str, Dict[str, Any]] = {
    "lab_test": {
        "key": "lab_test",
        "label": "final/data/lab/lab_test.csv (jeu de test lab réel, 1 150 fenêtres)",
        "path": BASE_DIR / "final" / "data" / "lab" / "lab_test.csv",
        "is_historical": True,
    },
    "ml_ready_v4": {
        "key": "ml_ready_v4",
        "label": "data/dns_dataset_ml_ready_v4.csv (Tâche 6 v4, 4 fenêtres)",
        "path": BASE_DIR / "data" / "dns_dataset_ml_ready_v4.csv",
        "is_historical": True,
    },
    "lab_normal": {
        "key": "lab_normal",
        "label": "final/data/lab/lab_normal.csv (trafic normal lab)",
        "path": BASE_DIR / "final" / "data" / "lab" / "lab_normal.csv",
        "is_historical": True,
    },
    "lab_failures": {
        "key": "lab_failures",
        "label": "final/data/lab/lab_failures.csv (campagnes de pannes lab)",
        "path": BASE_DIR / "final" / "data" / "lab" / "lab_failures.csv",
        "is_historical": True,
    },
}

_ML_LIMITATIONS = [
    "Seul le mode DNS classique sans DNSSEC est validé de bout en bout sur un grand volume ; DoH + DNSSEC est préliminaire et les autres modes sont exploratoires.",
    "Modèle principal recalibré sur la calibration normale (seuil 1,5750) : faux positifs réduits à 1,97 % sur lab_test.csv (Précision 93,6 %, F1 0,899, Rappel 86,5 %).",
    "Le modèle principal exclut memory_usage car cette métrique évoluait de façon monotone durant les captures de référence.",
    "Les alertes fenêtrées (15 s) ne contiennent pas d'adresse IP source individuelle (source_ip = 'unknown').",
    "Les alertes archivées dans final/results/lab_alerts/alerts.json proviennent d'une campagne historique (01-02/12/2026) et ne sont PAS des détections en direct.",
]

_LATEST_ML_RUN: Optional[Dict[str, Any]] = None
_ML_RUN_HISTORY: List[Dict[str, Any]] = []


def validate_ml_dataset_file(csv_path: Path, model_key: str = "lab_without_memory_usage") -> Dict[str, Any]:
    """Validate columns, missing values, schema rules, and sklearn version compatibility."""
    if not csv_path.is_file():
        raise FileNotFoundError(f"Dataset introuvable : {csv_path}")
    df = pd.read_csv(csv_path)
    missing_cols = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    null_counts = {col: int(df[col].isna().sum()) for col in REQUIRED_COLUMNS if col in df.columns}
    allow_missing = ("avg_response_size",) if model_key in _LAB_MODELS else ()
    valid, errors = validate_data(df.fillna({col: 0 for col in allow_missing})) if not df.empty and not missing_cols else (
        False,
        missing_cols and [f"Colonnes manquantes : {missing_cols}"] or ["Dataset vide (0 ligne valide)."],
    )

    meta_path = _LAB_MODELS.get(model_key, {}).get("meta_path")
    expected_sklearn = None
    if meta_path and meta_path.is_file():
        try:
            expected_sklearn = json.loads(meta_path.read_text(encoding="utf-8")).get("sklearn_version")
        except (OSError, json.JSONDecodeError):
            expected_sklearn = None

    return {
        "path": str(csv_path),
        "rows": int(len(df)),
        "columns": list(df.columns),
        "missing_columns": missing_cols,
        "null_counts": null_counts,
        "allow_missing_imputed": list(allow_missing),
        "valid": bool(valid),
        "errors": list(errors),
        "installed_sklearn_version": sklearn.__version__,
        "expected_sklearn_version": expected_sklearn,
        "sklearn_exact_match": (expected_sklearn is None or expected_sklearn == sklearn.__version__),
    }


def list_live_ml_datasets(campaigns_dir: Path = LIVE_CAMPAIGNS_DIR) -> List[Dict[str, Any]]:
    """Discover freshly prepared Task 7 datasets produced from live Prometheus + scenarios."""
    if not campaigns_dir.is_dir():
        return []
    out: List[Dict[str, Any]] = []
    for entry in sorted(campaigns_dir.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not entry.is_dir() or not _SAFE_LIVE_ID_RE.match(entry.name):
            continue
        ml_csv = entry / "ml_ready.csv"
        if not ml_csv.is_file():
            continue
        rows = 0
        try:
            with ml_csv.open("r", encoding="utf-8", newline="") as fh:
                rows = max(0, sum(1 for _ in csv.reader(fh)) - 1)
        except OSError:
            rows = 0
        out.append({
            "key": f"live:{entry.name}",
            "label": f"[Collecte réelle] Campagne {entry.name} ({rows} fenêtre(s))",
            "path": ml_csv,
            "exists": True,
            "is_historical": False,
            "rows": rows,
        })
    return out[:20]


def _summarize_alerts(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    sev_counts = Counter(a.get("severity", "unknown") for a in alerts)
    type_counts = Counter(a.get("anomaly_type", "unknown") for a in alerts)
    tr_counts = Counter(a.get("transport", "unknown") for a in alerts)
    return {
        "total_alerts": len(alerts),
        "by_severity": dict(sev_counts),
        "by_type": dict(type_counts),
        "by_transport": dict(tr_counts),
    }


def _read_detections_table(detections_file: Path, limit: int = 50) -> tuple[int, List[Dict[str, Any]]]:
    """Read row count and window detection scores from ``detections.csv``."""
    if not detections_file.is_file():
        return 0, []
    preview: List[Dict[str, Any]] = []
    total = 0
    with detections_file.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            total += 1
            if len(preview) < limit:
                preview.append({
                    "timestamp": row.get("timestamp", ""),
                    "transport": row.get("transport", ""),
                    "query_rate": row.get("query_rate", ""),
                    "nxdomain_rate": row.get("nxdomain_rate", ""),
                    "avg_latency": row.get("avg_latency", ""),
                    "anomaly_score": row.get("anomaly_score", ""),
                    "anomaly_threshold": row.get("anomaly_threshold", ""),
                    "anomaly_detected": str(row.get("anomaly_detected", "")).lower() == "true",
                    "prediction": row.get("prediction", ""),
                })
    return total, preview


def _filter_alerts(
    alerts: List[Dict[str, Any]],
    severity_filter: Optional[str] = None,
    type_filter: Optional[str] = None,
) -> List[Dict[str, Any]]:
    out = alerts
    if severity_filter:
        out = [a for a in out if a.get("severity") == severity_filter]
    if type_filter:
        out = [a for a in out if a.get("anomaly_type") == type_filter]
    return out


def _load_ml_run_from_dir(
    run_dir: Path,
    run_id: str,
    *,
    origin: str,
    include_alerts: bool = False,
) -> Optional[Dict[str, Any]]:
    """Load persisted ML run metadata (and optionally alerts/detections) from a directory."""
    meta_file = run_dir / "run.json"
    alerts_file = run_dir / "alerts.json"
    detections_file = run_dir / "detections.csv"

    meta: Optional[Dict[str, Any]] = None
    if meta_file.is_file():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = None

    if meta is None:
        if not alerts_file.is_file() and not detections_file.is_file():
            return None
        alerts_all: List[Dict[str, Any]] = []
        if alerts_file.is_file():
            try:
                alerts_all = json.loads(alerts_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                alerts_all = []
        total_rows, det_preview = _read_detections_table(detections_file)
        ref_file = detections_file if detections_file.is_file() else alerts_file
        executed_at = datetime.fromtimestamp(ref_file.stat().st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
        anomalies = len(alerts_all)
        meta = {
            "run_id": run_id,
            "executed_at": executed_at,
            "source": "detect_run",
            "origin": origin,
            "is_live_traffic": True,
            "dataset_key": f"live:{run_id}",
            "dataset_label": f"Collecte réelle {run_id} (pipeline)",
            "model_key": "lab_without_memory_usage",
            "model_label": _LAB_MODELS["lab_without_memory_usage"]["label"],
            "out_dir": str(run_dir),
            "alerts_path": str(alerts_file),
            "detections_path": str(detections_file),
            "total_observations": max(0, total_rows),
            "anomalies_detected": anomalies,
            "normal_observations": max(0, total_rows - anomalies),
            "summary": _summarize_alerts(alerts_all),
        }
        if not include_alerts:
            return meta
        meta["alerts"] = alerts_all[:150]
        meta["detections_preview"] = det_preview
        return meta

    meta.setdefault("origin", origin)
    if include_alerts:
        alerts_all = []
        if alerts_file.is_file():
            try:
                alerts_all = json.loads(alerts_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                alerts_all = []
        _, det_preview = _read_detections_table(detections_file)
        meta["alerts"] = alerts_all[:150]
        meta["detections_preview"] = det_preview
    return meta


def list_ml_run_history(
    ml_runs_dir: Path = ML_RUNS_DIR,
    campaigns_dir: Path = LIVE_CAMPAIGNS_DIR,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """List persisted live ML detection runs across manual runs and E2E pipeline campaigns."""
    by_id: Dict[str, Dict[str, Any]] = {}
    if ml_runs_dir.is_dir():
        for entry in ml_runs_dir.iterdir():
            if not entry.is_dir() or not _SAFE_LIVE_ID_RE.match(entry.name):
                continue
            item = _load_ml_run_from_dir(entry, entry.name, origin="ml_page", include_alerts=False)
            if item:
                by_id[item["run_id"]] = item

    if campaigns_dir.is_dir():
        for entry in campaigns_dir.iterdir():
            if not entry.is_dir() or not _SAFE_LIVE_ID_RE.match(entry.name):
                continue
            ml_out = entry / "ml_out"
            if ml_out.is_dir():
                item = _load_ml_run_from_dir(ml_out, entry.name, origin="pipeline", include_alerts=False)
                if item and item["run_id"] not in by_id:
                    by_id[item["run_id"]] = item

    runs = list(by_id.values())
    runs.sort(key=lambda r: r.get("executed_at") or "", reverse=True)
    return runs[: max(1, min(100, int(limit)))]


def get_ml_run_detail(
    run_id: str,
    ml_runs_dir: Path = ML_RUNS_DIR,
    campaigns_dir: Path = LIVE_CAMPAIGNS_DIR,
    severity_filter: Optional[str] = None,
    type_filter: Optional[str] = None,
) -> Dict[str, Any]:
    """Load full persisted details, filtered alerts, and detection scores for a live ML run."""
    if not _SAFE_LIVE_ID_RE.match(run_id or ""):
        raise ValueError(f"Identifiant d'exécution ML invalide : {run_id!r}")

    base_runs = Path(ml_runs_dir).resolve()
    cand_run = (base_runs / run_id).resolve()
    if cand_run.is_relative_to(base_runs) and cand_run.is_dir():
        loaded = _load_ml_run_from_dir(cand_run, run_id, origin="ml_page", include_alerts=True)
        if loaded:
            all_alerts = loaded.get("alerts") or []
            filtered = _filter_alerts(all_alerts, severity_filter, type_filter)
            loaded["alerts"] = filtered
            loaded["filtered_count"] = len(filtered)
            return loaded

    base_campaigns = Path(campaigns_dir).resolve()
    cand_pipe = (base_campaigns / run_id / "ml_out").resolve()
    if cand_pipe.is_relative_to(base_campaigns) and cand_pipe.is_dir():
        loaded = _load_ml_run_from_dir(cand_pipe, run_id, origin="pipeline", include_alerts=True)
        if loaded:
            all_alerts = loaded.get("alerts") or []
            filtered = _filter_alerts(all_alerts, severity_filter, type_filter)
            loaded["alerts"] = filtered
            loaded["filtered_count"] = len(filtered)
            return loaded

    raise FileNotFoundError(f"Exécution ML introuvable : {run_id}")


def get_ml_overview(
    severity_filter: Optional[str] = None,
    type_filter: Optional[str] = None,
    limit: int = 100,
    ml_runs_dir: Path = ML_RUNS_DIR,
    campaigns_dir: Path = LIVE_CAMPAIGNS_DIR,
) -> Dict[str, Any]:
    """Return real lab model metadata, evaluation metrics, limitations, and historical alerts."""
    model_info: Dict[str, Any] = {}
    default_meta = _LAB_MODELS["lab_without_memory_usage"]["meta_path"]
    if default_meta.is_file():
        model_info = json.loads(default_meta.read_text(encoding="utf-8"))

    summary_metrics: Dict[str, Any] = {}
    summary_path = BASE_DIR / "final" / "results" / "lab_without_memory_usage" / "summary.json"
    if summary_path.is_file():
        summary_metrics = json.loads(summary_path.read_text(encoding="utf-8"))

    by_failure: List[Dict[str, Any]] = []
    bf_path = BASE_DIR / "final" / "results" / "lab_without_memory_usage" / "by_failure.csv"
    if bf_path.is_file():
        with bf_path.open("r", encoding="utf-8", newline="") as fh:
            by_failure = list(csv.DictReader(fh))

    by_normal_mode: List[Dict[str, Any]] = []
    bn_path = BASE_DIR / "final" / "results" / "lab_without_memory_usage" / "by_normal_mode.csv"
    if bn_path.is_file():
        with bn_path.open("r", encoding="utf-8", newline="") as fh:
            by_normal_mode = list(csv.DictReader(fh))

    alerts_path = BASE_DIR / "final" / "results" / "lab_alerts" / "alerts.json"
    all_alerts: List[Dict[str, Any]] = []
    if alerts_path.is_file():
        all_alerts = json.loads(alerts_path.read_text(encoding="utf-8"))

    filtered = all_alerts
    if severity_filter:
        filtered = [a for a in filtered if a.get("severity") == severity_filter]
    if type_filter:
        filtered = [a for a in filtered if a.get("anomaly_type") == type_filter]

    datasets_available = [
        {
            "key": d["key"],
            "label": d["label"],
            "exists": d["exists"],
            "is_historical": d["is_historical"],
        }
        for d in list_live_ml_datasets(campaigns_dir=campaigns_dir)
    ] + [
        {
            "key": k,
            "label": v["label"],
            "exists": v["path"].is_file(),
            "is_historical": v["is_historical"],
        }
        for k, v in _ML_DATASETS.items()
    ]
    models_available = [
        {
            "key": k,
            "label": v["label"],
            "exists": v["model_path"].is_file(),
        }
        for k, v in _LAB_MODELS.items()
    ]

    persisted_history = list_ml_run_history(
        ml_runs_dir=ml_runs_dir,
        campaigns_dir=campaigns_dir,
        limit=20,
    )
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "model_info": model_info,
        "installed_sklearn_version": sklearn.__version__,
        "summary_metrics": summary_metrics,
        "by_failure": by_failure,
        "by_normal_mode": by_normal_mode,
        "limitations": _ML_LIMITATIONS,
        "historical_alerts": {
            "source": "historical_archive",
            "is_live": False,
            "path": "final/results/lab_alerts/alerts.json",
            "note": "Alertes historiques livrées (générées sur lab_test.csv, non temps réel).",
            "summary": _summarize_alerts(all_alerts),
            "filtered_count": len(filtered),
            "items": filtered[: max(1, min(200, int(limit)))],
        },
        "latest_run": persisted_history[0] if persisted_history else None,
        "run_history": persisted_history,
        "datasets": datasets_available,
        "models": models_available,
    }


def run_ml_detection(
    dataset_key: str = "lab_test",
    model_key: str = "lab_without_memory_usage",
    out_dir_override: Optional[Path] = None,
    campaigns_dir: Path = LIVE_CAMPAIGNS_DIR,
    ml_runs_dir: Path = ML_RUNS_DIR,
) -> Dict[str, Any]:
    """Execute ``final/src/detect.py`` safely into an isolated output directory."""
    global _LATEST_ML_RUN

    if model_key not in _LAB_MODELS:
        raise ValueError(f"Modèle non autorisé : {model_key!r}")
    mod_cfg = _LAB_MODELS[model_key]
    if not mod_cfg["model_path"].is_file():
        raise FileNotFoundError(f"Modèle introuvable : {mod_cfg['model_path']}")

    if dataset_key.startswith("live:"):
        live_id = dataset_key.split(":", 1)[1]
        if not _SAFE_LIVE_ID_RE.match(live_id):
            raise ValueError(f"Identifiant de campagne live invalide : {live_id!r}")
        base_campaigns = Path(campaigns_dir).resolve()
        ds_path = (base_campaigns / live_id / "ml_ready.csv").resolve()
        if not ds_path.is_relative_to(base_campaigns) or not ds_path.is_file():
            raise FileNotFoundError(f"Dataset live introuvable pour la campagne : {live_id}")
        ds_cfg = {
            "key": dataset_key,
            "label": f"Collecte réelle {live_id} (data/live_campaigns/{live_id}/ml_ready.csv)",
            "path": ds_path,
            "is_historical": False,
        }
    elif dataset_key in _ML_DATASETS:
        ds_cfg = _ML_DATASETS[dataset_key]
        if not ds_cfg["path"].is_file():
            raise FileNotFoundError(f"Dataset introuvable : {ds_cfg['path']}")
    else:
        raise ValueError(f"Jeu de données non autorisé : {dataset_key!r}")

    validation_report = validate_ml_dataset_file(ds_cfg["path"], model_key=model_key)
    if not validation_report["valid"]:
        raise ValueError(
            "Dataset incompatible avec le modèle ML : " + "; ".join(validation_report["errors"])
        )

    run_id = uuid.uuid4().hex[:10]
    if out_dir_override is not None:
        out_dir = Path(out_dir_override)
        origin = "pipeline"
    else:
        out_dir = Path(ml_runs_dir) / run_id
        origin = "ml_page"
    out_dir.mkdir(parents=True, exist_ok=True)

    detect_script = BASE_DIR / "final" / "src" / "detect.py"
    cmd = [
        sys.executable,
        str(detect_script),
        "--model", str(mod_cfg["model_path"]),
        "--input", str(ds_cfg["path"]),
        "--out-dir", str(out_dir),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or f"detect.py a échoué (code {proc.returncode})")

    alerts_file = out_dir / "alerts.json"
    detections_file = out_dir / "detections.csv"
    alerts = json.loads(alerts_file.read_text(encoding="utf-8")) if alerts_file.is_file() else []

    total_rows, det_preview = _read_detections_table(detections_file)

    run_meta = {
        "run_id": run_id,
        "executed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "detect_run",
        "origin": origin,
        "is_live_traffic": not ds_cfg["is_historical"],
        "dataset_key": dataset_key,
        "dataset_label": ds_cfg["label"],
        "model_key": model_key,
        "model_label": mod_cfg["label"],
        "out_dir": str(out_dir),
        "alerts_path": str(alerts_file),
        "detections_path": str(detections_file),
        "validation": validation_report,
        "total_observations": max(0, total_rows),
        "anomalies_detected": len(alerts),
        "normal_observations": max(0, total_rows - len(alerts)),
        "summary": _summarize_alerts(alerts),
    }
    try:
        (out_dir / "run.json").write_text(json.dumps(run_meta, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass

    run_result = {
        **run_meta,
        "alerts": alerts[:150],
        "detections_preview": det_preview,
        "stdout": proc.stdout.strip(),
    }
    _LATEST_ML_RUN = run_result
    _ML_RUN_HISTORY.insert(0, run_result)
    del _ML_RUN_HISTORY[15:]
    return run_result


# ===================================================================
# Agent IA (Dry-Run Strict + Human Validation + Relay)
# ===================================================================

_RELAY_SOURCES: Dict[str, Dict[str, Any]] = {
    "lab_alerts": {
        "label": "final/results/lab_alerts/alerts.json (400 alertes Tâche 7)",
        "path": ia_relay.DEFAULT_SOURCE,
    },
    "exemple_flood": {
        "label": "agent-ia/exemples/alerte_flood.json",
        "path": BASE_DIR / "agent-ia" / "exemples" / "alerte_flood.json",
    },
    "exemple_flood_sans_ip": {
        "label": "agent-ia/exemples/alerte_flood_sans_ip.json",
        "path": BASE_DIR / "agent-ia" / "exemples" / "alerte_flood_sans_ip.json",
    },
    "exemple_ip_protegee": {
        "label": "agent-ia/exemples/alerte_ip_protegee.json",
        "path": BASE_DIR / "agent-ia" / "exemples" / "alerte_ip_protegee.json",
    },
    "exemple_tunneling": {
        "label": "agent-ia/exemples/alerte_tunneling.json",
        "path": BASE_DIR / "agent-ia" / "exemples" / "alerte_tunneling.json",
    },
    "exemple_nxdomain": {
        "label": "agent-ia/exemples/alerte_nxdomain.json",
        "path": BASE_DIR / "agent-ia" / "exemples" / "alerte_nxdomain.json",
    },
    "exemple_amplification": {
        "label": "agent-ia/exemples/alerte_amplification.json",
        "path": BASE_DIR / "agent-ia" / "exemples" / "alerte_amplification.json",
    },
}


class AgentIAService:
    """Thread-safe GUI bridge for ``agent.py`` and ``relay_alerts.py`` in strict dry-run."""

    def __init__(
        self,
        inbox_dir: Path = ia_agent.INBOX,
        journal_path: Path = ia_agent.JOURNAL,
        lock_path: Path = ia_agent.LOCK_PATH,
        schema_path: Path = ia_agent.SCHEMA_PATH,
        relay_state_path: Path = ia_relay.DEFAULT_STATE,
        relay_log_path: Path = ia_relay.DEFAULT_LOG,
    ):
        self.inbox_dir = Path(inbox_dir)
        self.done_dir = self.inbox_dir / "traitees"
        self.invalid_dir = self.inbox_dir / "invalides"
        self.journal_path = Path(journal_path)
        self.lock_path = Path(lock_path)
        self.schema_path = Path(schema_path)
        self.relay_state_path = Path(relay_state_path)
        self.relay_log_path = Path(relay_log_path)

    def _load_schema(self) -> dict:
        return json.loads(self.schema_path.read_text(encoding="utf-8-sig"))

    def _append_journal(self, entry: dict) -> None:
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        record = dict(entry)
        record["logged_at"] = ia_agent.now()
        with self.journal_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    @staticmethod
    def _read_jsonl(path: Path, limit: int = 80) -> List[Dict[str, Any]]:
        if not path.is_file():
            return []
        entries: List[Dict[str, Any]] = []
        with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                try:
                    entries.append(json.loads(s))
                except json.JSONDecodeError:
                    continue
        return list(reversed(entries[-limit:]))

    def get_state(self, max_pending: int = 50, target_filename: Optional[str] = None) -> Dict[str, Any]:
        """Inspect incoming alerts, proposals, checkpoints, journals, and protected IPs."""
        schema = self._load_schema()
        completed_keys = ia_agent.load_completed_checkpoints(self.journal_path)

        pending_alerts: List[Dict[str, Any]] = []
        inbox_files: List[Dict[str, Any]] = []
        total_pending_count = 0

        if self.inbox_dir.is_dir():
            candidates = sorted(
                self.inbox_dir.glob("*.json"),
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            if target_filename:
                candidates = [fp for fp in candidates if fp.name == target_filename]
            for fp in candidates:
                file_info = {"filename": fp.name, "total": 0, "pending": 0, "invalid": 0, "error": None}
                try:
                    raw_alerts = ia_agent.read_alerts(fp)
                    file_info["total"] = len(raw_alerts)
                except (ValueError, json.JSONDecodeError, OSError) as exc:
                    file_info["error"] = str(exc)
                    inbox_files.append(file_info)
                    continue

                for idx, item in enumerate(raw_alerts):
                    try:
                        alert = ia_agent.check_alert(item, schema)
                    except (ValidationError, ValueError, TypeError):
                        file_info["invalid"] += 1
                        continue
                    cp_key = ia_agent.alert_checkpoint_key(fp.name, idx, alert)
                    if cp_key in completed_keys:
                        continue
                    file_info["pending"] += 1
                    total_pending_count += 1
                    if len(pending_alerts) < max_pending:
                        proposals = ia_agent.propose_actions(alert)
                        pending_alerts.append({
                            "filename": fp.name,
                            "index": idx,
                            "checkpoint_key": cp_key,
                            "alert": alert,
                            "protected_ip": ia_agent.is_protected_ip(alert.get("source_ip")),
                            "proposals": proposals,
                        })
                inbox_files.append(file_info)

        done_count = len(list(self.done_dir.glob("*.json"))) if self.done_dir.is_dir() else 0
        invalid_count = len(list(self.invalid_dir.glob("*.json"))) if self.invalid_dir.is_dir() else 0

        seen_relay_count = 0
        if self.relay_state_path.is_file():
            try:
                st = json.loads(self.relay_state_path.read_text(encoding="utf-8"))
                seen_relay_count = len(st.get("seen_fingerprints", []))
            except (OSError, json.JSONDecodeError):
                pass

        relay_sources = [
            {"key": k, "label": v["label"], "exists": v["path"].is_file()}
            for k, v in _RELAY_SOURCES.items()
        ]
        if _LATEST_ML_RUN and Path(_LATEST_ML_RUN["alerts_path"]).is_file():
            relay_sources.append({
                "key": "latest_ml_run",
                "label": f"Dernière détection GUI ({_LATEST_ML_RUN['dataset_key']}, {_LATEST_ML_RUN['anomalies_detected']} alertes)",
                "exists": True,
            })

        actions_log = self._read_jsonl(self.journal_path, limit=80)
        transmission_log = self._read_jsonl(self.relay_log_path, limit=50)

        return {
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "mode": "dry-run",
            "real_execution_blocked": True,
            "protected_ips": sorted(ia_agent.PROTECTED_IPS),
            "inbox_files": inbox_files,
            "pending_count": total_pending_count,
            "pending_alerts": pending_alerts,
            "done_files_count": done_count,
            "invalid_files_count": invalid_count,
            "completed_checkpoints_count": len(completed_keys),
            "relay_seen_fingerprints_count": seen_relay_count,
            "relay_sources": relay_sources,
            "actions_log": actions_log,
            "transmission_log": transmission_log,
        }

    def relay_from_source(
        self,
        source_key: str,
        custom_path: Optional[Path] = None,
        allowed_base: Optional[Path] = None,
    ) -> Dict[str, Any]:
        """Invoke ``relay_alerts.relay_alerts`` for an allowlisted alert source or verified path."""
        if custom_path is not None:
            resolved_custom = Path(custom_path).resolve()
            base_dir = Path(allowed_base or LIVE_CAMPAIGNS_DIR).resolve()
            if not resolved_custom.is_relative_to(base_dir):
                raise ValueError("Chemin source hors répertoire autorisé.")
            source_path = resolved_custom
        elif source_key == "latest_ml_run":
            if not _LATEST_ML_RUN:
                raise ValueError("Aucune exécution ML récente disponible pour le relais.")
            source_path = Path(_LATEST_ML_RUN["alerts_path"])
        elif source_key in _RELAY_SOURCES:
            source_path = _RELAY_SOURCES[source_key]["path"]
        else:
            raise ValueError(f"Source de relais non autorisée : {source_key!r}")

        return ia_relay.relay_alerts(
            source_path=source_path,
            dest_dir=self.inbox_dir,
            schema_path=self.schema_path,
            state_path=self.relay_state_path,
            log_path=self.relay_log_path,
        )

    def submit_human_decision(
        self,
        filename: str,
        index: int,
        decisions: List[bool],
        real: bool = False,
    ) -> Dict[str, Any]:
        """Apply explicit human approve/refuse decisions in strict dry-run mode."""
        if real:
            raise PermissionError("Exécution réelle interdite : l'Agent IA fonctionne exclusivement en mode dry-run.")
        if not filename or "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".json"):
            raise ValueError(f"Nom de fichier d'alerte invalide : {filename!r}")

        target = (self.inbox_dir.resolve() / filename).resolve()
        if not target.is_relative_to(self.inbox_dir.resolve()) or not target.is_file():
            raise FileNotFoundError(f"Fichier d'alerte introuvable dans inbox : {filename}")

        schema = self._load_schema()
        with ia_agent.InstanceLock(self.lock_path):
            raw_alerts = ia_agent.read_alerts(target)
            if index < 0 or index >= len(raw_alerts):
                raise IndexError(f"Index d'alerte invalide : {index}")
            alert = ia_agent.check_alert(raw_alerts[index], schema)
            cp_key = ia_agent.alert_checkpoint_key(target.name, index, alert)

            completed_keys = ia_agent.load_completed_checkpoints(self.journal_path)
            if cp_key in completed_keys:
                raise ValueError(f"Alerte déjà traitée (checkpoint {cp_key}).")

            proposals = ia_agent.propose_actions(alert)
            if len(decisions) != len(proposals):
                raise ValueError(
                    f"Nombre de décisions ({len(decisions)}) différent des actions proposées ({len(proposals)})."
                )

            self._append_journal({
                "event": "alert_received",
                "alert_id": alert["alert_id"],
                "checkpoint_key": cp_key,
                "anomaly_type": alert["anomaly_type"],
                "severity": alert["severity"],
                "transport": alert.get("transport"),
                "operator_channel": "web-ui",
            })

            applied_outcomes: List[Dict[str, Any]] = []
            for action, approved_raw in zip(proposals, decisions):
                if not isinstance(approved_raw, bool):
                    raise ValueError("Chaque décision humaine doit être un booléen explicite (true/false).")
                approved = approved_raw
                if approved:
                    result = ia_agent.apply_action(action, real=False)
                else:
                    result = "refused"

                self._append_journal({
                    "event": "decision",
                    "alert_id": alert["alert_id"],
                    "checkpoint_key": cp_key,
                    "action": action["action"],
                    "target_ip": action["target_ip"],
                    "transport": action.get("transport"),
                    "risk": action["risk"],
                    "justification": action["justification"],
                    "approved": approved,
                    "result": result,
                    "operator_channel": "web-ui",
                })
                applied_outcomes.append({
                    "action": action["action"],
                    "target_ip": action["target_ip"],
                    "approved": approved,
                    "result": result,
                })

            self._append_journal({
                "event": "alert_completed",
                "alert_id": alert["alert_id"],
                "checkpoint_key": cp_key,
                "operator_channel": "web-ui",
            })
            completed_keys.add(cp_key)

            # Move file to traitees/ if all valid alerts in the file are now completed
            all_done = True
            for idx2, item2 in enumerate(raw_alerts):
                try:
                    al2 = ia_agent.check_alert(item2, schema)
                except (ValidationError, ValueError, TypeError):
                    continue
                if ia_agent.alert_checkpoint_key(target.name, idx2, al2) not in completed_keys:
                    all_done = False
                    break

            moved_to = None
            if all_done:
                dest = ia_agent.move_without_overwrite(target, self.done_dir)
                if dest is not None:
                    moved_to = dest.name

        return {
            "status": "completed",
            "mode": "dry-run",
            "alert_id": alert["alert_id"],
            "checkpoint_key": cp_key,
            "outcomes": applied_outcomes,
            "file_archived_to": moved_to,
        }
