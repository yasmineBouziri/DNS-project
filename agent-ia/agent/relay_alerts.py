#!/usr/bin/env python3
"""Relais atomique et idempotent des alertes JSON de Tâche 7 vers agent-ia/alertes/."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import time
from pathlib import Path

from jsonschema import ValidationError

from agent import BASE, INBOX, SCHEMA_PATH, check_alert, read_alerts


REPO_ROOT = BASE.parent
DEFAULT_SOURCE = REPO_ROOT / "final" / "results" / "lab_alerts" / "alerts.json"
DEFAULT_STATE = BASE / "journal" / "t7_relay_state.json"
DEFAULT_LOG = BASE / "journal" / "transmission.jsonl"
STALE_TMP_MAX_AGE_S = 60.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log_transmission(log_path: Path, entry: dict) -> None:
    """Journalise un événement de transmission en UTF-8 sans BOM."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    record = dict(entry)
    record["logged_at"] = _utc_now()
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def alert_fingerprint(alert: dict) -> str:
    """Empreinte SHA-256 incluant métadonnées, transport et features pour éviter faux doublons."""
    key_fields = {
        "alert_id": alert.get("alert_id"),
        "timestamp": alert.get("timestamp"),
        "anomaly_type": alert.get("anomaly_type"),
        "severity": alert.get("severity"),
        "score": alert.get("score"),
        "source_ip": alert.get("source_ip"),
        "target": alert.get("target"),
        "transport": alert.get("transport"),
        "features": alert.get("features") or {},
    }
    payload = json.dumps(key_fields, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def load_seen_fingerprints(state_path: Path, log_path: Path | None = None, source_path: Path | None = None) -> set[str]:
    """Charge l'état des empreintes ; refuse de réinitialiser un fichier d'état corrompu."""
    if not state_path.exists():
        return set()
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("seen_fingerprints"), list):
            raise ValueError("structure invalide : champ liste 'seen_fingerprints' requis")
        fps = data["seen_fingerprints"]
        if not all(isinstance(item, str) for item in fps):
            raise ValueError("structure invalide : toutes les empreintes doivent être des chaînes")
        return set(fps)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        msg = f"État du relais corrompu ou illisible ({state_path}) : {exc}"
        if log_path is not None:
            log_transmission(log_path, {
                "event": "relay_state_corrupt",
                "state_file": str(state_path),
                "source": str(source_path) if source_path else None,
                "error": msg[:200],
            })
        raise ValueError(msg) from exc


def save_seen_fingerprints(state_path: Path, seen: set[str]) -> None:
    """Enregistre de façon atomique l'état des alertes transmises (.tmp -> replace)."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"updated_at": _utc_now(), "seen_fingerprints": sorted(seen)}
    tmp_path = state_path.with_name(f".{state_path.name}.tmp")
    try:
        tmp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        tmp_path.replace(state_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def cleanup_stale_tmp_files(directory: Path, max_age_s: float = STALE_TMP_MAX_AGE_S) -> int:
    """Supprime uniquement les fichiers .tmp abandonnés (âge > max_age_s) dans directory."""
    if not directory.exists():
        return 0
    cutoff = time.time() - max_age_s
    removed = 0
    for tmp_file in directory.glob(".*.tmp"):
        try:
            if tmp_file.is_file() and tmp_file.stat().st_mtime <= cutoff:
                tmp_file.unlink(missing_ok=True)
                removed += 1
        except OSError:
            continue
    return removed


def write_json_atomic(dest_path: Path, payload: str) -> None:
    """Écrit dans un fichier .tmp du même répertoire puis publie atomiquement via replace()."""
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.with_name(f".{dest_path.name}.tmp")
    try:
        tmp_path.write_text(payload, encoding="utf-8")
        tmp_path.replace(dest_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _unique_batch_path(dest_dir: Path, source_stem: str, batch_hash: str) -> Path:
    """Génère un nom unique dans dest_dir sans jamais écraser alertes/ ou traitees/."""
    done_dir = dest_dir / "traitees"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    counter = 1
    while True:
        suffix = f"_{counter}" if counter > 1 else ""
        name = f"t7_{source_stem}_{stamp}_{batch_hash[:8]}{suffix}.json"
        dest = dest_dir / name
        if not dest.exists() and not (done_dir / name).exists():
            return dest
        counter += 1


def relay_alerts(
    source_path: Path = DEFAULT_SOURCE,
    dest_dir: Path = INBOX,
    schema_path: Path = SCHEMA_PATH,
    state_path: Path = DEFAULT_STATE,
    log_path: Path = DEFAULT_LOG,
) -> dict:
    """Transmet atomiquement les nouvelles alertes valides de source_path vers dest_dir."""
    summary = {
        "source": str(source_path),
        "dest_dir": str(dest_dir),
        "read": 0,
        "transmitted": 0,
        "duplicates_skipped": 0,
        "invalid_skipped": 0,
        "output_file": None,
        "error": None,
    }

    cleanup_stale_tmp_files(dest_dir)
    cleanup_stale_tmp_files(state_path.parent)

    if not source_path.exists():
        msg = f"Fichier source introuvable : {source_path}"
        summary["error"] = msg
        log_transmission(log_path, {"event": "relay_error", "source": str(source_path), "error": msg})
        raise FileNotFoundError(msg)

    seen = load_seen_fingerprints(state_path, log_path=log_path, source_path=source_path)

    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8-sig"))
        raw_alerts = read_alerts(source_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        msg = f"Lecture impossible de {source_path} : {exc}"
        summary["error"] = msg
        log_transmission(log_path, {"event": "relay_error", "source": str(source_path), "error": msg[:200]})
        raise ValueError(msg) from exc

    summary["read"] = len(raw_alerts)
    to_send: list[dict] = []

    for item in raw_alerts:
        try:
            validated = check_alert(item, schema)
        except (ValidationError, ValueError, TypeError) as exc:
            aid = item.get("alert_id", "?") if isinstance(item, dict) else "?"
            summary["invalid_skipped"] += 1
            log_transmission(log_path, {
                "event": "relay_alert_invalid",
                "source": str(source_path),
                "alert_id": aid,
                "error": str(exc)[:200],
            })
            continue

        fp = alert_fingerprint(validated)
        if fp in seen:
            summary["duplicates_skipped"] += 1
            continue
        seen.add(fp)
        to_send.append(validated)

    if to_send:
        payload = json.dumps(to_send, indent=2, ensure_ascii=False) + "\n"
        batch_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        out_path = _unique_batch_path(dest_dir, source_path.stem, batch_hash)
        write_json_atomic(out_path, payload)
        save_seen_fingerprints(state_path, seen)
        summary["transmitted"] = len(to_send)
        summary["output_file"] = str(out_path)
        log_transmission(log_path, {
            "event": "relay_ok",
            "source": str(source_path),
            "output_file": out_path.name,
            "transmitted": len(to_send),
            "duplicates_skipped": summary["duplicates_skipped"],
            "invalid_skipped": summary["invalid_skipped"],
        })
    else:
        log_transmission(log_path, {
            "event": "relay_noop",
            "source": str(source_path),
            "duplicates_skipped": summary["duplicates_skipped"],
            "invalid_skipped": summary["invalid_skipped"],
        })

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Transmet les alertes Tâche 7 vers l'Agent IA (sans exécution réseau).")
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE, help="Fichier JSON source (Tâche 7)")
    parser.add_argument("--dest-dir", type=Path, default=INBOX, help="Dossier inbox de l'Agent IA")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE, help="Fichier d'état anti-doublon")
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG, help="Journal JSONL de transmission")
    args = parser.parse_args()

    result = relay_alerts(
        source_path=args.source,
        dest_dir=args.dest_dir,
        state_path=args.state,
        log_path=args.log,
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
