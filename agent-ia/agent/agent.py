#!/usr/bin/env python3
"""Agent IA DNS : reçoit les alertes ML, propose des actions simulées
et n'applique (en dry-run uniquement) qu'après validation humaine."""

import argparse
from datetime import datetime, timezone
import ipaddress
import json
import os
import shutil
import time
from pathlib import Path

from jsonschema import ValidationError, validate

if os.name == "nt":
    import msvcrt
else:
    import fcntl


BASE = Path(__file__).resolve().parent.parent
SCHEMA_PATH = BASE / "schemas" / "alerte.schema.json"
INBOX = BASE / "alertes"
DONE = INBOX / "traitees"
INVALID = INBOX / "invalides"
JOURNAL = BASE / "journal" / "actions.jsonl"
LOCK_PATH = BASE / "journal" / "agent.lock"

# Adresses critiques de l'architecture : aucune action coercitive n'est permise.
INFRA_PROTECTED_IPS = {
    "10.10.10.10",                              # Client du laboratoire
    "10.10.10.20",                              # Resolver Unbound
    "10.10.20.30",                              # Serveur autoritatif primaire
    "10.10.20.31",                              # Serveur autoritatif secondaire
    "10.10.30.50",                              # Supervision Prometheus / Grafana
    "10.10.10.1", "10.10.20.1", "10.10.30.1",   # Routeurs inter-zones
    "127.0.0.1", "::1",                         # Loopback IPv4 / IPv6
}
PROTECTED_IPS = INFRA_PROTECTED_IPS

RATE_LIMIT_QPS = 50
GLOBAL_RATE_LIMIT_QPS = 100

TRANSPORT_INFO = {
    "classic": {
        "label": "DNS classique (UDP/53)",
        "channel": "UDP/53",
        "advice": "trafic DNS en clair sur UDP/53 ; vérifier les requêtes sources et limiter les rafales UDP.",
    },
    "dot": {
        "label": "DoT (TCP/853)",
        "channel": "TCP/853",
        "advice": "session TLS persistante sur TCP/853 ; une connexion réutilise souvent plusieurs requêtes.",
    },
    "doh": {
        "label": "DoH (TCP/443)",
        "channel": "TCP/443",
        "advice": "flux HTTP/2 sur TCP/443 ; éviter tout blocage large susceptible d'affecter HTTPS légitime.",
    },
}


class InstanceLock:
    """Verrou mono-instance portable (Windows/Linux), libéré automatiquement à l'arrêt ou crash."""

    def __init__(self, lock_path: Path):
        self.lock_path = lock_path
        self._fp = None

    def __enter__(self):
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fp = self.lock_path.open("a+", encoding="utf-8")
        try:
            fp.seek(0)
            if os.name == "nt":
                msvcrt.locking(fp.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl.flock(fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fp.seek(0)
            fp.truncate()
            fp.write(f"pid={os.getpid()} started_at={now()}\n")
            fp.flush()
        except OSError as exc:
            fp.close()
            raise RuntimeError(
                f"Une autre instance de l'Agent IA est déjà en cours d'exécution ({self.lock_path})."
            ) from exc
        self._fp = fp
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._fp is None:
            return False
        try:
            self._fp.seek(0)
            if os.name == "nt":
                msvcrt.locking(self._fp.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(self._fp.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            self._fp.close()
            self._fp = None
        return False


def now() -> str:
    """Horodatage UTC ISO8601 à la seconde."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(entry: dict) -> None:
    """Ajoute une entrée JSONL encodée en UTF-8 sans BOM."""
    JOURNAL.parent.mkdir(parents=True, exist_ok=True)
    record = dict(entry)
    record["logged_at"] = now()
    with JOURNAL.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def alert_checkpoint_key(file_name: str, index: int, alert: dict) -> str:
    """Clé de reprise unique pour une alerte dans un fichier d'entrée donné."""
    return f"{file_name}#{index}:{alert.get('alert_id', '?')}:{alert.get('timestamp', '?')}"


def load_completed_checkpoints(journal_path: Path = JOURNAL) -> set[str]:
    """Charge uniquement les alertes dont le traitement complet ('alert_completed') est confirmé."""
    if not journal_path.exists():
        return set()
    completed: set[str] = set()
    with journal_path.open("r", encoding="utf-8-sig") as f:
        for line in f:
            text = line.strip()
            if not text:
                continue
            try:
                entry = json.loads(text)
            except json.JSONDecodeError:
                continue
            if entry.get("event") == "alert_completed" and entry.get("checkpoint_key"):
                completed.add(str(entry["checkpoint_key"]))
    return completed


# ---------- 1. Lecture et validation ----------
def parse_iso8601_timestamp(value: str) -> datetime:
    """Valide un horodatage ISO8601 contenant date et heure (avec ou sans microsecondes)."""
    if not isinstance(value, str):
        raise ValueError("timestamp doit être une chaîne ISO8601")
    text = value.strip()
    if not text or ("T" not in text and "t" not in text and " " not in text):
        raise ValueError(f"timestamp ISO8601 incomplet (date+heure requis) : {value!r}")
    return datetime.fromisoformat(text)


def normalize_ip(raw_ip: str) -> str:
    """Normalise une adresse IPv4/IPv6 ou conserve 'unknown'."""
    if not isinstance(raw_ip, str):
        raise ValueError("source_ip doit être une chaîne")
    text = raw_ip.strip()
    if text == "unknown":
        return "unknown"
    ip_obj = ipaddress.ip_address(text)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return str(ip_obj.ipv4_mapped)
    return str(ip_obj)


def is_protected_ip(raw_ip: str | None) -> bool:
    """Retourne True si l'IP correspond à une machine protégée du lab ou au loopback."""
    if not raw_ip or raw_ip == "unknown":
        return False
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return False

    candidates = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        candidates.append(ip_obj.ipv4_mapped)
    return any(str(c) in PROTECTED_IPS or c.is_loopback for c in candidates)


def read_alerts(path: Path) -> list:
    """Un fichier peut contenir une alerte (objet) ou plusieurs (tableau)."""
    with path.open(encoding="utf-8-sig") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    raise ValueError("le fichier doit contenir un objet ou un tableau d'alertes")


def check_alert(alert: dict, schema: dict) -> dict:
    """Valide le schéma JSON, le timestamp ISO8601 et normalise source_ip."""
    validate(alert, schema)
    parse_iso8601_timestamp(alert["timestamp"])
    normalized = dict(alert)
    normalized["source_ip"] = normalize_ip(alert["source_ip"])
    return normalized


# ---------- 2. Génération des actions (simulation uniquement) ----------
def get_transport_context(transport: str | None) -> dict:
    """Retourne les métadonnées descriptives d'un transport DNS."""
    if transport in TRANSPORT_INFO:
        return TRANSPORT_INFO[transport]
    return {
        "label": "transport non précisé",
        "channel": "DNS",
        "advice": "identifier le transport (UDP/53, DoT TCP/853 ou DoH TCP/443) avant intervention.",
    }


def build_command(action: str, ip: str | None = None, transport: str | None = None) -> str | None:
    """Construit une description simulée d'action (non opérationnelle, jamais exécutée)."""
    tinfo = get_transport_context(transport)
    channel = tinfo["channel"]
    if action == "block_ip" and ip:
        return f"[SIMULATION DRY-RUN] Bloquer la source {ip} sur {channel} (aucune règle appliquée)"
    if action == "rate_limit" and ip:
        return (
            f"[SIMULATION DRY-RUN] Plafonner {ip} sur {channel} à {RATE_LIMIT_QPS} req/s "
            "(aucune règle appliquée)"
        )
    if action == "rate_limit_global":
        return (
            f"[SIMULATION DRY-RUN] Plafonner globalement les requêtes sur {channel} "
            f"à {GLOBAL_RATE_LIMIT_QPS} req/s (aucune règle appliquée)"
        )
    return None


def make_action(
    action: str,
    ip: str,
    explanation: str,
    risk: str,
    why: str,
    command: str | None = None,
    transport: str | None = None,
) -> dict:
    """Construit une proposition d'action structurée."""
    return {
        "action": action,
        "target_ip": ip,
        "transport": transport,
        "command": command,
        "explanation": explanation,
        "risk": risk,
        "justification": why,
    }


def ctx(alert: dict) -> str:
    """Résumé chiffré et transport de l'alerte pour les justifications."""
    f = alert.get("features") or {}
    tinfo = get_transport_context(alert.get("transport"))
    parts = [f"score {alert['score']}", f"gravité {alert['severity']}", tinfo["label"]]
    if "qps" in f:
        parts.append(f"{f['qps']:.2f} req/s")
    if "nxdomain_rate" in f:
        parts.append(f"NXDOMAIN {f['nxdomain_rate']:.1f}%")
    return ", ".join(parts)


def inform(ip: str, why: str, risk: str = "faible", transport: str | None = None) -> dict:
    """Proposition purement informative sans filtrage."""
    return make_action(
        "notify_only",
        ip,
        "Aucune modification : l'alerte est consignée pour analyse par l'administrateur.",
        risk,
        why,
        command=None,
        transport=transport,
    )


def propose_actions(alert: dict) -> list[dict]:
    """Génère les propositions d'actions simulées en fonction du type, du transport et de l'IP."""
    ip = normalize_ip(alert["source_ip"])
    atype = alert["anomaly_type"]
    sev = alert["severity"]
    transport = alert.get("transport")
    tinfo = get_transport_context(transport)
    has_ip = ip != "unknown"
    high = sev in ("high", "critical")
    c = ctx(alert)
    actions: list[dict] = []

    if atype == "flood":
        if has_ip:
            actions.append(make_action(
                "rate_limit",
                ip,
                f"Plafonne le débit simulé de la source sur {tinfo['channel']} sans couper le service.",
                "moyen",
                f"Flood depuis {ip} ({c}) : limiter à {RATE_LIMIT_QPS} req/s ({tinfo['advice']}).",
                build_command("rate_limit", ip, transport),
                transport=transport,
            ))
            if high:
                actions.append(make_action(
                    "block_ip",
                    ip,
                    f"Coupe simulée de la source sur {tinfo['channel']} : arrête l'attaque mais aussi le trafic légitime.",
                    "élevé",
                    f"Gravité {sev} et limitation insuffisante probable ({c}).",
                    build_command("block_ip", ip, transport),
                    transport=transport,
                ))
        else:
            actions.append(make_action(
                "rate_limit_global",
                "unknown",
                f"Plafonnement global simulé sur {tinfo['channel']}, sans IP source identifiée.",
                "moyen",
                f"Flood sans source identifiée ({c}) : protéger le résolveur ({tinfo['advice']}).",
                build_command("rate_limit_global", transport=transport),
                transport=transport,
            ))
            actions.append(inform(
                "unknown",
                f"Identifier la source sur {tinfo['channel']} dans les logs Unbound ou une capture PCAP.",
                transport=transport,
            ))

    elif atype == "tunneling":
        if has_ip:
            actions.append(make_action(
                "block_ip",
                ip,
                f"Blocage simulé sur {tinfo['channel']} pour stopper une possible exfiltration DNS.",
                "élevé",
                f"Tunneling DNS depuis {ip} ({c}) : exfiltration probable."
                if high else f"Tunneling DNS suspecté depuis {ip} ({c}).",
                build_command("block_ip", ip, transport),
                transport=transport,
            ))
        actions.append(inform(
            ip,
            f"Analyser les requêtes TXT/sous-domaines sur {tinfo['label']} ({tinfo['advice']}).",
            "moyen" if high else "faible",
            transport=transport,
        ))

    elif atype == "nxdomain_burst":
        if has_ip:
            actions.append(make_action(
                "rate_limit",
                ip,
                f"Freine en simulation une source générant des rafales NXDOMAIN sur {tinfo['channel']}.",
                "moyen",
                f"Rafale NXDOMAIN depuis {ip} ({c}).",
                build_command("rate_limit", ip, transport),
                transport=transport,
            ))
        actions.append(inform(
            ip,
            f"Rafale NXDOMAIN sur {tinfo['label']} ({c}) : vérifier DGA ou énumération ; {tinfo['advice']}",
            transport=transport,
        ))

    elif atype == "amplification":
        if has_ip:
            actions.append(make_action(
                "rate_limit",
                ip,
                f"Limite simulée des réponses sur {tinfo['channel']} vers une IP potentiellement usurpée.",
                "moyen",
                f"Amplification ({c}) : {ip} peut être usurpée, préférer limitation au blocage.",
                build_command("rate_limit", ip, transport),
                transport=transport,
            ))
        else:
            actions.append(make_action(
                "rate_limit_global",
                "unknown",
                f"Plafonnement global simulé des réponses sur {tinfo['channel']}.",
                "moyen",
                f"Amplification sans source identifiée ({c}).",
                build_command("rate_limit_global", transport=transport),
                transport=transport,
            ))
        actions.append(inform(
            ip,
            f"Vérifier l'access-control Unbound et les réponses volumineuses sur {tinfo['label']}.",
            transport=transport,
        ))

    else:  # unknown
        if high:
            actions.append(inform(
                ip,
                f"Anomalie de type inconnu et gravité {sev} sur {tinfo['label']} ({c}) : "
                "analyse manuelle prioritaire (logs, capture réseau).",
                "moyen",
                transport=transport,
            ))
        else:
            actions.append(inform(
                ip,
                f"Anomalie de faible gravité non classée sur {tinfo['label']} ({c}) : "
                "surveiller, aucune action recommandée.",
                transport=transport,
            ))

    # Garde-fou strict : jamais d'action coercitive sur une machine protégée ou loopback.
    if is_protected_ip(ip):
        actions = [inform(
            ip,
            f"IP protégée ({ip}, infrastructure/loopback) : action coercitive refusée. "
            f"Alerte {atype} sur {tinfo['label']} ({c}) à examiner manuellement.",
            transport=transport,
        )]

    seen, unique = set(), []
    for a in actions:
        key = (a["action"], a["target_ip"], a["justification"])
        if key not in seen:
            seen.add(key)
            unique.append(a)
    return unique


# ---------- 3. Validation humaine ----------
def ask_human(alert: dict, action: dict) -> bool:
    """Demande confirmation explicite à l'opérateur avant toute décision."""
    print(f"Action proposée : {action['action']} sur {action['target_ip']}")
    if action.get("transport"):
        print(f"Transport       : {get_transport_context(action['transport'])['label']}")
    print(f"But             : {action['explanation']}")
    print(f"Risque          : {action['risk']}")
    print(f"Pourquoi        : {action['justification']}")
    if action["command"]:
        print(f"Simulation      : {action['command']}")
    while True:
        rep = input("Valider cette action ? [o]ui / [n]on : ").strip().lower()
        if rep in ("o", "oui"):
            return True
        if rep in ("n", "non"):
            return False


# ---------- 4. Application (dry-run strict) ----------
def apply_action(action: dict, real: bool) -> str:
    """Applique en dry-run uniquement ; refuse les IPs protégées et bloque --real."""
    if is_protected_ip(action.get("target_ip")) and action["action"] != "notify_only":
        return "REFUSÉE : IP protégée"
    if action["action"] == "notify_only" or not action["command"]:
        return "notified"
    if not real:
        return "dry-run (non exécuté)"
    raise NotImplementedError("Exécution réelle non implémentée : mode dry-run uniquement.")


def move_without_overwrite(src: Path, dest_dir: Path) -> Path | None:
    """Déplace src vers dest_dir sans jamais écraser ni faire tomber la boucle sur OSError."""
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / src.name
        if dest.exists():
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            counter = 1
            while True:
                suffix = f"_{stamp}" if counter == 1 else f"_{stamp}_{counter}"
                candidate = dest_dir / f"{src.stem}{suffix}{src.suffix}"
                if not candidate.exists():
                    dest = candidate
                    break
                counter += 1
        shutil.move(str(src), str(dest))
        return dest
    except (OSError, PermissionError, FileNotFoundError) as exc:
        print(f"[!] Déplacement impossible de {src.name} vers {dest_dir} : {exc}")
        log({
            "event": "move_error",
            "file": src.name,
            "dest_dir": str(dest_dir),
            "error_type": type(exc).__name__,
            "error": str(exc)[:200],
        })
        return None


# ---------- Boucle principale ----------
def handle_alert(alert: dict, real: bool, checkpoint_key: str | None = None) -> None:
    """Traite une alerte validée en distinguant decision, alert_interrupted et alert_completed."""
    log({
        "event": "alert_received",
        "alert_id": alert["alert_id"],
        "checkpoint_key": checkpoint_key,
        "anomaly_type": alert["anomaly_type"],
        "severity": alert["severity"],
        "transport": alert.get("transport"),
    })
    for action in propose_actions(alert):
        try:
            approved = ask_human(alert, action)
        except EOFError as exc:
            log({
                "event": "processing_error",
                "alert_id": alert["alert_id"],
                "checkpoint_key": checkpoint_key,
                "action": action["action"],
                "error_type": "EOFError",
                "error": "Entrée standard fermée lors de la validation humaine.",
            })
            log({
                "event": "alert_interrupted",
                "alert_id": alert["alert_id"],
                "checkpoint_key": checkpoint_key,
                "reason": "EOFError",
            })
            raise exc

        if approved:
            try:
                result = apply_action(action, real)
            except NotImplementedError as exc:
                log({
                    "event": "processing_error",
                    "alert_id": alert["alert_id"],
                    "checkpoint_key": checkpoint_key,
                    "action": action["action"],
                    "target_ip": action["target_ip"],
                    "error_type": "NotImplementedError",
                    "error": str(exc),
                })
                log({
                    "event": "alert_interrupted",
                    "alert_id": alert["alert_id"],
                    "checkpoint_key": checkpoint_key,
                    "reason": "NotImplementedError",
                })
                raise exc
            print(f"-> Appliquée : {result}")
        else:
            result = "refused"
            print("-> Refusée, aucune action appliquée.")

        log({
            "event": "decision",
            "alert_id": alert["alert_id"],
            "checkpoint_key": checkpoint_key,
            "action": action["action"],
            "target_ip": action["target_ip"],
            "transport": action.get("transport"),
            "risk": action["risk"],
            "justification": action["justification"],
            "approved": approved,
            "result": result,
        })

    log({
        "event": "alert_completed",
        "alert_id": alert["alert_id"],
        "checkpoint_key": checkpoint_key,
    })


def process(path: Path, schema: dict, real: bool, completed_keys: set[str] | None = None) -> str:
    """Traite un fichier JSON d'alertes ; retourne 'done', 'invalid', 'aborted' ou 'move_error'."""
    if completed_keys is None:
        completed_keys = load_completed_checkpoints(JOURNAL)

    try:
        raw_alerts = read_alerts(path)
    except (ValueError, json.JSONDecodeError, OSError) as exc:
        print(f"[!] {path.name} illisible : {exc}")
        log({"event": "file_invalid", "file": path.name, "error": str(exc)[:200]})
        moved = move_without_overwrite(path, INVALID)
        return "invalid" if moved is not None else "move_error"

    for idx, item in enumerate(raw_alerts):
        try:
            alert = check_alert(item, schema)
        except (ValidationError, ValueError, TypeError) as exc:
            aid = item.get("alert_id", "?") if isinstance(item, dict) else "?"
            print(f"[!] Alerte {aid} invalide (ignorée) : {str(exc).splitlines()[0]}")
            log({
                "event": "alert_invalid",
                "file": path.name,
                "index": idx,
                "alert_id": aid,
                "error": str(exc)[:200],
            })
            continue

        cp_key = alert_checkpoint_key(path.name, idx, alert)
        if cp_key in completed_keys:
            continue

        try:
            handle_alert(alert, real, checkpoint_key=cp_key)
            completed_keys.add(cp_key)
        except (EOFError, NotImplementedError) as exc:
            print(f"[!] Traitement interrompu sur {path.name} ({type(exc).__name__}) ; alertes restantes conservées dans {INBOX}.")
            return "aborted"

    moved = move_without_overwrite(path, DONE)
    return "done" if moved is not None else "move_error"


def main() -> None:
    parser = argparse.ArgumentParser(description="Agent IA DNS (dry-run)")
    parser.add_argument("--once", action="store_true", help="traiter les alertes présentes puis quitter")
    parser.add_argument("--real", action="store_true", help="refusé (non implémenté : dry-run uniquement)")
    args = parser.parse_args()

    with InstanceLock(LOCK_PATH):
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8-sig"))
        INBOX.mkdir(parents=True, exist_ok=True)
        print(f"Agent démarré (mode {'RÉEL [non implémenté]' if args.real else 'dry-run'}). Surveillance de {INBOX}")
        completed_keys = load_completed_checkpoints(JOURNAL)

        while True:
            aborted = False
            for file_path in sorted(INBOX.glob("*.json")):
                status = process(file_path, schema, args.real, completed_keys=completed_keys)
                if status == "aborted":
                    aborted = True
                    break
            if args.once or aborted:
                break
            time.sleep(2)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, RuntimeError) as exc:
        if isinstance(exc, RuntimeError):
            print(f"[!] {exc}")
            raise SystemExit(1)
        print("\nAgent arrêté.")
