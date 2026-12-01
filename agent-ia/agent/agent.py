#!/usr/bin/env python3
"""Agent IA DNS : reçoit les alertes ML, propose des actions,
n'applique qu'après validation humaine."""
import argparse
import ipaddress
import json
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import validate, ValidationError



BASE = Path(__file__).resolve().parent.parent
SCHEMA_PATH = BASE / "schemas" / "alerte.schema.json"
INBOX = BASE / "alertes"
DONE = INBOX / "traitees"
INVALID = INBOX / "invalides"
JOURNAL = BASE / "journal" / "actions.jsonl"

# Machines de l'infra : l'agent ne doit JAMAIS les bloquer
# Adresses critiques de l'architecture : aucune action coercitive n'est permise
# (source : README et Vagrantfile de la branche tache1-environnement)
PROTECTED_IPS = {
    "10.10.10.20",                              # Resolver
    "10.10.20.30",                              # Serveur autoritatif primaire
    "10.10.20.31",                              # Serveur autoritatif secondaire
    "10.10.30.50",                              # Supervision
    "10.10.10.1", "10.10.20.1", "10.10.30.1",   # Routeurs
}

RATE_LIMIT_QPS = 50
GLOBAL_RATE_LIMIT_QPS = 100

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(entry):
    JOURNAL.parent.mkdir(parents=True, exist_ok=True)
    entry["logged_at"] = now()
    with JOURNAL.open("a", encoding="utf-8-sig") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


# ---------- 1. Lecture et validation ----------
def read_alerts(path):
    """Un fichier peut contenir une alerte (objet) ou plusieurs (tableau)."""
    with path.open(encoding="utf-8-sig") as f:
        data = json.load(f)
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return data
    raise ValueError("le fichier doit contenir un objet ou un tableau d'alertes")


def check_alert(alert, schema):
    validate(alert, schema)
    # "unknown" = le modèle ML n'a pas identifié la source (cas normal)
    if alert["source_ip"] != "unknown":
        ipaddress.ip_address(alert["source_ip"])  # ValueError si IP invalide
    return alert


# ---------- 2. Génération des actions ----------
# ---------- 2. Génération des actions ----------
# Niveaux de risque : "faible" = sans impact sur le service,
# "moyen" = peut gêner des clients légitimes, "élevé" = coupe un accès.

def build_command(action, ip=None, qps=None):
    """Commandes de SIMULATION pour la VM résolveur (jamais exécutées en dry-run)."""
    if action == "block_ip" and ip:
        return f"iptables -I INPUT -s {ip} -j DROP"
    if action == "rate_limit" and ip:
        return (f"iptables -I INPUT -s {ip} -p udp --dport 53 "
                f"-m hashlimit --hashlimit-above {RATE_LIMIT_QPS}/sec "
                f"--hashlimit-mode srcip --hashlimit-name dnsrl -j DROP")
    if action == "rate_limit_global":
        return (f"iptables -I INPUT -p udp --dport 53 "
                f"-m hashlimit --hashlimit-above {GLOBAL_RATE_LIMIT_QPS}/sec "
                f"--hashlimit-mode srcip --hashlimit-name dnsrl_all -j DROP")
    return None


def make_action(action, ip, explanation, risk, why, command=None):
    return {
        "action": action,
        "target_ip": ip,
        "command": command,
        "explanation": explanation,   # à quoi sert l'action
        "risk": risk,                 # faible / moyen / élevé
        "justification": why,         # pourquoi pour CETTE alerte
    }


def ctx(alert):
    """Résumé des chiffres de l'alerte, pour les justifications."""
    f = alert.get("features") or {}
    parts = [f"score {alert['score']}", f"gravité {alert['severity']}"]
    if "qps" in f:
        parts.append(f"{f['qps']:.0f} req/s")
    if "nxdomain_rate" in f:
        parts.append(f"NXDOMAIN {f['nxdomain_rate']:.1f}")
    return ", ".join(parts)


def inform(ip, why, risk="faible"):
    return make_action(
        "notify_only", ip,
        "Aucune modification : l'alerte est consignée pour analyse par l'administrateur.",
        risk, why)


def propose_actions(alert):
    ip = alert["source_ip"]
    atype = alert["anomaly_type"]
    sev = alert["severity"]
    has_ip = ip != "unknown"
    high = sev in ("high", "critical")
    c = ctx(alert)
    actions = []

    if atype == "flood":
        if has_ip:
            actions.append(make_action(
                "rate_limit", ip,
                "Plafonne le débit de la source pour protéger le résolveur sans la couper.",
                "moyen",
                f"Flood depuis {ip} ({c}) : limiter à {RATE_LIMIT_QPS} req/s.",
                build_command("rate_limit", ip)))
            if high:
                actions.append(make_action(
                    "block_ip", ip,
                    "Coupe totalement la source : arrête l'attaque mais aussi tout trafic légitime de cette IP.",
                    "élevé",
                    f"Gravité {sev} et limitation insuffisante probable ({c}) : blocage complet.",
                    build_command("block_ip", ip)))
        else:
            actions.append(make_action(
                "rate_limit_global", "unknown",
                "Plafonne le débit par IP source sur le résolveur, sans connaître l'attaquant.",
                "moyen",
                f"Flood sans source identifiée ({c}) : protéger la disponibilité du résolveur.",
                build_command("rate_limit_global")))
            actions.append(inform(
                "unknown",
                "Identifier la source dans les logs Unbound ou une capture Wireshark, "
                "puis relancer l'analyse avec une IP."))

    elif atype == "tunneling":
        if has_ip:
            actions.append(make_action(
                "block_ip", ip,
                "Coupe la source pour stopper une possible exfiltration de données par DNS.",
                "élevé",
                f"Tunneling DNS depuis {ip} ({c}) : exfiltration probable."
                if high else f"Tunneling DNS suspecté depuis {ip} ({c}).",
                build_command("block_ip", ip)))
        actions.append(inform(
            ip, "Analyser les noms interrogés (requêtes longues, types TXT, nombreux "
                "sous-domaines) et le transport utilisé avant de conclure.",
            "moyen" if high else "faible"))

    elif atype == "nxdomain_burst":
        if has_ip:
            actions.append(make_action(
                "rate_limit", ip,
                "Freine une source qui génère beaucoup de noms inexistants (scan ou DGA).",
                "moyen",
                f"Rafale de NXDOMAIN depuis {ip} ({c}).",
                build_command("rate_limit", ip)))
        actions.append(inform(
            ip, f"Rafale de NXDOMAIN ({c}) : vérifier une machine infectée (DGA) "
                "ou un scan de noms ; le cache négatif limite l'impact."))

    elif atype == "amplification":
        if has_ip:
            actions.append(make_action(
                "rate_limit", ip,
                "Limite les réponses renvoyées vers une adresse peut-être usurpée.",
                "moyen",
                f"Amplification ({c}) : {ip} est peut-être une victime usurpée, "
                "préférer la limitation au blocage.",
                build_command("rate_limit", ip)))
        else:
            actions.append(make_action(
                "rate_limit_global", "unknown",
                "Plafonne le débit de réponses du résolveur.",
                "moyen", f"Amplification sans source identifiée ({c}).",
                build_command("rate_limit_global")))
        actions.append(inform(
            ip, "Vérifier que le résolveur n'est pas ouvert à Internet "
                "(access-control d'Unbound) et limiter les réponses ANY/TXT volumineuses."))

    else:  # unknown
        if high:
            actions.append(inform(
                ip, f"Anomalie de type inconnu mais gravité {sev} ({c}) : "
                    "analyse manuelle prioritaire (logs, capture réseau).",
                "moyen"))
        else:
            actions.append(inform(
                ip, f"Anomalie de faible importance non classée ({c}) : "
                    "surveiller, aucune action recommandée."))

    # Garde-fou : jamais d'action coercitive sur l'infrastructure
    if ip in PROTECTED_IPS:
        actions = [inform(
            ip, f"IP protégée (infra) : action coercitive refusée. "
                f"Alerte {atype} ({c}) à examiner par l'administrateur.")]

    # Pas de doublons
    seen, unique = set(), []
    for a in actions:
        key = (a["action"], a["target_ip"], a["justification"])
        if key not in seen:
            seen.add(key)
            unique.append(a)
    return unique


# ---------- 3. Validation humaine ----------
def ask_human(alert, action):
    print(f"Action proposée : {action['action']} sur {action['target_ip']}")
    print(f"But             : {action['explanation']}")
    print(f"Risque          : {action['risk']}")
    print(f"Pourquoi        : {action['justification']}")
    if action["command"]:
        print(f"Commande        : {action['command']}")
    while True:
        rep = input("Valider cette action ? [o]ui / [n]on : ").strip().lower()
        if rep in ("o", "oui"):
            return True
        if rep in ("n", "non"):
            return False


# ---------- 4. Application ----------
def apply_action(action, real):
    if action.get("target_ip") in PROTECTED_IPS and action["action"] != "notify_only":
        return "REFUSÉE : IP protégée"
    if action["action"] == "notify_only" or not action["command"]:
        return "notified"
    if not real:
        return "dry-run (non exécuté)"
    # Étape 4 : exécution réelle sur la VM résolveur
    raise NotImplementedError("Exécution réelle : prévue à l'étape 4")


# ---------- Boucle principale ----------
def handle_alert(alert, real):
    log({"event": "alert_received", "alert_id": alert["alert_id"],
         "anomaly_type": alert["anomaly_type"], "severity": alert["severity"]})
    for action in propose_actions(alert):
        approved = ask_human(alert, action)
        if approved:
            result = apply_action(action, real)
            print(f"-> Appliquée : {result}")
        else:
            result = "refused"
            print("-> Refusée, aucune action appliquée.")
        log({"event": "decision", "alert_id": alert["alert_id"],
             "action": action["action"], "target_ip": action["target_ip"],
             "risk": action["risk"], "justification": action["justification"],
             "approved": approved, "result": result})


def process(path, schema, real):
    try:
        raw_alerts = read_alerts(path)
    except (ValueError, json.JSONDecodeError) as e:
        print(f"[!] {path.name} illisible : {e}")
        log({"event": "file_invalid", "file": path.name, "error": str(e)[:200]})
        INVALID.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), INVALID / path.name)
        return

    for item in raw_alerts:
        try:
            alert = check_alert(item, schema)
        except (ValidationError, ValueError, TypeError) as e:
            aid = item.get("alert_id", "?") if isinstance(item, dict) else "?"
            print(f"[!] Alerte {aid} invalide (ignorée) : {str(e).splitlines()[0]}")
            log({"event": "alert_invalid", "file": path.name,
                 "alert_id": aid, "error": str(e)[:200]})
            continue  # une alerte mal formée n'arrête pas les autres
        handle_alert(alert, real)

    DONE.mkdir(parents=True, exist_ok=True)
    shutil.move(str(path), DONE / path.name)

def main():
    p = argparse.ArgumentParser(description="Agent IA DNS")
    p.add_argument("--once", action="store_true", help="traiter les alertes présentes puis quitter")
    p.add_argument("--real", action="store_true", help="exécuter réellement les commandes (étape 4)")
    args = p.parse_args()

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8-sig"))
    INBOX.mkdir(parents=True, exist_ok=True)
    print(f"Agent démarré (mode {'RÉEL' if args.real else 'dry-run'}). Surveillance de {INBOX}")

    while True:
        for f in sorted(INBOX.glob("*.json")):
            process(f, schema, args.real)
        if args.once:
            break
        time.sleep(2)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAgent arrêté.")