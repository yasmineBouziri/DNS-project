# Architecture globale, Pipeline complet & Guide de démonstration

Ce document décrit l'architecture globale du laboratoire **DNS Sécurisé et Résilient**, la communication réelle entre les 8 tâches, le fonctionnement du pipeline complet et les procédures de démonstration (scénario nominal et scénario de panne/dégradation).

---

## 1. Architecture globale et flux de communication

```mermaid
flowchart LR
    U["Opérateur / Navigateur<br/>(http://127.0.0.1:5000)"] --> UI["Console Flask (src/app.py)<br/>Préflight + .venv isolé"]
    UI -->|Vagrant / VBoxManage| VM["6 VMs + attacker optionnelle<br/>(Tâche 1)"]
    UI -->|SSH non interactif| CL["client (10.10.10.10)<br/>dig / kdig / tshark / scenario"]
    CL -->|DNS :53 · DoT :853 · DoH :443| RE["resolver Unbound (10.10.10.20)<br/>Cache + DNSSEC + DoT/DoH (Tâches 3,4,5)"]
    RE -->|Via router .10.1 / .20.1| PR["primary BIND9 (10.10.20.30)<br/>Zone signée DNSSEC (Tâches 2,4)"]
    PR -->|AXFR| SE["secondary BIND9 (10.10.20.31)<br/>Réplication (Tâche 2)"]
    SU["supervision (10.10.30.50)<br/>Prometheus :9090 + Grafana :3000 (Tâche 6)"] -->|Scrape exporters :9100/:9119/:9167| RE
    SU -->|Scrape exporters| PR
    SU -->|Scrape exporters| SE
    UI -->|collect_data.py + prepare_ml_dataset.py| ML["Modèle LOF existant<br/>final/src/detect.py (Tâche 7)"]
    ML -->|alerts.json| REL["Relais SHA-256<br/>relay_alerts.py (Tâche 8)"]
    REL -->|agent-ia/alertes/| IA["Agent IA supervisé (Dry-Run)<br/>Validation humaine (Tâche 8)"]
```

---

## 2. Les 11 étapes vérifiables du Pipeline (`/pipeline`)

1. **VMs prêtes (`vms_ready`)** : vérifie l'état des 6 VMs principales (`router`, `primary`, `secondary`, `resolver`, `client`, `supervision`) via `vagrant status` (avec repli rapide `VBoxManage` en cas de latence Windows) et peut démarrer les VMs manquantes si l'option est confirmée.
2. **Services DNS (`dns_services`)** : vérifie `named` (`primary`/`secondary`), `unbound` (`resolver`) et effectue une résolution test `www.lab.test` depuis `client`.
3. **Campagne de requêtes (`scenario_campaign`)** : exécute `scripts/run_dns_scenario.py` sur `client` avec synchronisation sur l'horloge Prometheus et les bornes réelles de scrape de 15 s.
4. **Collecte Prometheus (`prometheus_collect`)** : attend la fin du scrape Prometheus couvrant la dernière fenêtre du scénario, exécute `scripts/collect_data.py` sur `supervision`, puis rapatrie `dns_dataset_prepared.csv`.
5. **Préparation & validation ML (`prepare_data`)** : aligne les fenêtres client ↔ Prometheus via `scripts/prepare_ml_dataset.py` (`build_ml_dataset`), vérifie les 12 colonnes, les valeurs manquantes via `final/src/validate_data.py` et la compatibilité `scikit-learn`.
6. **Exécution ML (`ml_detect`)** : charge le modèle pré-entraîné `final/models/lab/dns_detector_lab_without_memory_usage.joblib` via `final/src/detect.py` (aucun réentraînement automatique).
7. **Alertes réelles (`alerts_generated`)** : lit `alerts.json` généré par le modèle. Si 0 anomalie est détectée (trafic normal), les étapes 8 à 11 passent proprement en `skipped` sans fabriquer de fausse alerte.
8. **Relais (`relay_alerts`)** : transmet les alertes réelles via `agent-ia/agent/relay_alerts.py` (validation JSON Schema + déduplication SHA-256).
9. **Analyse Agent IA (`agent_analyze`)** : génère les propositions adaptées au transport (`UDP/53`, `TCP/853`, `TCP/443`) avec garde-fou `PROTECTED_IPS`.
10. **Validation humaine (`human_validation`)** : met le pipeline en attente (`awaiting_human`) jusqu'au choix explicite **Approuver** / **Refuser** par l'opérateur (en mode `dry-run` strict).
11. **Historique (`history_recorded`)** : écrit les décisions dans `agent-ia/journal/actions.jsonl` et archive les fichiers terminés dans `agent-ia/alertes/traitees/`.

---

## 3. Procédure de démonstration finale

### A. Préparation
1. Vérifier les prérequis : `python run_app.py --check-only`
2. Démarrer l'application dans son `.venv` isolé : `python run_app.py`
3. Vérifier sur `/dashboard` et `/automation` que les 6 VMs principales sont vertes (`6 / 7`, `attacker` restant `not_created`) et que `Tester les chemins réseau` affiche `11 / 11` (`ip_forward=True`).

### B. Scénario nominal (tout fonctionne)
1. **DNS classique (`/dns-classic`)** : cliquer sur **Inspecter BIND9 & SOA** (badge `Synchronisée`) et résoudre `www.lab.test` → `10.10.20.30` (`NOERROR`).
2. **Unbound & Capture (`/unbound` & `/network-capture`)** : résoudre via `10.10.10.20`, puis lancer une capture `www.lab.test` (`port 53`) → observer `client_pkt >= 2`, `resolver_pkt >= 2` et SHA-256 vérifié.
3. **DNSSEC (`/dnssec`)** : tester `www.lab.test` (`VALIDÉE (AD)`) et `nexistepas.lab.test` (`NXDOMAIN` + `NSEC` + `AD`).
4. **DoT / DoH (`/dot-doh`)** : cliquer sur **Tester les 3 protocoles** → constater le chiffrement TLS (`:853`) et HTTP/2 (`:443`) ainsi que la comparaison latence live vs archive CSV.
5. **Supervision (`/supervision`)** : vérifier `8 / 8` cibles Prometheus UP et les courbes temps réel.
6. **Pipeline E2E (`/pipeline`) — préset Nominal** : lancer `classic`, `30 s`, `4 req/s`, `ratio NX=0.1` → observer les étapes 1–7 validées (trafic normal sans fausse alerte fabriquée, ou vérification d'éventuel faux positif documenté du modèle LOF).

### C. Scénario de panne / dégradation (preuve de sécurité & détection)
1. **Falsification DNSSEC (`/dnssec`)** :
   - Cliquer sur **Simuler altération (break)** et confirmer.
   - Observer que la requête normale est **rejetée (`SERVFAIL`)** par Unbound, tandis qu'avec `+cd` coché la fausse adresse `10.10.10.40` apparaît.
   - Cliquer immédiatement sur **Restaurer la zone (restore)** pour revenir à l'état nominal (`NOERROR + AD`).
2. **Campagne dégradée dans Pipeline E2E (`/pipeline`)** :
   - Sélectionner le préset **Burst NXDOMAIN (`20 req/s`, `ratio NX=0.8`, sous-domaines aléatoires)** (ou démarrer `attacker` dans `/automation` et choisir le préset **Attaque NXDOMAIN (`attacker 20 req/s`)** ou les profils d'attaque isolée sur `/automation`).
   - Suivre les étapes 1 → 9 en direct jusqu'à la mise en attente **Étape 10 — Validation humaine**.
   - Inspecter les propositions en mode **dry-run**, choisir **Approuver** ou **Refuser**, puis constater l'étape 11 `completed` et la trace dans `agent-ia/journal/actions.jsonl`.
