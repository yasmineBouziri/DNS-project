# Agent IA — Analyse et réponse supervisée DNS (Dry-Run)

Module d'assistance à la décision pour le laboratoire DNS : il reçoit les alertes JSON issues du détecteur ML (**Tâche 7**), les valide contre un schéma strict, propose des actions adaptées au type d'anomalie et au transport (`classic`, `dot`, `doh`), demande une validation humaine explicite, puis journalise chaque décision **exclusivement en simulation (`dry-run`)**.

---

## 1. Architecture du module

| Fichier / Dossier | Rôle |
|---|---|
| `agent-ia/agent/agent.py` | Moteur principal : scrutation de `alertes/`, validation JSON Schema + ISO8601 + IP, propositions contextualisées, validation humaine (`[o]ui / [n]on`), simulation `dry-run` et journalisation JSONL UTF-8 |
| `agent-ia/agent/relay_alerts.py` | Relais explicite des alertes depuis `final/results/lab_alerts/alerts.json` (Tâche 7) vers `agent-ia/alertes/` sans doublons ni écrasement |
| `agent-ia/schemas/alerte.schema.json` | Contrat JSON Schema Draft-07 (aligné avec `final/schemas/dns_alert.schema.json`) |
| `agent-ia/exemples/` | Jeux d'alertes JSON de démonstration (`flood`, `tunneling`, `nxdomain_burst`, `amplification`, `unknown`, IP protégée, tableau Tâche 7 avec une alerte invalide) |
| `agent-ia/tests/test_agent_ia.py` | Suite de tests `pytest` hors-ligne (aucune VM ni accès réseau requis) |
| `agent-ia/requirements.txt` | Dépendance Python (`jsonschema>=4.0`) |

---

## 2. Prérequis et installation

- **Python :** 3.11+ recommandé (testé avec Python `3.12.10`).
- **Création de l'environnement virtuel** (depuis la racine du dépôt) :

```bash
python -m venv agent-ia/.venv
agent-ia\.venv\Scripts\activate      # Windows PowerShell : .\agent-ia\.venv\Scripts\Activate.ps1
# Linux / Git Bash : source agent-ia/.venv/bin/activate
```

- **Installation des dépendances :**

```bash
pip install -r agent-ia/requirements.txt
```

*(Pour exécuter également les tests automatisés, installer `pytest` dans l'environnement.)*

---

## 3. Commandes de lancement

Depuis la racine du dépôt :

```bash
# Mode surveillance continue (scrute agent-ia/alertes/*.json toutes les 2 secondes)
python agent-ia/agent/agent.py

# Mode --once : traite les alertes présentes dans alertes/ puis quitte
python agent-ia/agent/agent.py --once
```

### Fonctionnement de `--once`

Avec `--once`, `agent.py` lit une seule fois l'ensemble des fichiers `*.json` présents dans `agent-ia/alertes/` (triés par nom), soumet chaque alerte valide à l'opérateur, déplace les fichiers traités dans `alertes/traitees/` (ou `alertes/invalides/` si le fichier JSON est corrompu), puis s'arrête proprement.

### Fonctionnement du mode `dry-run`

- Le mode **`dry-run`** est le mode **par défaut** et le seul mode opérationnel implémenté : aucune règle pare-feu (`iptables` ou équivalent) n'est jamais exécutée sur le système ou les VMs.
- Les actions générées (`rate_limit`, `block_ip`, `rate_limit_global`) restent **purement descriptives et simulées** (préfixées `[SIMULATION DRY-RUN]`) et adaptées au transport détecté :
  - `classic` -> `UDP/53`
  - `dot` -> `TCP/853` (session TLS persistante)
  - `doh` -> `TCP/443` (flux HTTP/2 sur HTTPS, avertissement sur le partage du port 443)
- Toute action nécessite une confirmation interactive (`[o]ui` / `[n]on`) ; un refus enregistre `"approved": false, "result": "refused"`.
- Passer `--real` est bloqué par `NotImplementedError` (intercepté proprement : l'erreur est journalisée et le fichier reste dans `alertes/` sans perte).
- **Double garde-fou `PROTECTED_IPS` :** toutes les machines du laboratoire (`10.10.10.10` client, `10.10.10.20` resolver, `10.10.20.30/31` primary/secondary, `10.10.30.50` supervision, routeurs `10.10.{10,20,30}.1`) ainsi que les adresses loopback IPv4/IPv6 (`127.0.0.0/8`, `::1`, y compris sous forme `::ffff:...`) sont protégées : seule `notify_only` est autorisée.

---

## 4. Structure des alertes

Chaque fichier déposé dans `agent-ia/alertes/` peut contenir un **objet JSON unique** ou un **tableau JSON d'alertes** conforme à `agent-ia/schemas/alerte.schema.json` :

- **Champs requis :** `alert_id`, `timestamp` (ISO8601 avec date et heure), `anomaly_type` (`flood`, `tunneling`, `nxdomain_burst`, `amplification`, `unknown`), `severity` (`low`, `medium`, `high`, `critical`), `score` (`[0, 1]`), `source_ip` (IPv4/IPv6 valide ou `"unknown"`), `target`.
- **Champs optionnels :** `transport` (`classic`, `dot`, `doh`), `features` (`qps`, `nxdomain_rate`, `avg_query_len`, `txt_ratio`, `unique_domains`).

Exemple minimal :

```json
{
  "alert_id": "ALR-20261202-0102",
  "timestamp": "2026-12-02T01:36:23Z",
  "anomaly_type": "flood",
  "severity": "medium",
  "score": 1.0,
  "source_ip": "unknown",
  "target": "resolver (10.10.10.20)",
  "transport": "doh",
  "features": { "qps": 50.21, "nxdomain_rate": 69.72 }
}
```

---

## 5. Lien explicite avec la Tâche 7

La Tâche 7 (`final/src/detect.py`) génère des alertes dans `final/results/lab_alerts/alerts.json`. Pour les transmettre explicitement vers l'Agent IA **sans modifier `detect.py`**, **sans doublons** et **sans exécuter d'action réseau** :

```bash
# 1. Relayer les nouvelles alertes Tâche 7 vers agent-ia/alertes/
python agent-ia/agent/relay_alerts.py

# 2. Traiter le lot en dry-run avec validation humaine
python agent-ia/agent/agent.py --once
```

Options disponibles sur `relay_alerts.py` : `--source` (défaut : `final/results/lab_alerts/alerts.json`), `--dest-dir` (défaut : `agent-ia/alertes/`), `--state` et `--log`.

Garanties du relais :
- Valide chaque alerte contre le schéma JSON et les règles ISO8601/IP avant transmission.
- Conserve intégralement les `alert_id` d'origine.
- Calcule une empreinte SHA-256 par alerte dans `agent-ia/journal/t7_relay_state.json` incluant `alert_id`, `timestamp`, `anomaly_type`, `severity`, `score`, `source_ip`, `target`, `transport` **et `features`**, afin d'éviter les doublons sans supprimer deux alertes aux métriques distinctes.
- Refuse de réinitialiser silencieusement un `t7_relay_state.json` corrompu (journalise `relay_state_corrupt` et s'arrête proprement).
- Publie chaque lot de façon atomique (`.tmp` dans `agent-ia/alertes/` puis `replace()`), nettoie les `.tmp` abandonnés anciens, et génère un nom unique horodaté (`t7_<source>_<timestamp>_<hash>.json`) pour éviter toute collision dans `alertes/` et `traitees/`.
- Journalise toute transmission ou erreur de lecture/validation dans `agent-ia/journal/transmission.jsonl` (UTF-8 sans BOM).

---

## 6. Organisation des dossiers d'exécution

Les dossiers d'exécution ci-dessous sont créés automatiquement et ignorés par `.gitignore` :

| Dossier | Contenu |
|---|---|
| `agent-ia/alertes/` | Boîte de réception (`*.json`) en attente de traitement |
| `agent-ia/alertes/traitees/` | Fichiers JSON traités (renommés avec horodatage en cas de collision, jamais écrasés) |
| `agent-ia/alertes/invalides/` | Fichiers JSON illisibles ou syntaxiquement invalides (jamais écrasés) |
| `agent-ia/journal/` | Journaux UTF-8 sans BOM (`actions.jsonl`, `transmission.jsonl`), verrou mono-instance (`agent.lock`) et état du relais (`t7_relay_state.json`) |

---

## 7. Tests automatisés

```bash
python -m pytest -v agent-ia/tests/test_agent_ia.py
```

Tous les tests s'exécutent en local sans VM ni accès réseau.

---

## 8. Limites connues

- **Aucune exécution réseau réelle :** le mode `--real` est volontairement bloqué (`NotImplementedError`) ; aucune règle `iptables` n'est appliquée sur les VMs.
- **Alertes fenêtrées (`source_ip="unknown"`) :** la Tâche 7 agrège les métriques par fenêtres de 15 s et ne fournit pas d'IP source individuelle ; sur ces alertes, l'Agent IA ne propose jamais `block_ip`, uniquement `rate_limit_global` (pour `flood`/`amplification`) et `notify_only`.
- **Collision potentielle d'`alert_id` entre campagnes Tâche 7 :** `final/src/detect.py` recommence `alert_id` à `ALR-YYYYMMDD-0001` à chaque exécution ; le relais distingue les alertes par leur empreinte complète (`alert_id`, `timestamp`, `score`, `anomaly_type`, `transport`, `target`).
- **Validation interactive bloquante et reprise :** `agent.py` fonctionne en **mono-instance** (verrou `agent.lock` compatible Windows/Linux) et lit `stdin` (`input()`). En cas d'interruption (`EOFError` ou `NotImplementedError`), il distingue dans `actions.jsonl` les états `decision`, `alert_interrupted` et `alert_completed`, conserve le fichier dans `alertes/` et ne saute au redémarrage que les alertes ayant atteint `alert_completed`.

---

## 9. Intégration dans l'interface graphique (`/ai-agent` et `/pipeline`)

- **Relais explicite depuis l'interface :** permet de relayer soit les résultats historiques (`final/results/lab_alerts/alerts.json`), soit un des scénarios d'exemple, soit les alertes fraîchement produites par le pipeline ou l'onglet *Détection ML* (`relay_alerts.py` avec déduplication SHA-256).
- **Validation humaine web :** affiche chaque alerte en attente, les propositions contextualisées par protocole (`UDP/53`, `TCP/853`, `TCP/443`), le badge `IP PROTÉGÉE` (`PROTECTED_IPS`), et impose un choix explicite **Approuver** ou **Refuser** par action.
- **Sécurité dry-run stricte :** toute tentative d'activer `real=True` sur `/api/agent-ia/decide` ou `/api/pipeline/runs/<id>/validate` est rejetée en HTTP `403`.
- **Reprise et journaux :** affiche en direct les entrées récentes de `actions.jsonl` et `transmission.jsonl`, le compteur de checkpoints validés (`alert_completed`) et les fichiers archivés dans `traitees/`.

