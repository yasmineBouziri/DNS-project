# DNS Sécurisé et Résilient

Projet GL3 Réseaux — Projet 10 : du DNS classique vers DNSSEC et DoT/DoH en laboratoire, avec supervision Prometheus/Grafana, détection d'anomalies par Machine Learning, Agent IA supervisé (dry-run) et console web centralisée.

---

## 1. Présentation du projet

Ce projet met en œuvre un laboratoire DNS complet en réseau virtualisé afin d'étudier le passage d'une architecture DNS classique non chiffrée vers une infrastructure sécurisée (**DNSSEC**, **DoT**, **DoH**), supervisée en continu (**Prometheus**, **Grafana**), analysée par **Machine Learning (LOF)** et assistée par un **Agent IA à validation humaine (mode `dry-run` strict)**.

L'ensemble du laboratoire est pilotable depuis une **interface graphique web Flask** (`run_app.py` / `src/app.py`) qui connecte les huit tâches du projet dans un flux continu et vérifiable.

---

## 2. Objectifs et fonctionnalités

- **Déploiement reproductible :** 6 VMs principales (+ `attacker` optionnelle) réparties en 3 zones réseau isolées reliées par un routeur Linux.
- **Infrastructure DNS complète :** serveurs autoritaires **BIND9** (`primary` / `secondary` avec réplication AXFR) et résolveur récursif/cache **Unbound**.
- **Sécurité DNS :** signature et validation cryptographique **DNSSEC** (`ECDSAP256SHA256`), chiffrement du transport **DoT** (`TCP/853`) et **DoH** (`HTTP/2 TCP/443`).
- **Observabilité & Captures :** captures réseau synchronisées **TShark** (`client` ↔ `resolver`) avec vérification **SHA-256**, métriques **Prometheus** et tableaux de bord **Grafana**.
- **Détection ML & Réponse supervisée :** modèle LOF pré-entraîné sur données réelles du laboratoire, relais idempotent SHA-256 et Agent IA en simulation `dry-run` avec validation humaine obligatoire.
- **Console web pédagogique :** explications contextuelles sur chaque tâche, mode sombre/clair, gestion contrôlée des VMs, journaux des services et **Pipeline E2E en 11 étapes**.

---

## 3. Architecture générale

```text
Console Web Flask (http://127.0.0.1:5000, .venv isolé)
  ├── Vagrant / VBoxManage       -> Gestion contrôlée des VMs (Tâche 1)
  ├── SSH non interactif         -> BIND9, Unbound, DNSSEC, DoT/DoH, TShark (Tâches 2–5)
  ├── Prometheus + Exporters     -> Scénarios, collecte & datasets 15 s (Tâche 6)
  ├── prepare_ml_dataset.py      -> Alignement strict 12 colonnes (Tâche 6 -> Tâche 7)
  ├── final/src/detect.py (LOF)  -> Détection d'anomalies & alerts.json (Tâche 7)
  └── relay_alerts.py + Agent IA -> Validation humaine en dry-run strict (Tâche 8)
```

---

## 4. Rôle des huit tâches

| Tâche | Dossier / Module | Rôle dans le projet | Documentation |
|---|---|---|---|
| **Tâche 1** | `Vagrantfile`, `scripts/test-network.sh` | Création des 3 zones réseau, routeur Linux, IPs fixes et NTP | [docs/tache1-environnement.md](docs/tache1-environnement.md) |
| **Tâche 2** | `dns/bind9/` | Serveurs autoritaires BIND9 Primary (`10.10.20.30`) et Secondary (`10.10.20.31`) | [dns/bind9/README.md](dns/bind9/README.md) |
| **Tâche 3** | `dns/unbound/` | Résolveur récursif et cache Unbound (`10.10.10.20`) | [dns/unbound/README.md](dns/unbound/README.md) |
| **Tâche 4** | `dnssec/` | Signature de `lab.test`, ancre `DS`, validation Unbound et scénario d'altération | [dnssec/README.md](dnssec/README.md) |
| **Tâche 5** | `dot-doh-certificats/` | PKI interne, DNS-over-TLS (`:853`), DNS-over-HTTPS (`:443`) et mesures | [dot-doh-certificats/README.md](dot-doh-certificats/README.md) |
| **Tâche 6** | `monitoring/`, `scripts/` | Prometheus, Grafana, exporters, scénarios DNS, collecte et adaptation ML | [docs/tache6-supervision.md](docs/tache6-supervision.md) |
| **Tâche 7** | `final/`, `docs/tache7/` | Détection d'anomalies par modèle LOF calibré sur le laboratoire | [final/README.md](final/README.md) / [docs/tache7/README.md](docs/tache7/README.md) |
| **Tâche 8** | `agent-ia/` | Relais SHA-256 et Agent IA supervisé (dry-run strict + validation humaine) | [agent-ia/README.md](agent-ia/README.md) |

Architecture complète et scénario de soutenance : [docs/architecture-et-demo.md](docs/architecture-et-demo.md).

---

## 5. Schéma du laboratoire et adresses IP

| Machine | Zone | Adresse IP | Rôle |
|---|---|---|---|
| `router` | toutes | `10.10.10.1` / `10.10.20.1` / `10.10.30.1` | Relie les 3 zones (`net.ipv4.ip_forward=1`) |
| `client` | `zone-clients` | `10.10.10.10` | Envoie les requêtes DNS (`dig`, `kdig`, `tshark`, scénarios) |
| `resolver` | `zone-clients` | `10.10.10.20` | Résolveur Unbound (DNS `:53`, DoT `:853`, DoH `:443`, DNSSEC) |
| `attacker` | `zone-clients` | `10.10.10.40` | Tests de sécurité isolés (`autostart: false`, optionnelle) |
| `primary` | `zone-dns` | `10.10.20.30` | Serveur BIND9 principal & signature DNSSEC |
| `secondary` | `zone-dns` | `10.10.20.31` | Serveur BIND9 secondaire (transfert AXFR) |
| `supervision` | `zone-supervision` | `10.10.30.50` | Prometheus (`:9090`), Grafana (`:3000`) et collecte CSV |

```text
 zone-clients (10.10.10.0/24)    zone-dns (10.10.20.0/24)    zone-supervision (10.10.30.0/24)
   client   .10                    primary   .30               supervision .50
   resolver .20                    secondary .31
   attacker .40 (optionnel)
         \                              |                           /
          \_____________ ROUTEUR (.1 dans chaque zone) ____________/
```

---

## 6. Prérequis matériels et logiciels

### Matériel recommandé
- PC Windows (ou Linux) compatible virtualisation (**VT-x / AMD-V** activé dans le BIOS).
- **8 Go de RAM minimum** (**16 Go recommandés** : les 6 VMs consomment environ 4,6 Go, `+ 0,5 Go` pour `attacker`).
- **25 Go d'espace disque libre**.

### Logiciels requis (à installer manuellement — jamais installés automatiquement)

| Composant | Version requise | Utilité | Lien officiel |
|---|---|---|---|
| **Python** | `>= 3.10` (`3.11+` / `3.12.10` recommandé) | Exécute la console web Flask, Tâche 7 (ML) et Tâche 8 (Agent IA) | https://www.python.org/downloads/ |
| **Git** (+ Git Bash sous Windows) | Récente (`2.x`) | Gestion du dépôt et exécution des scripts shell (`test-*.sh`) | https://git-scm.com/downloads |
| **Oracle VirtualBox** | `7.x` (testé avec `7.2.6`) | Hyperviseur exécutant les VMs et les réseaux internes isolés | https://www.virtualbox.org/wiki/Downloads |
| **HashiCorp Vagrant** | `>= 2.4.9` (requis pour VirtualBox 7.2) | Provisioning automatisé des VMs, IPs, routes et services | https://developer.hashicorp.com/vagrant/install |
| **Client OpenSSH (`ssh`)** | Inclus Windows 10/11 | Exécution non interactive des commandes entre la console et les VMs | https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse |
| **Wireshark** *(optionnel)* | `4.x` | Ouverture locale directe des `.pcap` (sinon téléchargement via navigateur) | https://www.wireshark.org/download.html |

---

## 7. Installation des prérequis et préparation du box Vagrant

1. Installer **Python** (cocher *Add Python to PATH* sous Windows), **Git**, **Oracle VirtualBox** et **Vagrant**, puis redémarrer le terminal (ou le PC après installation de Vagrant).
2. Vérifier que la commande `ssh` est disponible (`ssh -V`).
3. Télécharger une seule fois l'image Ubuntu 24.04 de Vagrant (~1 Go) :
   ```bash
   vagrant box add bento/ubuntu-24.04 --provider virtualbox --architecture amd64
   vagrant box list
   ```
   *(Si le box n'est plus accessible en ligne, recopier le dossier `~/.vagrant.d/boxes` d'un coéquipier.)*
4. *(Pour l'onglet Network Capture uniquement)* : s'assurer que `tshark` est installé dans les VMs `client` et `resolver` :
   ```bash
   vagrant ssh client -c "command -v tshark || (sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y tshark)"
   vagrant ssh resolver -c "command -v tshark || (sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y tshark)"
   ```

---

## 8. Création de l'environnement Python (`.venv`)

Les dépendances de l'application doivent être isolées dans un environnement virtuel `.venv` à la racine du dépôt (sans modifier le Python global ni vos autres environnements).

- **Sous Windows PowerShell :**
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  ```
  *(Si l'activation est bloquée par PowerShell : `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.)*
- **Sous Git Bash (Windows) :**
  ```bash
  python -m venv .venv
  source .venv/Scripts/activate
  ```
- **Sous Linux / macOS :**
  ```bash
  python3 -m venv .venv
  source .venv/bin/activate
  ```

---

## 9. Installation des dépendances Python

Avec `.venv` activé à la racine du dépôt :

```bash
pip install -r requirements.txt
```

Le fichier [requirements.txt](requirements.txt) regroupe :
- `Flask>=3.0,<4.0`, `PyYAML>=6.0`, `pytest>=8.0`
- Tâche 7 (`final/requirements.txt`) : `numpy`, `pandas`, `pyarrow`, `scikit-learn`, `joblib`, `matplotlib`
- Tâche 8 (`agent-ia/requirements.txt`) : `jsonschema>=4.0`

**Note de compatibilité ML :** le modèle livré (`final/models/lab/dns_detector_lab_without_memory_usage.joblib`) a été sérialisé avec **`scikit-learn 1.9.1`**. L'application vérifie automatiquement la version installée au lancement et avant toute exécution de `detect.py`.

---

## 10. Configuration du laboratoire

```bash
git clone <adresse-du-dépôt>
cd DNS-project
vagrant validate        # doit afficher : Vagrantfile validated successfully.
```

Vérifier les prérequis système et Python sans modifier le système :

```bash
python run_app.py --check-only
```

- Si un outil système indispensable (`git`, `VBoxManage`, `vagrant`, `ssh`, `python >= 3.10`) manque, l'application affiche une alerte explicite (nom, utilité, section du README) et **se ferme proprement sans tenter aucune installation ni modification système**.
- Si `.venv` n'existe pas encore, `python run_app.py` crée uniquement `.venv` dans le dépôt et y installe `requirements.txt`.

---

## 11. Démarrage de l'application

```bash
python run_app.py
```

*(Alternative si `.venv` est déjà activé et les prérequis vérifiés : `python src/app.py`.)*

Par défaut, le serveur démarre sur **`http://127.0.0.1:5000`** avec `debug=False` et des cookies de session sécurisés (`HttpOnly`, `SameSite=Lax`).

---

## 12. Utilisation de l'interface graphique

L'interface comporte **11 onglets** avec un bouton **Mode clair / Mode sombre** dans la barre supérieure et un bloc dépliable pédagogique sur chaque page :

| Onglet | URL | Fonctionnalités principales |
|---|---|---|
| **Dashboard** | `/dashboard` | KPIs VMs/services, schéma topologique 3 zones, activité récente des captures |
| **DNS classique** | `/dns-classic` | État/reload/restart BIND9 Primary & Secondary, contrôle `named-checkconf` & SOA, requêtes `dig` |
| **Automatisation** | `/automation` | Démarrage/redémarrage/arrêt contrôlés et idempotents des VMs, test des 11 chemins ICMP (TTL 64/63), journaux `journalctl` |
| **Resolver Unbound** | `/unbound` | Ports `53/853/443`, `unbound-control status`, vidage du cache, tests direct et `stub → Unbound` |
| **DNSSEC** | `/dnssec` | Vérification `dnssec-verify`, clés `DNSKEY`, ancre `DS`, `RRSIG`, tests `+dnssec`/`+cd`, falsification/restauration (`break`/`restore`) |
| **DoT / DoH** | `/dot-doh` | Ports TLS/HTTPS, certificat X.509 public, tests `kdig` (classique vs DoT vs DoH), benchmark live vs archive CSV, lien capture |
| **Supervision** | `/supervision` | Cibles Prometheus (`8/8`), Grafana, courbes `query_range`, scénarios, collecte, comparaison par protocole, pannes et export CSV/JSON |
| **Détection ML** | `/ml-detection` | Préparation live depuis supervision (`prepare_ml_dataset.py`), validation 12 colonnes & `sklearn`, exécution `detect.py`, historique persistant en direct et explorateur d'alertes |
| **Agent IA** | `/ai-agent` | Relais SHA-256 (`relay_alerts.py`), garde-fou `PROTECTED_IPS`, validation humaine Approuver/Refuser en **dry-run strict**, journaux |
| **Pipeline E2E** | `/pipeline` | Orchestration et suivi réel des **11 étapes** (mode automatique ou manuel interactif : VMs → DNS → Campagne → Prometheus → Préparation → ML → Relais → Agent IA → Validation) |
| **Network Capture** | `/network-capture` | Captures `tshark` simultanées sur `client` et `resolver`, filtres rapides, vérification SHA-256, `metadata.json` et Wireshark |

---

## 13. Lancement et arrêt des VMs

### Via l'interface (`/automation`)
- Bouton **Démarrer les 6 VMs** (avec confirmation) ou boutons par VM (**Démarrer**, **Redémarrer**, **Arrêter** avec confirmation).

### En ligne de commande
```bash
vagrant up router primary secondary resolver client supervision   # démarre les 6 VMs principales
vagrant up attacker                                              # VM optionnelle uniquement si nécessaire
vagrant status                                                   # vérifie l'état des VMs
vagrant halt                                                     # éteint les VMs proprement sans perte
vagrant destroy -f <vm>                                          # supprime uniquement la VM ciblée
```

---

## 14. Exécution des scénarios

### Via l'interface
- **Onglet Supervision (`/supervision`)** : choisir transport (`classic`, `dot`, `doh`), `dnssec` (`0`/`1`), durée (`15–45 s`), `QPS`, `Ratio NX`, type et sous-domaines aléatoires.
- **Onglet Pipeline E2E (`/pipeline`)** : présets prêts à l'emploi (*Nominal*, *Burst NXDOMAIN*, *DoH + DNSSEC*, *Attaque `attacker`*) ainsi qu'un **mode manuel interactif** pour exécuter vos propres requêtes DNS à l'étape 3.

### En ligne de commande
```bash
# Vérifications rapides du lab
bash scripts/test-network.sh
bash scripts/test-bind9.sh
bash scripts/test-monitoring.sh
bash dnssec/tests/test-dnssec.sh

# Scénario DNS instrumenté (ex. classic sur client)
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport classic --dnssec 0 --duration 30 --qps 4 --output /tmp/client_scenario.csv"
```

---

## 15. Fonctionnement du pipeline Prometheus → ML → Agent IA

```text
[Tâche 6 : VMs + Prometheus]
  run_dns_scenario.py (client) + collect_data.py (supervision)
  -> scripts/prepare_ml_dataset.py (jointure stricte des fenêtres de 15 s, 12 colonnes)
          |
          v
[Tâche 7 : Détection ML]
  final/src/validate_data.py + final/src/detect.py
  (modèle existant dns_detector_lab_without_memory_usage.joblib, jamais réentraîné)
  -> detections.csv + alerts.json
          |
          v
[Tâche 8 : Relais + Agent IA (dry-run strict)]
  agent-ia/agent/relay_alerts.py (JSON Schema + déduplication SHA-256)
  -> agent-ia/alertes/ -> propositions contextualisées + PROTECTED_IPS
  -> validation humaine obligatoire -> agent-ia/journal/actions.jsonl
```

---

## 16. Emplacement des résultats, journaux et captures

| Artefact | Emplacement |
|---|---|
| Captures réseau PCAP & `metadata.json` | `captures/<test_id>/` |
| Campagnes live & datasets ML préparés | `data/live_campaigns/<run_id>/` (inclut `ml_out/`) |
| Historique persistant des exécutions ML manuelles | `data/ml_runs/<run_id>/` |
| Datasets historiques validés (Tâche 6) | `data/` |
| Modèles & résultats livrés (Tâche 7) | `final/models/lab/`, `final/results/lab_alerts/` |
| Boîte d'alertes & archives Agent IA | `agent-ia/alertes/`, `agent-ia/alertes/traitees/` |
| Journaux Agent IA & relais | `agent-ia/journal/actions.jsonl`, `agent-ia/journal/transmission.jsonl` |
| Journaux collecte sur VM supervision | `/home/vagrant/dns-supervision/collector.log` |

---

## 17. Dépannage des erreurs fréquentes

| Problème | Cause probable & solution |
|---|---|
| Alerte prérequis manquant au lancement | Installer manuellement l'outil indiqué (VirtualBox, Vagrant, Git, OpenSSH, Python) et l'ajouter au `PATH`. |
| `vagrant status` lent ou timeout sous Windows | L'interface bascule automatiquement sur le contrôle rapide `VBoxManage` via `.vagrant/machines/`. |
| `TShark not found on VM` lors d'une capture | Installer `tshark` sur `client` et `resolver` (`sudo apt-get install -y tshark`). |
| `window_mismatch` lors de `prepare_ml_dataset.py` | Vérifier la synchronisation NTP (`monitoring/setup-ntp.sh`) et attendre ~15–20 s après la fin du scénario que Prometheus termine le scrape. |
| `duplicates_skipped` dans le relais Agent IA | Comportement normal : la déduplication SHA-256 (`t7_relay_state.json`) bloque les alertes déjà transmises. |
| Sous PowerShell, `Activate.ps1` bloqué | Exécuter `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` avant d'activer `.venv`. |
| Chemin du projet avec espaces / accents | Si Vagrant rencontre une erreur VirtualBox de chemin, utiliser un chemin simple comme `C:\Users\<nom>\DNS-project`. |

---

## 18. Limites connues du projet

- **Mode `dry-run` exclusif :** aucune règle pare-feu (`iptables`) ni blocage réseau réel n'est exécuté par l'Agent IA (`--real` est volontairement neutralisé).
- **Absence d'IP source individuelle dans les alertes fenêtrées :** Prometheus agrège par fenêtres de 15 s (`source_ip = "unknown"`), donc l'Agent IA propose `rate_limit_global` / `notify_only` sans `block_ip`.
- **Modèle ML LOF lab :** recalibré à **`1,97 %` de faux positifs** sur `lab_test.csv` (Précision **`93,6 %`**, F1 **`0,899`**, Rappel **`86,5 %`**, seuil **`1,5750`**) ; seul `classic` sans DNSSEC est validé sur grand volume (voir [docs/tache7/lab_adaptation.md](docs/tache7/lab_adaptation.md)).
- **`tshark` non provisionné dans `Vagrantfile` :** doit être présent sur `client` et `resolver` pour exécuter de nouvelles captures depuis *Network Capture*.
- **VM `attacker` :** laissée en `autostart: false` par défaut pour économiser la RAM ; elle peut être créée/démarrée à la demande depuis **Automatisation** (`Démarrer`), puis utilisée pour des profils de trafic/attaques isolées (`classic` UDP/53 et `dot` TLS/853 uniquement — `DoH` reste réservé à `client` qui installe `httpx`/`h2`).

---

## 19. Utilisation du système sans interface graphique (CLI)

Il est possible d'installer, démarrer, vérifier et exploiter l'ensemble des **8 tâches** du laboratoire directement depuis un terminal, sans lancer l'interface web Flask (`run_app.py` / `src/app.py`).

> **Important :** Le guide d'utilisation graphique (Sections 11 à 17) reste entièrement valable ; cette section décrit uniquement le pilotage **100 % en ligne de commande (CLI)**.

### 19.1 Prérequis système (installation manuelle uniquement)

VirtualBox, Vagrant, Git, OpenSSH, Python et Wireshark doivent être **installés manuellement par l'utilisateur** avant toute manipulation :

| Outil | Version requise | Rôle en mode CLI | Lien officiel |
|---|---|---|---|
| **Python** | `>= 3.10` (testé avec `3.12.10`) | Exécute les scripts de collecte, préparation ML, détection et Agent IA | https://www.python.org/downloads/ |
| **Git (+ Git Bash sous Windows)** | `2.x` | Clonage du dépôt et exécution des scripts `.sh` | https://git-scm.com/downloads |
| **Oracle VirtualBox** | `7.x` (testé avec `7.2.6`) | Hyperviseur hébergeant les 6 VMs principales (+ `attacker`) | https://www.virtualbox.org/wiki/Downloads |
| **HashiCorp Vagrant** | `>= 2.4.9` | Création, provisionnement et pilotage SSH des VMs | https://developer.hashicorp.com/vagrant/install |
| **Client OpenSSH (`ssh`)** | Inclus Windows 10/11 / Linux | Connexion SSH non interactive aux VMs | https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse |
| **Wireshark / TShark** *(optionnel)* | `4.x` (`tshark` dans les VMs) | Analyse des captures `.pcap` de la Tâche 5 | https://www.wireshark.org/download.html |

### 19.2 Préparation de l'environnement CLI (`.venv` isolé)

Toutes les dépendances Python doivent être installées dans un environnement virtuel **`.venv` isolé à la racine du dépôt**, jamais dans le Python global du système.

1. **Ouvrir un terminal dans le répertoire du projet :**
   ```bash
   cd DNS-project
   ```

2. **Vérifier les outils système sans rien installer automatiquement :**
   ```bash
   git --version
   python --version
   vagrant --version
   VBoxManage --version
   ssh -V
   ```
   *(Contrôle global en lecture seule disponible également via : `python run_app.py --check-only --no-venv`.)*

3. **Créer et activer `.venv` :**
   - **Windows PowerShell :**
     ```powershell
     python -m venv .venv
     .\.venv\Scripts\Activate.ps1
     ```
     *(Si bloqué sous PowerShell : `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`.)*
   - **Windows Git Bash :**
     ```bash
     python -m venv .venv
     source .venv/Scripts/activate
     ```
   - **Linux / macOS :**
     ```bash
     python3 -m venv .venv
     source .venv/bin/activate
     ```

4. **Installer les dépendances Python dans `.venv` uniquement :**
   ```bash
   pip install -r requirements.txt
   ```

5. **Vérifier la compatibilité des bibliothèques Python et du modèle ML (`scikit-learn 1.9.1`) :**
   ```bash
   python run_app.py --check-only
   ```
   Ou directement en Python :
   ```bash
   python -c "import json, pathlib, sklearn, joblib; meta=json.loads(pathlib.Path('final/models/lab/dns_detector_lab_without_memory_usage.json').read_text()); print('sklearn installé:', sklearn.__version__, '| attendu par le modèle:', meta['sklearn_version'])"
   ```

### 19.3 Démarrage, connexion et arrêt du laboratoire

Le fichier [Vagrantfile](Vagrantfile) utilise le box **`bento/ubuntu-24.04`** et définit **6 VMs démarrées par défaut** (`router`, `client`, `primary`, `secondary`, `resolver`, `supervision`) ainsi qu'une VM optionnelle (`attacker`, configurée avec `autostart: false`).

- **Télécharger l'image Ubuntu une première fois (si absente) :**
  ```bash
  vagrant box add bento/ubuntu-24.04 --provider virtualbox --architecture amd64
  ```
- **Valider la syntaxe du `Vagrantfile` :**
  ```bash
  vagrant validate
  ```
  *(Résultat attendu : `Vagrantfile validated successfully.`)*
- **Démarrer les 6 VMs principales (provisionnement complet inclus au 1er lancement) :**
  ```bash
  vagrant up router primary secondary resolver client supervision
  ```
- **Démarrer la VM optionnelle `attacker` uniquement si nécessaire :**
  ```bash
  vagrant up attacker
  ```
- **Vérifier l'état des VMs :**
  ```bash
  vagrant status
  ```
  *(Sous Windows, pour un contrôle instantané sans attendre la CLI Vagrant : `VBoxManage list runningvms`.)*
- **Se connecter ou exécuter une commande dans une VM :**
  ```bash
  vagrant ssh client                          # ouvre un shell interactif sur client
  vagrant ssh resolver -c "hostname -I"       # exécute une commande ponctuelle
  ```
- **Arrêter proprement le laboratoire (sans supprimer les VMs) :**
  ```bash
  vagrant halt
  ```
  *(Ou cibler une seule VM : `vagrant halt attacker`.)*

### 19.4 Utilisation des huit tâches depuis le terminal

*(Sous Windows PowerShell, les scripts `.sh` s'exécutent avec Git Bash : `& "C:\Program Files\Git\bin\bash.exe" <chemin_du_script.sh>`.)*

#### Tâche 1 : Infrastructure, routage inter-zones et NTP
- **Objectif :** vérifier la connectivité entre `zone-clients` (`10.10.10.0/24`), `zone-dns` (`10.10.20.0/24`) et `zone-supervision` (`10.10.30.0/24`) via `router`, ainsi que la synchronisation horaire NTP.
- **Scripts disponibles :** [scripts/test-network.sh](scripts/test-network.sh), [monitoring/setup-ntp.sh](monitoring/setup-ntp.sh).
- **Commandes exactes :**
  ```bash
  bash scripts/test-network.sh
  vagrant ssh router -c "cat /proc/sys/net/ipv4/ip_forward"
  ```
- **Paramètres / vérification :** vérifie 11 trajets ICMP (`ttl=64` en intra-zone, `ttl=63` en inter-zones via `router`) et `ip_forward = 1`.
- **Résultat attendu :** `Result: 11 passed, 0 failed` (dans le terminal).
- **Limite :** si `attacker` est lancée via VirtualBox après un état arrêté/sauvegardé, la synchronisation NTP (`monitoring/setup-ntp.sh`) peut demander quelques secondes au démarrage.

#### Tâche 2 : Serveurs autoritaires BIND9 (`primary` et `secondary`)
- **Objectif :** vérifier le bon fonctionnement de BIND9 (`named`), la syntaxe de la zone `lab.test`, la résolution autoritaire et la réplication AXFR entre `primary` (`10.10.20.30`) et `secondary` (`10.10.20.31`).
- **Scripts disponibles :** [dns/bind9/setup-bind9.sh](dns/bind9/setup-bind9.sh), [scripts/test-bind9.sh](scripts/test-bind9.sh).
- **Commandes exactes :**
  ```bash
  bash scripts/test-bind9.sh
  vagrant ssh primary -c "dig @127.0.0.1 www.lab.test A +short"
  vagrant ssh secondary -c "dig @127.0.0.1 lab.test SOA +short"
  ```
- **Paramètres importants :** types DNS utilisables avec `dig` (`A` IPv4, `AAAA` IPv6, `MX` mail, `NS` serveurs DNS, `TXT`, `SOA` numéro de série).
- **Résultat attendu :** `Result: 9 passed, 0 failed`, `www.lab.test` → `10.10.20.30`, même numéro de série SOA sur `primary` et `secondary`.
- **Emplacement :** configurations sous [dns/bind9/](dns/bind9/).

#### Tâche 3 : Résolveur récursif et cache Unbound
- **Objectif :** interroger le résolveur Unbound (`10.10.10.20`), observer l'effet du cache et contrôler son état.
- **Scripts et fichiers :** [dns/unbound/install-unbound.sh](dns/unbound/install-unbound.sh), [dns/unbound/lab.conf](dns/unbound/lab.conf).
- **Commandes exactes :**
  ```bash
  vagrant ssh resolver -c "sudo unbound-control status"
  vagrant ssh client -c "dig @10.10.10.20 www.lab.test A"
  vagrant ssh resolver -c "sudo unbound-control flush_zone lab.test"
  vagrant ssh resolver -c "sudo unbound-control stats_noreset | grep total.num"
  ```
- **Paramètres importants :** `@10.10.10.20` (adresse d'Unbound), `flush_zone lab.test` (vide le cache pour comparer 1re requête vs requête en cache).
- **Résultat attendu :** `unbound` actif (`status: NOERROR`, `10.10.20.30`), temps de réponse quasi nul sur la 2e requête en cache.

#### Tâche 4 : Validation cryptographique DNSSEC
- **Objectif :** vérifier la signature `ECDSAP256SHA256` de la zone `lab.test`, la présence du drapeau `AD` (*Authenticated Data*), la preuve `NSEC` sur domaine inexistant et le rejet `SERVFAIL` en cas d'altération.
- **Scripts disponibles :** [dnssec/scripts/setup-primary.sh](dnssec/scripts/setup-primary.sh), [dnssec/scripts/setup-resolver.sh](dnssec/scripts/setup-resolver.sh), [dnssec/scripts/03-tamper-zone.sh](dnssec/scripts/03-tamper-zone.sh), [dnssec/tests/test-dnssec.sh](dnssec/tests/test-dnssec.sh).
- **Commandes exactes :**
  ```bash
  bash dnssec/tests/test-dnssec.sh
  vagrant ssh client -c "dig @10.10.10.20 www.lab.test A +dnssec"
  vagrant ssh client -c "dig @10.10.10.20 nexistepas.lab.test A +dnssec"
  ```
  Test manuel d'altération contrôlée puis restauration immédiate :
  ```bash
  vagrant ssh primary -c "sudo bash /vagrant/dnssec/scripts/03-tamper-zone.sh break"
  vagrant ssh resolver -c "sudo unbound-control flush_zone lab.test && sudo unbound-control flush_bogus"
  vagrant ssh client -c "dig @10.10.10.20 www.lab.test A"       # doit renvoyer SERVFAIL
  vagrant ssh client -c "dig @10.10.10.20 www.lab.test A +cd"   # +cd ignore DNSSEC -> 10.10.10.40
  vagrant ssh primary -c "sudo bash /vagrant/dnssec/scripts/03-tamper-zone.sh restore"
  vagrant ssh resolver -c "sudo unbound-control flush_zone lab.test && sudo unbound-control flush_bogus"
  ```
- **Résultat attendu :** `Result: 13 passed, 0 failed` avec `test-dnssec.sh` ; `NOERROR` + drapeau `ad` à l'état sain ; `SERVFAIL` quand la zone est altérée sans `+cd`.
- **Emplacement des clés/ancres :** `/etc/bind/zones/db.lab.test.signed` (sur `primary`) et [dnssec/generated/lab.test.ds](dnssec/generated/lab.test.ds).
- **Limite :** toujours exécuter `restore` après `break` pour ne pas laisser la zone altérée.

#### Tâche 5 : DNS classique (`:53`), DoT (`:853`), DoH (`:443`) et captures TShark
- **Objectif :** tester et comparer les 3 protocoles (en clair UDP/53 vs chiffré TLS/853 et HTTP/2 TCP/443), vérifier le certificat PKI et réaliser des captures réseau.
- **Scripts disponibles :** [dot-doh-certificats/install-dot-doh.sh](dot-doh-certificats/install-dot-doh.sh), [dot-doh-certificats/tests/test-dot-doh.sh](dot-doh-certificats/tests/test-dot-doh.sh), [dot-doh-certificats/bench.sh](dot-doh-certificats/bench.sh).
- **Commandes exactes :**
  ```bash
  bash dot-doh-certificats/tests/test-dot-doh.sh
  # Tests individuels depuis client (via kdig) :
  vagrant ssh client -c "kdig @10.10.10.20 www.lab.test"
  vagrant ssh client -c "kdig +tls @10.10.10.20 www.lab.test +tls-ca=/vagrant/dot-doh-certificats/pki/ca.crt +tls-hostname=resolver.lab.test"
  vagrant ssh client -c "kdig +https @10.10.10.20 www.lab.test +tls-ca=/vagrant/dot-doh-certificats/pki/ca.crt +tls-hostname=resolver.lab.test"
  # Benchmark latence sur resolver (classique vs DoT vs DoH) :
  vagrant ssh resolver -c "bash /vagrant/dot-doh-certificats/bench.sh www.lab.test 50"
  # Capture réseau TShark manuelle (si tshark est installé sur client/resolver) :
  vagrant ssh client -c "sudo tshark -i any -f 'port 53 or port 853 or port 443' -c 20 -w /tmp/dns_t5.pcap"
  ```
- **Paramètres importants :** `+tls-ca=.../ca.crt` vérifie la PKI locale ; `+tls-hostname=resolver.lab.test` vérifie le CN/SAN du certificat.
- **Résultat attendu & fichiers :** `Result: 11 passed, 0 failed` sur `test-dot-doh.sh` ; mesures écrites dans [dot-doh-certificats/mesures/temps.csv](dot-doh-certificats/mesures/temps.csv) et [dot-doh-certificats/mesures/resume.md](dot-doh-certificats/mesures/resume.md).
- **Limite :** `tshark` doit être installé manuellement sur `client` et `resolver` ; `DoH` nécessite `python3-httpx` et `python3-h2` (installés sur `client`, pas sur `attacker`).

#### Tâche 6 : Scénarios instrumentés, collecte et supervision Prometheus
- **Objectif :** vérifier l'état de Prometheus (`:9090`), Grafana (`:3000`) et des 8 cibles exporters, générer des campagnes DNS réalistes alignées sur la grille 15 s et collecter les métriques en CSV.
- **Scripts disponibles :** [scripts/test-monitoring.sh](scripts/test-monitoring.sh), [scripts/run_dns_scenario.py](scripts/run_dns_scenario.py), [scripts/collect_data.py](scripts/collect_data.py).
- **Commandes exactes :**
  ```bash
  # 1. Vérifier Prometheus, les 8 cibles, le cron et NTP :
  bash scripts/test-monitoring.sh

  # 2. Lancer un scénario DNS depuis client (ex. nominal 30 s à 4 req/s) :
  vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --target 10.10.10.20 --prom-url http://10.10.30.50:9090 --transport classic --dnssec 0 --duration 30 --qps 4 --unique-pool 6 --nxdomain-ratio 0.1 --selection-mode round-robin --max-clock-offset 0.5 --output /tmp/client_scenario.csv"

  # 3. Attendre ~16 s la fin du scrape Prometheus, puis collecter sur supervision :
  vagrant ssh supervision -c "python3 /vagrant/scripts/collect_data.py --prom-url http://localhost:9090 --data-dir /home/vagrant/dns-supervision/data --window 300 --step 15"
  ```
- **Paramètres importants de `run_dns_scenario.py` :**
  - `--transport {classic,dot,doh}` (`--ca-file /vagrant/dot-doh-certificats/pki/ca.crt --tls-hostname resolver.lab.test` pour `dot`/`doh`).
  - `--dnssec {0,1}` (ajouter `--dnssec-mode-verified` si `dnssec=1` sur scénario d'échec attendu).
  - `--duration` (durée totale en secondes, idéalement multiple de `15`), `--qps` (requêtes/seconde), `--nxdomain-ratio` (`0.0` à `1.0`), `--unique-pool` (nombre de domaines distincts), `--qtype {A,AAAA,CNAME,DNSKEY,MX,NS,PTR,SOA,TXT}`, `--random-subdomain`.
- **Résultat attendu & fichiers :** `/tmp/client_scenario.csv` sur `client` et `/home/vagrant/dns-supervision/data/dns_dataset_prepared.csv` sur `supervision` (plus `dns_dataset_raw.csv`).
- **Limite :** si l'écart d'horloge client–Prometheus dépasse `--max-clock-offset` (défaut `0.25 s`), resynchroniser via `monitoring/setup-ntp.sh` ou ajuster `--max-clock-offset 0.5`.

#### Tâche 7 : Préparation des données et détection ML
- **Objectif :** transformer les métriques collectées en dataset strict de 12 colonnes, valider leur intégrité puis exécuter le modèle LOF existant (`final/models/lab/dns_detector_lab_without_memory_usage.joblib`) pour générer des alertes structurées.
- **Scripts disponibles :** [scripts/prepare_ml_dataset.py](scripts/prepare_ml_dataset.py), [final/src/validate_data.py](final/src/validate_data.py), [final/src/detect.py](final/src/detect.py), [final/src/evaluate_lab_alerts.py](final/src/evaluate_lab_alerts.py).
- **Flux Tâche 6 → Tâche 7 (sur le poste hôte dans `.venv`) :**
  1. Rapatrier les deux CSV depuis les VMs vers un dossier local (ex. `data/cli_run/`).
  2. Aligner les fenêtres client et Prometheus sur les 12 colonnes attendues par le ML :
     ```bash
     python scripts/prepare_ml_dataset.py --supervision-csv data/cli_run/dns_dataset_prepared.csv --scenario-csv data/cli_run/client_scenario.csv --output data/cli_run/ml_ready.csv --report data/cli_run/adapter_report.json --max-offset 1.5 --allow-missing-response-size
     ```
  3. *(Optionnel)* Contrôle rapide sur le jeu de référence statique :
     ```bash
     python final/src/validate_data.py
     ```
     *(Note : `validate_data.py` contrôle par défaut `final/data/simulated_dns_data.csv` ; `detect.py` vérifie également les colonnes et types à l'exécution.)*
  4. Exécuter le modèle LOF entraîné (sans réentraînement) :
     ```bash
     python final/src/detect.py --model final/models/lab/dns_detector_lab_without_memory_usage.joblib --input data/cli_run/ml_ready.csv --out-dir data/cli_run/ml_out
     ```
- **Résultat attendu & fichiers :**
  - `data/cli_run/ml_out/detections.csv` : toutes les observations avec `anomaly_score`, `anomaly_threshold` (`1.575001`), `anomaly_detected` (`True`/`False`) et `prediction` (`-1` anomalie / `1` normal).
  - `data/cli_run/ml_out/alerts.json` : liste JSON des anomalies au format [final/schemas/dns_alert.schema.json](final/schemas/dns_alert.schema.json) (`[]` si aucune anomalie).
- **Limites :** `scikit-learn` doit être en version `1.9.1` dans `.venv` ; si aucune fenêtre n'est acceptée par `prepare_ml_dataset.py`, consulter `adapter_report.json` (ex. `window_mismatch` si `--max-offset` est dépassé).

#### Tâche 8 : Relais d'alertes et Agent IA (`dry-run` strict)
- **Objectif :** relayer sans doublon les alertes générées par `detect.py` vers la boîte de réception de l'Agent IA, puis les analyser et valider humainement en mode `dry-run` exclusif.
- **Scripts disponibles :** [agent-ia/agent/relay_alerts.py](agent-ia/agent/relay_alerts.py), [agent-ia/agent/agent.py](agent-ia/agent/agent.py).
- **Flux Tâche 7 → Tâche 8 (dans `.venv`) :**
  1. Transmettre `alerts.json` via le relais atomique SHA-256 :
     ```bash
     python agent-ia/agent/relay_alerts.py --source data/cli_run/ml_out/alerts.json --dest-dir agent-ia/alertes --state agent-ia/journal/t7_relay_state.json --log agent-ia/journal/transmission.jsonl
     ```
  2. Exécuter l'Agent IA en mode `dry-run` (passe unique `--once`) :
     ```bash
     python agent-ia/agent/agent.py --once
     ```
     L'agent affiche l'alerte, la proposition adaptée au transport, vérifie `INFRA_PROTECTED_IPS`, puis demande interactivement **`[o]ui / [n]on / [q]uitter`**.
- **Paramètres importants :** `--source` (fichier JSON issu de Tâche 7), `--once` (traite le stock présent puis quitte ; sans `--once`, boucle de surveillance continue), `--real` (volontairement refusé par sécurité).
- **Résultat attendu & fichiers :**
  - Alertes traitées déplacées dans `agent-ia/alertes/traitees/` (ou `invalides/` si malformées).
  - Décisions et checkpoints écrits dans [agent-ia/journal/actions.jsonl](agent-ia/journal/actions.jsonl) et transmissions dans [agent-ia/journal/transmission.jsonl](agent-ia/journal/transmission.jsonl).
- **Limites :** aucune règle pare-feu réelle n'est appliquée (`dry-run` uniquement) ; les alertes fenêtrées ont `source_ip = "unknown"` (pas de `block_ip`).

### 19.5 Exemple d'utilisation complète sans interface graphique

Ce parcours reproductible enchaîne les **10 étapes** du terminal (avec `.venv` activé) :

```bash
# 1. Valider et démarrer les 6 VMs principales
vagrant validate
vagrant up router primary secondary resolver client supervision

# 2. Vérifier le réseau et les services DNS (BIND9 & Unbound)
bash scripts/test-network.sh
bash scripts/test-bind9.sh
vagrant ssh resolver -c "sudo unbound-control status"

# 3. Tester une résolution DNS classique via Unbound
vagrant ssh client -c "dig @10.10.10.20 www.lab.test A"

# 4. Vérifier DNSSEC de bout en bout
bash dnssec/tests/test-dnssec.sh

# 5. Tester les 3 transports (classique, DoT, DoH)
bash dot-doh-certificats/tests/test-dot-doh.sh

# 6. Vérifier la supervision Prometheus (8/8 cibles UP) puis lancer un scénario
bash scripts/test-monitoring.sh
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --target 10.10.10.20 --prom-url http://10.10.30.50:9090 --transport classic --dnssec 0 --duration 30 --qps 4 --unique-pool 6 --nxdomain-ratio 0.1 --selection-mode round-robin --max-clock-offset 0.5 --output /tmp/cli_nominal.csv"

# 7. Attendre ~20 s que Prometheus termine le scrape, collecter et rapatrier les CSV
vagrant ssh supervision -c "python3 /vagrant/scripts/collect_data.py --prom-url http://localhost:9090 --data-dir /home/vagrant/dns-supervision/data --window 300 --step 15"
mkdir -p data/cli_demo
vagrant ssh client -c "cat /tmp/cli_nominal.csv" > data/cli_demo/client_scenario.csv
vagrant ssh supervision -c "cat /home/vagrant/dns-supervision/data/dns_dataset_prepared.csv" > data/cli_demo/supervision_prepared.csv

# 8. Préparer les données (12 colonnes) et exécuter le modèle LOF
python scripts/prepare_ml_dataset.py --supervision-csv data/cli_demo/supervision_prepared.csv --scenario-csv data/cli_demo/client_scenario.csv --output data/cli_demo/ml_ready.csv --report data/cli_demo/adapter_report.json --max-offset 3.5 --allow-missing-response-size
python final/src/detect.py --model final/models/lab/dns_detector_lab_without_memory_usage.joblib --input data/cli_demo/ml_ready.csv --out-dir data/cli_demo/ml_out

# 9. Consulter le score LOF et les alertes générées
python -c "import pandas as pd; print(pd.read_csv('data/cli_demo/ml_out/detections.csv')[['timestamp','anomaly_score','anomaly_threshold','anomaly_detected','prediction']])"
python -c "import json; print(json.dumps(json.loads(open('data/cli_demo/ml_out/alerts.json', encoding='utf-8').read()), indent=2))"

# 10. Relayer vers l'Agent IA et valider en dry-run
python agent-ia/agent/relay_alerts.py --source data/cli_demo/ml_out/alerts.json
python agent-ia/agent/agent.py --once
```

#### Cas A : Exemple de trafic nominal (résultat attendu : `0` alerte)
Avec le scénario ci-dessus (`--transport classic --dnssec 0 --duration 30 --qps 4 --nxdomain-ratio 0.1`, sans `--random-subdomain`), le score LOF reste inférieur au seuil calibré (`1.575001`), `detections.csv` affiche `prediction = 1` (`anomaly_detected = False`) et `alerts.json` vaut `[]`. `relay_alerts.py` indique `0` alerte transmise et l'Agent IA n'a rien à bloquer.

#### Cas B : Exemple de scénario de dégradation contrôlé (sans perturbation permanente)
Pour observer une détection réelle d'anomalie, son relais et la proposition de l'Agent IA :

```bash
# Scénario burst NXDOMAIN + sous-domaines aléatoires (30 s, 20 req/s, 80 % NX)
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --target 10.10.10.20 --prom-url http://10.10.30.50:9090 --transport classic --dnssec 0 --duration 30 --qps 20 --unique-pool 20 --nxdomain-ratio 0.8 --random-subdomain --max-clock-offset 0.5 --output /tmp/cli_burst.csv"
```
*(Optionnel avec la VM `attacker` : démarrer `vagrant up attacker`, puis remplacer `client` par `attacker` et `--max-clock-offset 1.2`.)*

Après collecte (`collect_data.py`), préparation (`prepare_ml_dataset.py`) et exécution de `detect.py`, le modèle LOF détecte une anomalie (`prediction = -1`, `tunneling` ou `nxdomain_burst`), `relay_alerts.py` copie l'alerte JSON dans `agent-ia/alertes/`, puis `python agent-ia/agent/agent.py --once` propose une action contextualisée (`rate_limit_global` / `notify_only`) en attente de validation `o` / `n` en **`dry-run`** (aucune modification réseau réelle).

### 19.6 Dépannage CLI des erreurs fréquentes

| Erreur / symptôme | Cause probable | Commande de diagnostic et solution |
|---|---|---|
| **VM arrêtée ou inaccessible en SSH** | VM non démarrée ou en `poweroff`/`saved` | `vagrant status` puis `vagrant up <nom_vm>` (ex. `vagrant up client`). |
| **Service DNS indisponible** (`SERVFAIL` / timeout) | `named` ou `unbound` arrêté ou mal configuré | `vagrant ssh primary -c "sudo systemctl status named && sudo named-checkconf"` · `vagrant ssh resolver -c "sudo systemctl restart unbound && sudo unbound-checkconf"`. |
| **Problème de certificat DoT / DoH** | `--ca-file` ou `--tls-hostname` absent / incohérent | Vérifier la présence de `dot-doh-certificats/pki/ca.crt` et passer `+tls-ca=/vagrant/dot-doh-certificats/pki/ca.crt +tls-hostname=resolver.lab.test`. |
| **Prometheus inaccessible (`:9090`)** | Service `prometheus` arrêté sur `supervision` ou route absente | `bash scripts/test-monitoring.sh` ou `vagrant ssh supervision -c "sudo systemctl restart prometheus && curl -s localhost:9090/api/v1/targets"`. |
| **Données ML invalides** (`window_mismatch`, `0` ligne) | Scénario non aligné sur la grille Prometheus 15 s ou dérive NTP | Attendre ~20 s après `run_dns_scenario.py` avant `collect_data.py`, vérifier `monitoring/setup-ntp.sh`, consulter `--report adapter_report.json` et utiliser `--max-offset 3.5` en cas de gigue VM. |
| **Dépendance Python incompatible** | `.venv` non activé ou mauvaise version de `scikit-learn` | Activer `.venv`, réinstaller `pip install -r requirements.txt` et contrôler `python run_app.py --check-only` (`scikit-learn == 1.9.1`). |
| **Absence d'alertes dans Agent IA** | Trafic jugé normal par le ML (`alerts.json` = `[]`) ou doublon déjà relayé | Vérifier `detections.csv` (`anomaly_score` vs `1.575001`) ; si `duplicates_skipped > 0` dans `relay_alerts.py`, l'empreinte SHA-256 existe déjà dans `agent-ia/journal/t7_relay_state.json`. |
