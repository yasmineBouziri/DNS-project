# DNS Sécurisé et Résilient

Projet GL3 Réseaux — Projet 10 : du DNS classique vers DNSSEC et DoT/DoH en laboratoire.

## Objectifs

- **Déploiement initial :** infrastructure DNS classique avec serveurs autoritaires (Primary/Secondary) et résolveur local.
- **Amélioration :** DNSSEC pour l'authenticité des données, puis chiffrement de la résolution avec DNS-over-TLS et DNS-over-HTTPS.
- **Travail expérimental :** comparer sécurité, coût en ressources et temps de résolution selon les configurations.

## Outils

BIND9, Unbound, Stubby, Nginx/Caddy, Prometheus, Wireshark, dig/kdig.

## Plan d'adressage (3 zones + routeur Linux, domaine de test `lab.test`)

Conformément au cahier des charges, le laboratoire comporte **trois zones réseau reliées par un routeur Linux**. Les derniers chiffres des adresses sont ceux prévus au départ ; seul le 3e nombre change selon la zone.

| Machine | Zone | Adresse IP | Rôle |
|---|---|---|---|
| Routeur | toutes | 10.10.10.1 / 10.10.20.1 / 10.10.30.1 | Relie les 3 zones (IP forwarding activé) |
| Client | zone-clients | 10.10.10.10 | Envoie les requêtes DNS |
| Resolver | zone-clients | 10.10.10.20 | Résolution DNS avec Unbound |
| Attacker | zone-clients | 10.10.10.40 | Tests de sécurité isolés (démarré à la demande) |
| Primary DNS | zone-dns | 10.10.20.30 | Serveur BIND9 principal |
| Secondary DNS | zone-dns | 10.10.20.31 | Serveur BIND9 secondaire |
| Supervision | zone-supervision | 10.10.30.50 | Prometheus et outils de surveillance |

Réseaux : zone-clients `10.10.10.0/24`, zone-dns `10.10.20.0/24`, zone-supervision `10.10.30.0/24`.

```text
 zone-clients (10.10.10.0/24)    zone-dns (10.10.20.0/24)    zone-supervision (10.10.30.0/24)
   client .10                      primary .30                 supervision .50
   resolver .20                    secondary .31
   attacker .40
         \                              |                           /
          \_____________ ROUTEUR (.1 dans chaque zone) ____________/
```

Deux machines d'une même zone se parlent directement. Pour passer d'une zone à une autre, tout le trafic traverse le routeur (c'est aussi là que l'on pourra capturer le trafic et injecter pannes et latence).

## Organisation du dépôt

```text
Vagrantfile                    laboratoire : VM, réseaux, routes et provisioning automatisé
dns/bind9/                     configuration des serveurs autoritatifs BIND9 (Primary/Secondary)
dns/unbound/                   configuration du résolveur récursif Unbound
dnssec/                        signature des zones et validation DNSSEC
dot-doh-certificats/           PKI, configuration et mesures DoT (TCP/853) et DoH (TCP/443)
monitoring/                    Prometheus, Grafana, exporters, NTP et tests unitaires Tâche 6
prometheus.yml                 cibles Prometheus du laboratoire
dns-supervision-dashboard.json dashboard Grafana provisionné automatiquement
scripts/                       tests réseau/supervision, scénarios DNS, collecte et préparation ML
data/                          échantillons et jeux de données validés (Tâche 6)
final/                         détection d'anomalies ML finale (Tâche 7 : modèles, scripts, données lab, alertes)
docs/tache6-supervision.md     documentation supervision, collecte et reproductibilité (Tâche 6)
docs/tache7/                   documentation complète ML synthétique et adaptation lab (Tâche 7)
agent-ia/                      Agent IA d'analyse et de réponse supervisée en dry-run + relais d'alertes
```

## Documentations par module

- **Résolveur Unbound (Tâche 3) :** [dns/unbound/README.md](dns/unbound/README.md)
- **Validation DNSSEC (Tâche 4) :** [dnssec/README.md](dnssec/README.md)
- **Chiffrement DoT / DoH (Tâche 5) :** [dot-doh-certificats/README.md](dot-doh-certificats/README.md)
- **Supervision, collecte et préparation ML (Tâche 6) :** [docs/tache6-supervision.md](docs/tache6-supervision.md)
- **Détection d'anomalies par ML — Documentation générale (Tâche 7) :** [docs/tache7/README.md](docs/tache7/README.md)
- **Détection d'anomalies par ML — Guide d'exécution (Tâche 7) :** [final/README.md](final/README.md)
- **Agent IA et relais d'alertes (dry-run) :** [agent-ia/README.md](agent-ia/README.md)

## Workflow Git

- `main` contient uniquement le travail intégré et testé.
- Chaque membre travaille sur sa propre branche (ex. `tache4-dnssec-validation`) dans son dossier.
- Fusion dans `main` par pull request, après test par la personne qui dépend du résultat.
- Ne jamais commiter de clés privées, certificats privés ou mots de passe.

## Indicateurs d'évaluation

Temps de résolution, disponibilité, taux d'échec, surcharge CPU, taille des échanges, comportement en cas de panne.

---

## Mise en place de l'environnement

Le laboratoire est décrit dans le fichier `Vagrantfile` : **Vagrant** crée les machines virtuelles, les réseaux, les adresses IP et les routes à partir de ce seul fichier. **Il ne faut pas installer Ubuntu à la main.** Tout le monde obtient ainsi exactement le même laboratoire.

### 1. Prérequis

- **Oracle VirtualBox** 7.x
- **Vagrant 2.4.9 ou plus récent** (version nécessaire pour VirtualBox 7.2)
- **Git** (sous Windows, installer Git pour Windows : il fournit **Git Bash**, à utiliser pour toutes les commandes ci-dessous)
- Un PC avec 8 Go de RAM minimum (16 Go recommandés), 25 Go de disque libre et la virtualisation activée dans le BIOS.

Les 6 VM utilisent environ 4,6 Go de RAM ; l'attacker ajoute 0,5 Go. Testé avec VirtualBox 7.2.6 et Vagrant 2.4.9 sous Windows.

### 2. Télécharger l'image Ubuntu (une seule fois, à faire avant la fin 2026)

Vagrant copie un modèle Ubuntu préinstallé (un *box*) pour créer chaque VM. Il se télécharge une fois, puis reste sur votre PC :

```bash
vagrant box add bento/ubuntu-24.04 --provider virtualbox --architecture amd64
vagrant box list
```

Le téléchargement fait environ 1 Go. **Faites-le maintenant :** HashiCorp ferme Vagrant Cloud (le site qui héberge ces images) fin 2026. Une fois le box sur votre PC, plus aucun téléchargement n'est nécessaire. Si quelqu'un n'arrive pas à le télécharger, il peut recopier le dossier `~/.vagrant.d/boxes` d'un coéquipier.

### 3. Démarrer le laboratoire

```bash
git clone <adresse-du-dépôt>
cd <dossier-du-dépôt>
vagrant validate        # doit afficher : Vagrantfile validated successfully.
```

Démarrez **seulement les VM dont vous avez besoin** (le `router` est toujours nécessaire, sans lui les zones ne communiquent pas) :

| Votre tâche | Commande |
|---|---|
| BIND9 (serveurs autoritaires) | `vagrant up router primary secondary` |
| Unbound, DNSSEC, DoT/DoH | `vagrant up router client resolver primary secondary` |
| Prometheus | `vagrant up router supervision resolver primary secondary` |
| ML (Tâche 7) / Agent IA | exécutables directement en local sur le PC hôte avec Python (sans VM requise pour rejouer les données livrées) |
| Tests de sécurité | ajouter `vagrant up attacker` |
| Tout le laboratoire (sauf attacker) | `vagrant up` |

Chaque VM met quelques minutes à démarrer la première fois. Attendez la ligne `Machine booted and ready!` : ne faites pas Ctrl+C pendant l'attente. L'avertissement `You assigned a static IP ending in ".1"` est normal (le routeur utilise des adresses en .1).

### 4. Vérifier

```bash
vagrant status                     # les VM démarrées doivent être "running"
bash scripts/test-network.sh       # à lancer quand les 6 VM tournent (Git Bash / Linux)
bash scripts/test-monitoring.sh    # vérifie Prometheus, exporters et NTP sur les VMs
```

*(Sous Windows PowerShell, appeler explicitement Git Bash : `& "C:\Program Files\Git\bin\bash.exe" scripts/test-network.sh`.)*

Le script teste 11 chemins réseau et vérifie le TTL : **64** dans une même zone, **63** quand le paquet traverse le routeur. Résultat attendu : `Result: 11 passed, 0 failed`.

### 5. Commandes utiles

| Commande | Effet |
|---|---|
| `vagrant status` | État des VM |
| `vagrant ssh <vm>` | Ouvre un terminal dans la VM (`exit` pour sortir) |
| `vagrant halt` | Éteint les VM (rien n'est perdu) |
| `vagrant up <vm>` | Démarre (ou crée) une VM |
| `vagrant provision <vm>` | Rejoue les scripts automatiques d'une VM |
| `vagrant destroy -f <vm>` | **Supprime** la VM (pas vos fichiers du dépôt), puis `vagrant up <vm>` la recrée à neuf |

Noms des VM : `router`, `client`, `resolver`, `primary`, `secondary`, `supervision`, `attacker`.

### 6. Ce qui est déjà automatisé

- Création des 6 VM (+ attacker optionnelle) avec RAM, CPU et adresses IP fixes.
- Trois réseaux isolés (zone-clients, zone-dns, zone-supervision), reliés uniquement par le routeur.
- Routeur : IP forwarding activé de façon persistante (`/etc/sysctl.d/99-lab-router.conf`).
- Routes inter-zones réappliquées **à chaque démarrage** de chaque VM (provisioner `run: "always"`) : client, resolver et attacker passent par `10.10.10.1`, primary et secondary par `10.10.20.1`, supervision par `10.10.30.1`.
- Synchronisation horaire NTP (`monitoring/setup-ntp.sh`), exporters DNS/système, Prometheus et Grafana.
- Scripts de test et de collecte : `scripts/test-network.sh`, `scripts/test-bind9.sh`, `scripts/test-monitoring.sh`, `scripts/run_dns_scenario.py`, `scripts/collect_data.py`, `scripts/prepare_ml_dataset.py`.

### 7. Règles

- **Ne changez pas les adresses IP ni les noms des VM** : vos configurations (BIND, Unbound, Prometheus...) en dépendent.
- **Ne modifiez pas le `Vagrantfile` sans prévenir** la personne en charge de l'environnement : un seul fichier partagé crée vite des conflits. Pour automatiser votre partie (installer BIND9, Unbound...), mettez vos scripts dans votre dossier et demandez qu'ils soient branchés dans le bloc de votre VM.
- **Tout doit être dans des scripts versionnés.** Une VM est jetable : si elle est cassée, `vagrant destroy -f <vm>` puis `vagrant up <vm>`. Ce que vous avez installé à la main dedans sera perdu.
- Après un `git pull` qui change l'IP ou le réseau d'une VM, recréez-la (`vagrant destroy -f <vm>` puis `vagrant up <vm>`) : Vagrant ne peut pas modifier le réseau d'une VM existante.
- Ne jamais commiter de clés ni de mots de passe (`.vagrant/`, `*.key` et `*.private` sont déjà ignorés par Git).

### 8. Dépannage

| Problème | Solution |
|---|---|
| `vagrant: command not found` | Fermer et rouvrir Git Bash ; redémarrer le PC après l'installation de Vagrant |
| Bloqué sur `Waiting for machine to boot` plus de 5 à 10 min | Ouvrir la VM dans VirtualBox pour voir son écran, puis `vagrant halt -f <vm>` et `vagrant up <vm>` |
| `Guest communication could not be established` ou `Connection reset` | Même procédure ; si cela persiste : `vagrant destroy -f <vm>` puis `vagrant up <vm>` |
| `syntax error` dans le Vagrantfile | Ne pas deviner : `git checkout Vagrantfile` restaure la version du dépôt (efface vos modifications locales) |
| Un test réseau échoue | `vagrant ssh <vm> -c "ip route"` pour voir les routes, puis `vagrant provision <vm>` pour les réappliquer |
| Le box est introuvable au téléchargement | Demander le dossier `~/.vagrant.d/boxes` à un coéquipier (voir l'étape 2) |
| Chemin du projet avec espaces ou accents | Déplacer le dépôt dans un chemin simple, par exemple `C:\Users\<nom>\DNS-project` |

---

## Pipeline analytique : Supervision (Tâche 6) → ML (Tâche 7) → Agent IA

```text
[Tâche 6 : VMs + Prometheus]
  scripts/run_dns_scenario.py + scripts/collect_data.py
  -> scripts/prepare_ml_dataset.py (CSV normalisé à 12 colonnes, fenêtres de 15 s)
          |
          v
[Tâche 7 : Détection d'anomalies ML]
  final/src/detect.py (modèle LOF lab : dns_detector_lab_without_memory_usage.joblib)
  -> final/results/lab_alerts/detections.csv + alerts.json (JSON Schema commun)
          |
          v
[Relais explicite]
  agent-ia/agent/relay_alerts.py
  -> validation, déduplication SHA-256 et publication atomique dans agent-ia/alertes/
  -> journalisation des transferts dans agent-ia/journal/transmission.jsonl
          |
          v
[Agent IA supervisé (dry-run)]
  agent-ia/agent/agent.py
  -> contrôle des IPs protégées du lab, propositions selon l'anomalie et le transport (UDP/53, TCP/853, TCP/443)
  -> validation humaine interactive ([o]ui / [n]on)
  -> simulation des décisions dans agent-ia/journal/actions.jsonl et archivage dans agent-ia/alertes/traitees/
```

### Garanties de sécurité et prérequis Python

- **Python `>= 3.10` requis (`Python 3.11+` recommandé).**
- **Dépendances séparées par module :**
  - Tâche 7 (ML) : [final/requirements.txt](final/requirements.txt) (`numpy`, `pandas`, `scikit-learn`, `joblib`, `matplotlib`).
  - Agent IA : [agent-ia/requirements.txt](agent-ia/requirements.txt) (`jsonschema>=4.0`).
- **Compatibilité du modèle Joblib livré :** le modèle pré-entraîné fourni (`final/models/lab/dns_detector_lab_without_memory_usage.joblib`) a été généré avec **`scikit-learn 1.9.1`**, qui est la version de référence recommandée pour le charger directement.
- **Fonctionnement exclusivement en `dry-run` :** le mode `dry-run` est le **seul mode opérationnel**. L'option `--real` est volontairement **neutralisée** (`NotImplementedError`), et **aucune action réelle de blocage ou de filtrage réseau** n'est exécutée sur le poste ou sur les VMs.

### Procédure de démonstration rapide

Toutes les commandes ci-dessous s'exécutent depuis la racine du dépôt, sans nécessiter le démarrage des VMs.

#### Activation de l'environnement virtuel selon le terminal

- **Windows PowerShell :** `.\.venv\Scripts\Activate.ps1` *(si l'activation est bloquée par l'ExecutionPolicy, exécuter d'abord : `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`)*
- **Git Bash sous Windows :** `source .venv/Scripts/activate`
- **Linux / macOS / WSL :** `source .venv/bin/activate`

#### Exécution de la démonstration (Windows PowerShell)

```powershell
# 1. Créer l'environnement virtuel et installer les dépendances ML + Agent IA
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r final/requirements.txt -r agent-ia/requirements.txt

# 2. (Optionnel) Vérifier la détection vers un dossier temporaire isolé
#    Note : final/results/lab_alerts contient déjà les résultats officiels livrés ;
#    cibler un dossier distinct dans $env:TEMP évite d'écraser alerts.json et detections.csv.
python final/src/detect.py --model final/models/lab/dns_detector_lab_without_memory_usage.joblib --input final/data/lab/lab_test.csv --out-dir "$env:TEMP\dns_demo_alerts"

# 3. Transmettre une alerte exemple (rapide) vers agent-ia/alertes/
python agent-ia/agent/relay_alerts.py --source agent-ia/exemples/alerte_flood_sans_ip.json
# Pour transmettre le lot complet livré des 400 alertes lab : python agent-ia/agent/relay_alerts.py

# 4. Lancer l'Agent IA en mode --once (dry-run avec validation humaine [o]ui / [n]on)
python agent-ia/agent/agent.py --once

# 5. Observer les journaux et les alertes traitées
Get-Content agent-ia/journal/transmission.jsonl
Get-Content agent-ia/journal/actions.jsonl
Get-ChildItem agent-ia/alertes/traitees
```

*(Sous Git Bash Windows ou Linux, remplacer `"$env:TEMP\dns_demo_alerts"` par `"/tmp/dns_demo_alerts"`, et `Get-Content` / `Get-ChildItem` par `cat` / `ls`.)*

#### Comportement interactif et déduplication à connaître

- L'exemple `alerte_flood_sans_ip.json` demande **deux validations humaines `[o]ui / [n]on`** (`rate_limit_global` puis `notify_only`), tandis que le traitement du lot complet des `400` alertes peut demander **`424` validations**.
- Le relais conserve son état de déduplication dans `agent-ia/journal/t7_relay_state.json` : toute alerte déjà relayée est automatiquement ignorée lors d'une nouvelle exécution (`duplicates_skipped`).
- Pour refaire une démonstration depuis un état initial vierge, utiliser un environnement de démonstration isolé (par ex. options `--dest-dir`, `--state` et `--log` dans un répertoire temporaire) plutôt que supprimer les journaux ou l'état du projet.
