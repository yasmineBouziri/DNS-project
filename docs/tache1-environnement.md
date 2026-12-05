# Tâche 1 — Environnement virtuel Vagrant et topologie réseau

## 1. Objectif et rôle dans le projet

La Tâche 1 met en place de manière reproductible l'ensemble du **laboratoire DNS virtualisé** à l'aide de **VirtualBox** et **Vagrant** à partir du fichier unique [Vagrantfile](../Vagrantfile).
Son rôle est de garantir que chaque membre de l'équipe et chaque démonstration disposent exactement des mêmes machines, adresses IP, zones réseau isolées et règles de routage, sans installation manuelle d'Ubuntu.

---

## 2. Composants utilisés

- **Oracle VirtualBox 7.x** : hyperviseur exécutant les machines virtuelles et les réseaux internes (`zone-clients`, `zone-dns`, `zone-supervision`).
- **HashiCorp Vagrant (>= 2.4.9)** : création, adressage IP, routage persistant et exécution des scripts de provisioning.
- **Image (box)** : `bento/ubuntu-24.04` (Ubuntu 24.04 amd64).
- **Scripts de vérification** : [scripts/test-network.sh](../scripts/test-network.sh) et l'onglet **Automatisation** (`/automation`) de l'interface graphique.

### Architecture réseau (3 zones + routeur Linux)

| Machine | Zone | Adresse IP | Rôle |
|---|---|---|---|
| `router` | Toutes | `10.10.10.1` / `10.10.20.1` / `10.10.30.1` | Routeur Linux (`net.ipv4.ip_forward=1`) |
| `client` | `zone-clients` | `10.10.10.10` | Envoi des requêtes DNS, `kdig`, `tshark`, scénarios |
| `resolver` | `zone-clients` | `10.10.10.20` | Résolveur Unbound (DNS / DNSSEC / DoT / DoH) |
| `attacker` | `zone-clients` | `10.10.10.40` | VM optionnelle (`autostart: false`) pour tests isolés |
| `primary` | `zone-dns` | `10.10.20.30` | Serveur BIND9 primaire & signature DNSSEC |
| `secondary` | `zone-dns` | `10.10.20.31` | Serveur BIND9 secondaire (réplication de zone) |
| `supervision` | `zone-supervision` | `10.10.30.50` | Prometheus (`:9090`), Grafana (`:3000`) & collecte |

---

## 3. Fonctionnement

1. Chaque zone correspond à un réseau interne VirtualBox isolé (`virtualbox__intnet`).
2. Deux machines d'une même zone se parlent directement (TTL ICMP observé = **`64`**).
3. Pour joindre une autre zone, les routes statiques (réappliquées à chaque démarrage via `run: "always"` et persistées via Netplan sur les serveurs supervisés) envoient les paquets vers le routeur (`.1` dans chaque sous-réseau) : le TTL ICMP observé diminue à **`63`**.

---

## 4. Utilisation (Interface graphique et ligne de commande)

### Depuis l'interface graphique (`/automation`)
- Visualiser l'état réel de chaque VM (`Opérationnelle`, `Arrêtée`, `Suspendue`, `Non créée`).
- Démarrer, redémarrer ou arrêter une VM (avec confirmation obligatoire pour arrêt/redémarrage et gestion idempotente).
- Cliquer sur **Tester les chemins réseau** pour vérifier les 11 trajets intra-zone (TTL 64) et inter-zones (TTL 63) ainsi que `ip_forward = 1`.
- Consulter les journaux `journalctl` des services en lecture seule.

### En ligne de commande
```bash
vagrant validate
vagrant up router primary secondary resolver client supervision
vagrant status
bash scripts/test-network.sh
```
*(Sous PowerShell Windows : `& "C:\Program Files\Git\bin\bash.exe" scripts/test-network.sh`.)*

---

## 5. Tests réalisés et limites

- **Tests CLI (`scripts/test-network.sh`) :** vérifie 11 trajets ICMP (5 intra-zone à TTL 64, 6 inter-zones à TTL 63).
- **Tests unitaires :** validés via `tests/unit/test_pipeline_and_lifecycle.py` (contrôle d'idempotence VM, confirmation obligatoire, vérification 11 chemins).
- **Limites connues :**
  - Sous Windows, `vagrant status` peut prendre 20 à 45 s ; l'interface interroge en priorité `VBoxManage` et `.vagrant/machines/` (< 1 s) et bascule sur `vagrant status --machine-readable` si nécessaire.
  - `tshark` (requis par *Network Capture*) n'est pas installé automatiquement par le `Vagrantfile` sur un clone vierge : il doit être présent dans `client` et `resolver`.
  - La VM `attacker` (`10.10.10.40`) est volontairement en `autostart: false` pour économiser la RAM ; une fois démarrée depuis **Automatisation** (`Démarrer` → `vagrant up attacker`), elle permet de lancer des profils d'attaques isolées (`classic` UDP/53 et `dot` TLS/853) vers `10.10.10.20`, ainsi que des scénarios dans *Supervision* et *Pipeline E2E*.
