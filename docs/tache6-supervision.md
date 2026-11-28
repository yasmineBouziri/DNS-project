# Tâche 6 — Supervision, collecte et préparation des données DNS

## 1. Objectif

Mettre en place une supervision de l’infrastructure DNS, collecter des métriques et préparer des données exploitables pour une analyse ultérieure.

## 2. Architecture

La supervision est hébergée sur la VM `supervision` (`10.10.30.50`).

| Composant | Adresse IP | Rôle |
|---|---|---|
| BIND primaire | `10.10.20.30` | Serveur DNS primaire |
| Unbound | `10.10.10.20` | Résolveur DNS |
| Supervision | `10.10.30.50` | Collecte et visualisation |

Les réseaux utilisés sont `10.10.10.0/24`, `10.10.20.0/24` et `10.10.30.0/24`.

## 3. Prometheus et exporters

Prometheus collecte les métriques et les rend disponibles pour les tableaux de bord et le script de collecte. Son interface est accessible sur le port `9090`.

Les jobs configurés dans `prometheus.yml` sont :
- `prometheus` : métriques de Prometheus ;
- `node` : métriques système via Node Exporter ;
- `bind9` : métriques BIND via l’exporter BIND ;
- `unbound` : métriques Unbound via l’exporter personnalisé sur `10.10.10.20:9167`.

Node Exporter fournit notamment les métriques CPU et mémoire. L’exporter Unbound expose notamment le nombre de requêtes, les cache hits/misses et les réponses DNS.

## 4. Dashboard Grafana

Le dashboard `DNS Supervision Dashboard` contient six panels :
1. Nombre total de requêtes Unbound ;
2. Cache hits Unbound ;
3. Cache misses Unbound ;
4. Réponses NXDOMAIN Unbound ;
5. Utilisation du CPU ;
6. Utilisation de la mémoire.

Le dashboard a été exporté au format JSON dans `dns-supervision-dashboard.json`. Grafana utilise Prometheus comme source de données et son interface est accessible sur le port `3000`.

## 5. Collecte automatique

Le script `scripts/collect_data.py` interroge l’API Prometheus et collecte des métriques DNS et système : compteurs Unbound, réponses NOERROR/NXDOMAIN/SERVFAIL, statistiques BIND disponibles, CPU et mémoire.

La collecte périodique est programmée avec Cron, chaque minute :

```cron
* * * * * /usr/bin/python3 /home/vagrant/dns-supervision/scripts/collect_data.py >> /home/vagrant/dns-supervision/collector.log 2>&1
```

Le journal du collecteur est enregistré dans `~/dns-supervision/collector.log`.

## 6. Préparation des données

Deux fichiers CSV ont été récupérés depuis la VM de supervision :
- `data/dns_dataset_raw_recupere.csv` : données brutes ;
- `data/dns_dataset_recupere.csv` : données préparées/nettoyées.

Le script utilise Python et Pandas pour agréger et préparer les métriques collectées.

## 7. Fichiers livrés

| Fichier | Description |
|---|---|
| `prometheus.yml` | Configuration de Prometheus |
| `dns-supervision-dashboard.json` | Export JSON du dashboard Grafana |
| `scripts/collect_data.py` | Script de collecte Python |
| `data/dns_dataset_raw_recupere.csv` | Jeu de données brut |
| `data/dns_dataset_recupere.csv` | Jeu de données nettoyé |

## 8. Vérifications et limites

Les vérifications effectuées ont confirmé :
- l’état actif de Prometheus ;
- la collecte des métriques système par Node Exporter ;
- l’accès aux métriques Unbound (`unbound_up 1`) ;
- l’état actif du service Cron ;
- la génération du journal et des fichiers CSV ;
- l’affichage des six panels Grafana.

**Point à finaliser :** lors du dernier contrôle, la cible `bind9` dans Prometheus était `DOWN` à cause d’un délai de connexion à l’endpoint de statistiques BIND. La connectivité et l’exporter BIND doivent être corrigés puis revérifiés avant de déclarer la supervision complète.

## 9. Conclusion

La collecte et la visualisation des métriques système et Unbound sont opérationnelles. Le collecteur Python est programmé périodiquement et les jeux de données brut et nettoyé sont disponibles. La validation complète de la supervision BIND reste nécessaire.
