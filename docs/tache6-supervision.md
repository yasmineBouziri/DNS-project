# Tâche 6 — Supervision, collecte et préparation des données DNS

## 1. Objectif

Mettre en place une supervision reproductible de l’infrastructure DNS (Unbound, BIND9 primaire/secondaire et ressources système), collecter les métriques via Prometheus, les visualiser dans Grafana, et préparer des jeux de données propres et traçables compatibles avec l’analyse ultérieure (Tâche 7).

---

## 2. Architecture

La supervision est centralisée sur la VM `supervision` (`10.10.30.50`, zone `zone-supervision`), qui interroge les exporters déployés directement sur les VMs DNS à travers le routeur (`10.10.x.1`).

| Machine | Zone | Adresse IP | Services supervisés & Ports |
|---|---|---|---|
| `supervision` | `zone-supervision` | `10.10.30.50` | Prometheus (`:9090`), Grafana (`:3000`), Node Exporter (`:9100`), Cron |
| `resolver` | `zone-clients` | `10.10.10.20` | Unbound (`:53`), `unbound_exporter` (`:9167`), Node Exporter (`:9100`) |
| `primary` | `zone-dns` | `10.10.20.30` | BIND9 (`:53`), `statistics-channels` (`127.0.0.1:8053`), `bind_exporter` (`:9119`), Node Exporter (`:9100`) |
| `secondary` | `zone-dns` | `10.10.20.31` | BIND9 (`:53`), `statistics-channels` (`127.0.0.1:8053`), `bind_exporter` (`:9119`), Node Exporter (`:9100`) |

---

## 3. Installation automatisée et démarrage des VMs

Tout le déploiement est automatisé dans le [Vagrantfile](../Vagrantfile) via les scripts du dossier `monitoring/` :

- [monitoring/setup-resolver-monitoring.sh](../monitoring/setup-resolver-monitoring.sh) : installe `prometheus-node-exporter`, active `extended-statistics: yes` dans `/etc/unbound/unbound.conf.d/supervision-stats.conf`, et déploie le service systemd `unbound-exporter` ([monitoring/unbound_exporter.py](../monitoring/unbound_exporter.py)) sur le port `9167`.
- [monitoring/setup-bind-monitoring.sh](../monitoring/setup-bind-monitoring.sh) : installe `prometheus-node-exporter` et `prometheus-bind-exporter`, active `statistics-channels` sur `127.0.0.1:8053` dans `/etc/bind/named.conf.options`, et configure l'exporter BIND9 sur le port `9119`.
- [monitoring/setup-supervision.sh](../monitoring/setup-supervision.sh) : installe `prometheus`, `prometheus-node-exporter`, `grafana` (dépôt officiel `apt.grafana.com`), `python3-pandas` et `cron` ; déploie [prometheus.yml](../prometheus.yml), provisionne automatiquement la datasource Prometheus (`uid: prometheus`) et le dashboard [dns-supervision-dashboard.json](../dns-supervision-dashboard.json), et configure la tâche Cron de collecte.

### Démarrer le laboratoire de supervision

```bash
vagrant validate
vagrant up router primary secondary resolver supervision
```

Si les VMs `primary`, `secondary` ou `resolver` tournaient déjà avant l'ajout des scripts :

```bash
vagrant provision primary secondary resolver
```

---

## 4. Vérification des services et des exporters

### Vérifier les routes inter-zones (persistance Netplan)

Les routes inter-zones sont persistées via `/etc/netplan/60-supervision-routes.yaml` sur `resolver`, `primary`, `secondary` et `supervision` (résistantes aux renouvellements DHCP sur `eth0` et aux redémarrages).

```bash
vagrant ssh resolver    -c "ip route | grep -E '10\.10\.(20|30)\.0/24'"
vagrant ssh primary     -c "ip route | grep -E '10\.10\.(10|30)\.0/24'"
vagrant ssh secondary   -c "ip route | grep -E '10\.10\.(10|30)\.0/24'"
vagrant ssh supervision -c "ip route | grep -E '10\.10\.(10|20)\.0/24'"
```

### Vérifier les services systemd

```bash
vagrant ssh supervision -c "systemctl is-active prometheus prometheus-node-exporter grafana-server cron"
vagrant ssh resolver    -c "systemctl is-active unbound prometheus-node-exporter unbound-exporter"
vagrant ssh primary     -c "systemctl is-active named prometheus-node-exporter prometheus-bind-exporter"
vagrant ssh secondary   -c "systemctl is-active named prometheus-node-exporter prometheus-bind-exporter"
```

### Vérifier les endpoints des exporters

Depuis `supervision` (à travers le routeur) :

```bash
vagrant ssh supervision -c "curl -s http://10.10.10.20:9167/metrics | grep -E '^(unbound_up|unbound_queries_total)'"
vagrant ssh supervision -c "curl -s http://10.10.20.30:9119/metrics | grep -E '^(bind_up|bind_incoming_queries_total)'"
vagrant ssh supervision -c "curl -s http://10.10.20.31:9119/metrics | grep -E '^(bind_up|bind_incoming_queries_total)'"
vagrant ssh supervision -c "curl -s http://10.10.10.20:9100/metrics | head -n 5"
```

### Vérifier les cibles Prometheus

```bash
vagrant ssh supervision -c "curl -s http://localhost:9090/api/v1/targets | python3 -m json.tool | grep -E 'scrapeUrl|health|role'"
```

Toutes les cibles (`prometheus`, `node` x4, `bind9` x2, `unbound` x1) doivent afficher `"health": "up"`.

---

## 5. Accès à Grafana et description du dashboard

- **URL** : `http://10.10.30.50:3000` (identifiants par défaut Grafana : `admin` / `admin` au premier démarrage, sauf modification locale).
- **Dashboard provisionné** : `DNS Supervision Dashboard` (`uid: dns-supervision-tache6`, fichier [dns-supervision-dashboard.json](../dns-supervision-dashboard.json)).

| Panel | Métrique(s) PromQL | Unité | Rôle |
|---|---|---|---|
| 1. Disponibilité des services DNS | `(up{job=...} == 1 and on(instance, role) <metric> == 1) or (up{job=...} * 0)` (`calc: last`) | État (UP/DOWN) | Santé temps réel Unbound et BIND9 (passe à `DOWN` si exporter arrêté ou VM injoignable) |
| 2. Débit de requêtes DNS Unbound | `rate(unbound_queries_total[1m])` | `req/s` | Charge de requêtes reçues par Unbound |
| 3. Cache Hits vs Misses Unbound | `rate(unbound_cache_hits_total[1m])`, `rate(unbound_cache_misses_total[1m])` | `req/s` | Efficacité du cache résolveur |
| 4. Réponses Unbound (NOERROR / NXDOMAIN / SERVFAIL) | `rate(unbound_answers_*_total[1m])` | `req/s` | Répartition des codes retour DNS |
| 5. Latence moyenne de récursion Unbound | `unbound_recursion_time_avg_seconds` | `s` | Temps moyen de résolution récursive |
| 6. Débit et erreurs BIND9 | `sum by (role) (rate(bind_incoming_queries_total[1m]))`, `bind_query_errors_total` | `req/s` | Charge et erreurs sur Primary/Secondary |
| 7. Mémoire cache Unbound | `unbound_cache_rrset_bytes`, `unbound_cache_message_bytes` | `bytes` | Empreinte mémoire des caches DNS |
| 8. Utilisation CPU par VM | `100 * (1 - avg by (role) (rate(node_cpu_seconds_total{mode="idle"}[5m])))` | `%` | Charge CPU par serveur (sans mélanger les VMs) |
| 9. Utilisation Mémoire par VM | `100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)` | `%` | Occupation RAM par serveur |

---

## 6. Collecte automatique et structure des datasets

### Lancer la collecte manuellement

```bash
vagrant ssh supervision -c "python3 /vagrant/scripts/collect_data.py --data-dir /home/vagrant/dns-supervision/data"
```

En automatique, Cron exécute cette commande chaque minute et écrit le journal dans `/home/vagrant/dns-supervision/collector.log`.

### Séparation des datasets

1. **Données brutes (`dns_dataset_raw.csv`)** :
   - Contient toutes les observations horodatées (timestamps alignés sur `step=15s` pour les nouvelles collectes), fusionnées par `outer join`.
   - Aucune ligne partielle n’est supprimée ; les métriques absentes ou indisponibles restent à `NaN` (jamais remplacées par `0`).
   - **Règle de fusion incrémentale (`combine_first`)** : lors des exécutions successives, les nouvelles mesures valides mettent à jour l'historique, un `NaN` temporaire n'écrase pas une valeur valide déjà enregistrée sur le même timestamp, et les nouveaux timestamps conservent leurs `NaN` si la métrique est absente (aucune propagation d'anciennes valeurs).
2. **Données préparées (`dns_dataset_prepared.csv`)** :
   - Ajoute les colonnes de traçabilité `dt_seconds`, `has_gap` (`dt_seconds > 2 * step`), `unbound_counter_reset` (déclenché si n'importe quel compteur cumulatif Unbound diminue), ainsi que les bornes réelles de scrape Prometheus `prom_window_start`, `prom_window_end` et `prom_dt_seconds` dérivées de `unbound_scrape_timestamp` (`max(timestamp(unbound_queries_total))`).
   - Calcule prudemment les débits par seconde (`unbound_query_rate_per_sec`, `unbound_cache_hit_rate_per_sec`, etc.) et les taux d'erreurs (`unbound_nxdomain_percent`, `unbound_servfail_percent`, `unbound_error_percent`) **uniquement** sur des intervalles continus sans coupure ni reset de compteur, en utilisant `prom_dt_seconds` lorsqu'il est disponible.
   - Convertit `unbound_recursion_time_avg_seconds` en `unbound_avg_latency_ms`.
3. **Données historiques archivées (conservées intactes)** :
   - `data/dns_dataset_raw_recupere.csv` (4 248 lignes) et `data/dns_dataset_recupere.csv` (865 lignes) sont conservés tels quels pour traçabilité.

### Limites connues de la collecte

- **Résolution temporelle** : pas minimal de `15s` (`scrape_interval: 15s`). Les micro-rafales inférieures à 15s sont lissées.
- **Granularité par requête** : Prometheus fournit des compteurs agrégés ; il ne capture ni les noms de domaine interrogés, ni la taille individuelle des paquets DNS.
- **CPU/RAM historiques** : dans les anciens fichiers `*_recupere.csv`, `cpu_usage_percent` et `memory_usage_percent` provenaient de `localhost` (`supervision`), et non de `resolver`. Les nouvelles collectes séparent explicitement `resolver_*`, `primary_*` et `supervision_*`.

---

## 7. Compatibilité et intégration avec la Tâche 7 (Détection d’anomalies ML)

Le modèle de la tâche 7 (sur la branche `tache7-Détection-des-anomalies-par-ML`) reste **totalement inchangé**. Un mécanisme en deux étapes, fondé sur une synchronisation horaire NTP et l'appariement strict des fenêtres réelles de scrape, permet de fournir les 12 colonnes attendues à partir de mesures réelles du laboratoire, sans valeur artificielle :

1. **Synchronisation NTP préalable des VMs** :
   Les horloges de `client`, `supervision` et `resolver` doivent être synchronisées avant tout scénario (`System clock synchronized: yes`, `NTP service: active`) afin d'éviter qu'une dérive inter-VM ne décale les compteurs entre fenêtres.
   > *Remarque de reproductibilité* : lors de la validation `v4`, `sudo timedatectl set-ntp true` et `sudo systemctl enable --now systemd-timesyncd` ont été activés directement sur les VM `client`, `supervision` et `resolver` existantes, **sans** être rendus persistants dans le `Vagrantfile` ni dans les scripts de déploiement `monitoring/setup-*.sh`.

2. **Scénario instrumenté côté client** ([scripts/run_dns_scenario.py](../scripts/run_dns_scenario.py), sans dépendance externe) :
   - Vérifie le transport (`classic`, `dot` ou `doh`) et distingue le mode DNSSEC activé (`dnssec=0|1`) du résultat de validation (`dnssec_ad_count`, `dnssec_ad_ratio`, `dnssec_validation_state`), avec support de `--dnssec-mode-verified` pour un futur scénario d'échec DNSSEC (`SERVFAIL`).
   - Contrôle l'écart d'horloge `client - Prometheus` via l'API Prometheus `query=time()` (`--prom-url http://10.10.30.50:9090`), refuse de démarrer si l'écart absolu dépasse `--max-clock-offset` (`0.25 s` par défaut), et enregistre cet écart dans la colonne `clock_offset_s`.
   - Synchronise les bornes `[window_start, window_end]` de chaque fenêtre de `15s` sur la phase réelle de scrape Prometheus (`unbound_scrape_timestamp` via `max(timestamp(unbound_queries_total))`, avec une garde de `0.25 s` aux bornes), et mesure `avg_response_size`, `unique_domain_ratio` et `client_avg_latency_ms` :

```bash
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --target 10.10.10.20 --prom-url http://10.10.30.50:9090 --max-clock-offset 0.25 --transport classic --dnssec 0 --duration 60 --qps 4 --output /vagrant/data/client_scenarios_v4.csv"
```

3. **Collecte Prometheus** puis **Adaptateur ML** ([scripts/prepare_ml_dataset.py](../scripts/prepare_ml_dataset.py)) :
   Effectue un appariement strict entre les bornes `[window_start, window_end]` côté client et `[prom_window_start, prom_window_end]` côté Prometheus avec une tolérance maximale `--max-offset` (`1.5 s` par défaut) sur **chacune** des deux bornes (sans jamais recourir à la mesure la plus proche si la tolérance est dépassée, ni associer des fenêtres ayant un `has_gap` ou un `unbound_counter_reset`). Toute ligne rejetée est consignée dans un rapport JSON :

```bash
vagrant ssh supervision -c "python3 /vagrant/scripts/collect_data.py --data-dir /home/vagrant/dns-supervision/data --window 300 --step 15"
vagrant ssh supervision -c "python3 /vagrant/scripts/prepare_ml_dataset.py --supervision-csv /home/vagrant/dns-supervision/data/dns_dataset_prepared.csv --scenario-csv /vagrant/data/client_scenarios_v4.csv --max-offset 1.5 --output /vagrant/data/dns_dataset_ml_ready_v4.csv --report /vagrant/data/ml_adapter_report_v4.json"
```

| Variable Tâche 7 | Statut | Source / Méthode de calcul |
|---|---|---|
| `timestamp` | Disponible | Borne `window_end` UTC synchronisée |
| `transport` | Disponible (via scénario client) | Protocole vérifié (`classic`, `dot` ou `doh`) dans `client_scenarios_v4.csv` |
| `dnssec` | Disponible (via scénario client) | Mode DNSSEC vérifié (`0` ou `1`) dans `client_scenarios_v4.csv` |
| `query_rate` | Disponible | `unbound_query_rate_per_sec` (`Δunbound_queries_total / prom_dt_seconds`, Prometheus) |
| `avg_latency` | Disponible (via scénario client) | `client_avg_latency_ms` (ms par fenêtre ; `unbound_recursion_time_avg_seconds` est conservé uniquement pour la supervision car il est cumulatif depuis le démarrage d'Unbound) |
| `error_rate` | Disponible | `(servfail + timeout + formerr + refused) / query_rate * 100` (%, Prometheus) |
| `servfail_rate` | Disponible | `servfail_rate / query_rate * 100` (%, Prometheus) |
| `nxdomain_rate` | Disponible | `nxdomain_rate / query_rate * 100` (%, Prometheus) |
| `avg_response_size` | Disponible (via scénario client) | Moyenne de la taille wire-format DNS des réponses (octets, compatible DoT/DoH) |
| `unique_domain_ratio` | Disponible (via scénario client) | `unique_domains / total_queries` sur la fenêtre `15s` (`[0, 1]`) |
| `cpu_usage` | Disponible | `resolver_cpu_usage_percent` (`rate(...[1m])`, %, VM `resolver`) |
| `memory_usage` | Disponible | `resolver_memory_usage_percent` (%, VM `resolver`) |

**Validation `v4` et état des 6 scénarios sur la branche actuelle** :
- `classic` + `dnssec=0` (**validé en `v4`**) :
  - Écart d'horloge mesuré avant scénario : `clock_offset_s = -0.027729 s` (`System clock synchronized: yes` sur `client`, `supervision` et `resolver`).
  - Livrables générés : [data/dns_dataset_ml_ready_v4.csv](../data/dns_dataset_ml_ready_v4.csv) et [data/ml_adapter_report_v4.json](../data/ml_adapter_report_v4.json) (**`4` lignes acceptées, `0` rejetée**, `12` colonnes, `0` valeur manquante, écarts sur les bornes `<= 0.001 s`).
  - Concordance exacte des compteurs sur les 4 fenêtres client vs Prometheus (`57`, `58`, `58`, `58` requêtes ; `48/9`, `52/6`, `49/9`, `53/5` NOERROR/NXDOMAIN ; `0` requête résiduelle après la fin du scénario).
  - Validateur original Task 7 (`validate_data.py`) : **`(True, [])`**.
  - *Limite importante* : ces 4 observations valident la **chaîne technique et le contrat de format** en mode `classic` + `dnssec=0`, mais ne constituent **en aucun cas** un jeu de données suffisant pour entraîner ou évaluer un modèle de Machine Learning.
- `classic` + `dnssec=1` : **NON VALIDÉ / NON DISPONIBLE sur cette branche** — `lab.test.` est configuré avec `domain-insecure: "lab.test."` (Tâche 4 DNSSEC non fusionnée), donc le précheck refuse de lancer sans preuve de configuration DNSSEC.
- `dot` (`:853`) et `doh` (`:443`) : **NON VALIDÉS / NON DISPONIBLES sur cette branche** — Tâche 5 DoT/DoH non fusionnée (`Connection refused` sur `10.10.10.20:853` et `:443`).
- *Note sur `detect.py`* : le modèle `dns_detector.joblib` étant calibré sur des données synthétiques (`query_rate ~ 80 req/s`, `avg_response_size ~ 300 B`), des mesures réelles plus légères (`~3.87 req/s`, `~52–58 B`) respectent le schéma mais peuvent être classées comme inhabituelles par rapport à la baseline synthétique.

---

## 8. Difficultés rencontrées et solutions apportées

1. **VM `supervision` non automatisée dans `Vagrantfile`** :
   - *Problème* : le bloc `supervision` ne contenait que les routes réseau.
   - *Solution* : création des scripts `monitoring/setup-*.sh` et intégration idempotente dans `Vagrantfile`.
2. **Cibles `localhost` erronées dans `prometheus.yml`** :
   - *Problème* : `bind9` (`localhost:9119`) et `node` (`localhost:9100`) ne ciblaient pas `primary`, `secondary` et `resolver`.
   - *Solution* : déploiement des exporters sur chaque VM DNS et ciblage explicite par IP avec labels `role`/`vm`.
3. **Perte de 79,6 % des données dans `collect_data.py`** :
   - *Problème* : `dropna(subset=required_columns)` supprimait toute ligne ayant une seule métrique manquante, et les timestamps non alignés créaient des intervalles irréguliers.
   - *Solution* : conservation intégrale du brut, alignement temporel sur `step` pour les nouvelles collectes, et calcul de taux protégé contre les coupures et resets de compteurs.
4. **Absence d’exporter Unbound dans les dépôts Ubuntu** :
   - *Problème* : `prometheus-unbound-exporter` n’est pas packagé dans Ubuntu 24.04.
   - *Solution* : écriture d’un exporter Python léger et reproductible ([monitoring/unbound_exporter.py](../monitoring/unbound_exporter.py)) s’appuyant sur `unbound-control stats_noreset` et géré par systemd.
5. **Décalage de phase Prometheus et dérive d’horloge entre VMs** :
   - *Problème* : les fenêtres client basées sur l'horloge murale (`:00/:15/:30/:45`) étaient décalées de `~6.8–8.2 s` par rapport aux scrapes réels de Prometheus, et une dérive de `-2.26 s` de l'horloge de `client` (NTP inactif) déplaçait des requêtes entre fenêtres consécutives.
   - *Solution* : exposition de `unbound_scrape_timestamp`, synchronisation des bornes client sur la phase réelle de scrape, activation NTP (`systemd-timesyncd`) sur `client`, `supervision` et `resolver`, garde-fou `query=time()` (`--max-clock-offset 0.25`) et appariement strict sur `[window_start, window_end]` (`--max-offset 1.5`).
