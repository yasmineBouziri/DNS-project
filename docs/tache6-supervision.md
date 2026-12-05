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

- [monitoring/setup-ntp.sh](../monitoring/setup-ntp.sh) : active et force une synchronisation horaire NTP fraîche (`systemd-timesyncd`, sans conflit avec `chrony`/`ntp`) sur `client`, `primary`, `secondary`, `resolver` et `supervision` (exécuté au démarrage via `run: "always"` dans le [Vagrantfile](../Vagrantfile)).
- [monitoring/setup-resolver-monitoring.sh](../monitoring/setup-resolver-monitoring.sh) : installe `prometheus-node-exporter`, active `extended-statistics: yes` dans `/etc/unbound/unbound.conf.d/supervision-stats.conf`, configure NTP et déploie le service systemd `unbound-exporter` ([monitoring/unbound_exporter.py](../monitoring/unbound_exporter.py)) sur le port `9167`.
- [monitoring/setup-bind-monitoring.sh](../monitoring/setup-bind-monitoring.sh) : installe `prometheus-node-exporter` et `prometheus-bind-exporter`, active `statistics-channels` sur `127.0.0.1:8053` dans `/etc/bind/named.conf.options`, configure NTP et configure l'exporter BIND9 sur le port `9119`.
- [monitoring/setup-supervision.sh](../monitoring/setup-supervision.sh) : installe `prometheus`, `prometheus-node-exporter`, `grafana` (dépôt officiel `apt.grafana.com`), `python3-pandas` et `cron` ; déploie [prometheus.yml](../prometheus.yml), provisionne automatiquement la datasource Prometheus (`uid: prometheus`) et le dashboard [dns-supervision-dashboard.json](../dns-supervision-dashboard.json), configure NTP et la tâche Cron de collecte.
- Sur `client`, le provisioner `client-tools` du [Vagrantfile](../Vagrantfile) installe `knot-dnsutils`, `python3-httpx` et `python3-h2` (nécessaires au transport DoH HTTP/2).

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

### Vérifier la supervision, les exporters et NTP

Le script [scripts/test-monitoring.sh](../scripts/test-monitoring.sh) vérifie Prometheus, les 8 cibles (`prometheus`, `node` x4, `bind9` x2, `unbound` x1), les métriques collectées, la tâche Cron et la synchronisation NTP (`active/yes` et écart d'horloge `<= 10 s` par rapport à `supervision`) sur toutes les VMs :

**Sous Git Bash (Windows) ou Bash (Linux) :**

```bash
bash scripts/test-monitoring.sh
```

**Sous Windows PowerShell** *(ne pas appeler `bash` directement si WSL est installé, car WSL ne voit pas les VMs VirtualBox/Vagrant de Windows ; invoquer explicitement Git Bash)* :

```powershell
& "C:\Program Files\Git\bin\bash.exe" scripts/test-monitoring.sh
```

Vérification manuelle des cibles Prometheus :

```bash
vagrant ssh supervision -c "curl -s http://localhost:9090/api/v1/targets | python3 -m json.tool | grep -E 'scrapeUrl|health|role'"
```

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

1. **Synchronisation NTP automatisée des VMs** :
   Les horloges de `client`, `primary`, `secondary`, `resolver` et `supervision` sont synchronisées automatiquement via [monitoring/setup-ntp.sh](../monitoring/setup-ntp.sh) (appelé par les scripts `monitoring/setup-*.sh` et les provisioners `*-ntp` en `run: "always"` du [Vagrantfile](../Vagrantfile)), avec redémarrage forcé de `systemd-timesyncd` et attente d'un paquet NTP valide afin d'éviter les horloges figées après reprise d'une VM suspendue (`saved`).

2. **Scénario instrumenté côté client** ([scripts/run_dns_scenario.py](../scripts/run_dns_scenario.py)) :
   - Supporte `classic` (UDP/53, stdlib), `dot` (TLS/853 avec session TLS persistante `DotSession`), et `doh` (HTTPS/443 en HTTP/2 via `DohSession` avec `python3-httpx` et `python3-h2` installés par `client-tools`, avec vérification optionnelle de la CA via `--ca-file` et SNI via `--tls-hostname`).
   - Permet de choisir le type de requête (`--qtype A|AAAA|TXT|NS|MX|DNSKEY`) et d'activer des sous-domaines aléatoires (`--random-subdomain`), vérifie le `TXID` des réponses DNS, et distingue le mode DNSSEC activé (`dnssec=0|1`) du résultat de validation (`dnssec_ad_count`, `dnssec_ad_ratio`, `dnssec_validation_state`), avec support de `--dnssec-mode-verified` pour les scénarios d'échec DNSSEC (`SERVFAIL`).
   - Contrôle l'écart d'horloge `client - Prometheus` via l'API Prometheus `query=time()` (`--prom-url http://10.10.30.50:9090`), refuse de démarrer si l'écart absolu dépasse `--max-clock-offset` (`0.25 s` par défaut), et enregistre cet écart dans la colonne `clock_offset_s`.
   - Synchronise les bornes `[window_start, window_end]` de chaque fenêtre de `15s` sur la phase réelle de scrape Prometheus (`unbound_scrape_timestamp` via `max(timestamp(unbound_queries_total))`, avec une garde de `0.25 s` aux bornes), mesure `avg_response_size`, `unique_domain_ratio` et `client_avg_latency_ms`, et conserve les fenêtres en panne totale (`avg_response_size` vide si aucune réponse valide).

```bash
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --target 10.10.10.20 --prom-url http://10.10.30.50:9090 --max-clock-offset 0.25 --transport classic --dnssec 0 --duration 60 --qps 4 --output /vagrant/data/client_scenarios_v4.csv"
```

3. **Collecte Prometheus** puis **Adaptateur ML** ([scripts/prepare_ml_dataset.py](../scripts/prepare_ml_dataset.py)) :
   Effectue un appariement strict entre les bornes `[window_start, window_end]` côté client et `[prom_window_start, prom_window_end]` côté Prometheus avec une tolérance maximale `--max-offset` (`1.5 s` par défaut) sur **chacune** des deux bornes (sans jamais recourir à la mesure la plus proche si la tolérance est dépassée, ni associer des fenêtres ayant un `has_gap` ou un `unbound_counter_reset`), avec parsing `ISO8601` compatible avec et sans microsecondes et option `--allow-missing-response-size` (qui conserve les fenêtres de panne totale, y compris lorsque `query_rate == 0.0` côté Unbound, en calculant `error_rate` depuis les échecs mesurés côté client). Toute ligne rejetée est consignée dans un rapport JSON :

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
- **Validation réelle étendue (02/12/2026 sur les VMs Vagrant)** :
  - `scripts/test-monitoring.sh` : `22 passed, 0 failed` (8/8 cibles UP, exporters BIND9/Unbound/Node joignables, Cron actif, NTP `active/yes` et dérive `<= 10 s` sur les 5 VMs).
  - Procédure reproductible détaillée ci-dessous (CSV distincts par scénario, série de comparaison équitable entre transports, test de panne contrôlé avec nettoyage garanti, fusion sans doublon d'en-tête, collecte Prometheus et adaptation ML) : **9 fenêtres acceptées sur 9 (`0` rejetée)**.
- **Tests unitaires locaux (simulés)** :

```powershell
$env:PYTHONDONTWRITEBYTECODE='1'; python -m pytest -p no:cacheprovider -v monitoring/tests/test_tache6_pipeline.py
```

*(Résultat : `10 passed`.)*

### Procédure reproductible complète (9 fenêtres, comparaison de transports et test de panne)

> **Note PowerShell vs Git Bash (Windows) :**
> - Les commandes `bash` ci-dessous s'exécutent dans **Git Bash** (ou Linux).
> - Sous **Windows PowerShell**, ne pas utiliser `&&` (en PowerShell 5.1, utiliser `;`) ni de guillemets doubles imbriqués dans `vagrant ssh -c "..."` ; préférer les commandes `powershell` dédiées ou appeler `& "C:\Program Files\Git\bin\bash.exe"`.

#### 1. Scénarios de comparaison équitable entre transports (`qtype=A`, `dnssec=1`, 15 s, 4 req/s)

Chaque scénario écrit dans un fichier CSV distinct sous `/tmp/t6_repro/` sur `client` (afin d'éviter tout écrasement accidentel et de garder le dépôt propre).

```bash
# Préparer le dossier temporaire sur client
vagrant ssh client -c "rm -rf /tmp/t6_repro && mkdir -p /tmp/t6_repro"

# Série comparable : mêmes domaines (pool=6, nxdomain=0.2, sélection round-robin), qtype=A, dnssec=1, 15s, 4 req/s
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport classic --dnssec 1 --duration 15 --qps 4 --qtype A --unique-pool 6 --nxdomain-ratio 0.2 --selection-mode round-robin --scenario-id cmp_classic_d1 --output /tmp/t6_repro/client_classic_d1.csv"
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport dot --dnssec 1 --duration 15 --qps 4 --qtype A --unique-pool 6 --nxdomain-ratio 0.2 --selection-mode round-robin --ca-file /vagrant/dot-doh-certificats/pki/ca.crt --tls-hostname resolver.lab.test --scenario-id cmp_dot_d1 --output /tmp/t6_repro/client_dot_d1.csv"
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport doh --dnssec 1 --duration 15 --qps 4 --qtype A --unique-pool 6 --nxdomain-ratio 0.2 --selection-mode round-robin --ca-file /vagrant/dot-doh-certificats/pki/ca.crt --tls-hostname resolver.lab.test --scenario-id cmp_doh_d1 --output /tmp/t6_repro/client_doh_d1.csv"
```

*(Produit 3 fenêtres : 1 par transport dans des conditions identiques.)*

#### 2. Scénarios complémentaires (DNS classique sans DNSSEC et DoT `TXT` aléatoire)

```bash
# Classic sans DNSSEC
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport classic --dnssec 0 --duration 15 --qps 4 --qtype A --unique-pool 6 --nxdomain-ratio 0.2 --scenario-id cmp_classic_d0 --output /tmp/t6_repro/client_classic_d0.csv"

# Test complémentaire de requêtes uniques (DoT + TXT + sous-domaines aléatoires)
vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport dot --dnssec 1 --duration 15 --qps 4 --qtype TXT --random-subdomain --unique-pool 6 --nxdomain-ratio 0.2 --ca-file /vagrant/dot-doh-certificats/pki/ca.crt --tls-hostname resolver.lab.test --scenario-id dot_txt_random_d1 --output /tmp/t6_repro/client_dot_txt_random_d1.csv"
```

*(Produit 2 fenêtres supplémentaires.)*

#### 3. Test de panne totale contrôlée (`client -> resolver`, 60 s = 4 fenêtres)

1. **Préparer et vérifier l'état sain initial :**

```bash
vagrant ssh resolver -c "sudo iptables -S INPUT | grep -F '10.10.10.10' || echo 'OK: aucune regle temporaire'"
vagrant ssh client   -c "dig +short @10.10.10.20 www.lab.test"
```

2. **Exécuter le scénario avec coupure temporaire et rétablissement garanti :**
   La coupure (`DROP` sur `10.10.10.10 -> 10.10.10.20:53/udp` sur `resolver`) démarre après la 1re fenêtre normale (`~22 s`), dure `24 s` (garantissant au moins une fenêtre complète à 100 % d'échecs avec `avg_response_size` vide), puis est automatiquement supprimée dans le bloc de nettoyage (`trap` en Bash ou `finally` en PowerShell) même en cas d'erreur ou d'interruption (`Ctrl+C`).

**Sous Git Bash / Linux :**

```bash
cleanup_firewall() {
  vagrant ssh resolver -c "while sudo iptables -C INPUT -s 10.10.10.10 -p udp --dport 53 -j DROP 2>/dev/null; do sudo iptables -D INPUT -s 10.10.10.10 -p udp --dport 53 -j DROP; done"
}
trap cleanup_firewall EXIT INT TERM

vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport classic --dnssec 1 --duration 60 --qps 2 --scenario-id outage_classic_d1 --output /tmp/t6_repro/client_outage_d1.csv" &
SCEN_PID=$!

sleep 22
vagrant ssh resolver -c "sudo iptables -I INPUT -s 10.10.10.10 -p udp --dport 53 -j DROP"
sleep 24
cleanup_firewall

wait "$SCEN_PID"
trap - EXIT INT TERM
```

**Sous Windows PowerShell :**

```powershell
$job = Start-Job -ScriptBlock {
    param($repo)
    Set-Location $repo
    vagrant ssh client -c "python3 /vagrant/scripts/run_dns_scenario.py --transport classic --dnssec 1 --duration 60 --qps 2 --scenario-id outage_classic_d1 --output /tmp/t6_repro/client_outage_d1.csv"
} -ArgumentList (Get-Location).Path
try {
    Start-Sleep -Seconds 22
    vagrant ssh resolver -c "sudo iptables -I INPUT -s 10.10.10.10 -p udp --dport 53 -j DROP"
    Start-Sleep -Seconds 24
} finally {
    vagrant ssh resolver -c "while sudo iptables -C INPUT -s 10.10.10.10 -p udp --dport 53 -j DROP 2>/dev/null; do sudo iptables -D INPUT -s 10.10.10.10 -p udp --dport 53 -j DROP; done"
}
Wait-Job $job | Out-Null
Receive-Job $job
Remove-Job $job -Force
```

3. **Vérifier le rétablissement et l'absence de règles résiduelles :**

```bash
vagrant ssh resolver -c "sudo iptables -L INPUT -n --line-numbers"
vagrant ssh client   -c "dig +short @10.10.10.20 www.lab.test"
```

#### 4. Fusion des CSV client sans doublon d'en-tête et vérification du nombre de fenêtres

```bash
vagrant ssh client -c "wc -l /tmp/t6_repro/client_*.csv && awk 'NR==1 || FNR>1' /tmp/t6_repro/client_classic_d0.csv /tmp/t6_repro/client_classic_d1.csv /tmp/t6_repro/client_dot_d1.csv /tmp/t6_repro/client_doh_d1.csv /tmp/t6_repro/client_dot_txt_random_d1.csv /tmp/t6_repro/client_outage_d1.csv > /tmp/t6_repro/client_scenarios_merged.csv && wc -l /tmp/t6_repro/client_scenarios_merged.csv && cut -d, -f1,7,16,22 /tmp/t6_repro/client_scenarios_merged.csv"
```

*(Attendu : `1 + 1 + 1 + 1 + 1 + 4 = 9` fenêtres au total, `10` lignes avec l'en-tête unique, timestamps conservés.)*

#### 5. Collecte Prometheus et génération du dataset ML final (9 fenêtres, 12 colonnes)

Attendre `16 s` après la fin du dernier scénario pour laisser Prometheus effectuer son scrape de fin de fenêtre, transférer le CSV fusionné vers `supervision`, collecter (`--window 2400` couvre 40 min pour inclure toute la série même avec pauses ; `--window 900` suffit si les étapes 1 à 5 sont enchaînées en moins de 15 min) et générer le dataset ML :

**Sous Git Bash / Linux :**

```bash
sleep 16
vagrant ssh supervision -c "rm -rf /tmp/t6_repro && mkdir -p /tmp/t6_repro/sup"
vagrant ssh client -c "cat /tmp/t6_repro/client_scenarios_merged.csv" | vagrant ssh supervision -c "cat > /tmp/t6_repro/client_scenarios_merged.csv"

vagrant ssh supervision -c "python3 /vagrant/scripts/collect_data.py --data-dir /tmp/t6_repro/sup --window 2400 --step 15"
vagrant ssh supervision -c "python3 /vagrant/scripts/prepare_ml_dataset.py --supervision-csv /tmp/t6_repro/sup/dns_dataset_prepared.csv --scenario-csv /tmp/t6_repro/client_scenarios_merged.csv --max-offset 1.5 --allow-missing-response-size --output /tmp/t6_repro/dns_dataset_ml_ready.csv --report /tmp/t6_repro/ml_adapter_report.json"
vagrant ssh supervision -c "cat /tmp/t6_repro/dns_dataset_ml_ready.csv && echo '---' && cat /tmp/t6_repro/ml_adapter_report.json"
```

**Sous Windows PowerShell :**

```powershell
Start-Sleep -Seconds 16
vagrant ssh supervision -c "rm -rf /tmp/t6_repro && mkdir -p /tmp/t6_repro/sup"
$merged = vagrant ssh client -c "cat /tmp/t6_repro/client_scenarios_merged.csv"
$merged | vagrant ssh supervision -c "cat > /tmp/t6_repro/client_scenarios_merged.csv"

vagrant ssh supervision -c "python3 /vagrant/scripts/collect_data.py --data-dir /tmp/t6_repro/sup --window 2400 --step 15 && python3 /vagrant/scripts/prepare_ml_dataset.py --supervision-csv /tmp/t6_repro/sup/dns_dataset_prepared.csv --scenario-csv /tmp/t6_repro/client_scenarios_merged.csv --max-offset 1.5 --allow-missing-response-size --output /tmp/t6_repro/dns_dataset_ml_ready.csv --report /tmp/t6_repro/ml_adapter_report.json"
vagrant ssh supervision -c "cat /tmp/t6_repro/dns_dataset_ml_ready.csv && echo '---' && cat /tmp/t6_repro/ml_adapter_report.json"
```

- **Limitations connues** :
  - Sans scénario client (`--scenario-csv`), `avg_latency`, `avg_response_size` et `unique_domain_ratio` sont indisponibles dans Prometheus ; le mode strict rejette ces lignes.
  - Si `unbound` ou `unbound-exporter` est lui-même arrêté pendant toute une fenêtre, `unbound_scrape_timestamp` est absent dans Prometheus (`prom_window_start/end` à `NaT`), ce qui empêche l'appariement de cette fenêtre côté adaptateur.
  - La synchronisation NTP suppose un accès réseau sortant vers les serveurs NTP (`ntp.ubuntu.com`).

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

---

## 9. Intégration dans l'interface graphique (`/supervision` et `/pipeline`)

- **Tableau de bord temps réel :** état des services (`prometheus`, `grafana-server`, `prometheus-node-exporter`, `cron`), des 8 cibles `/api/v1/targets`, métriques instantanées et courbes SVG extraites via `/api/v1/query_range`.
- **Scénarios et collecte :** lancement asynchrone de `run_dns_scenario.py` (incluant `nxdomain_ratio` et `random_subdomain`) et `collect_data.py`.
- **Comparaison, pannes et export :** comparaison agrégée par protocole (`classic` / `dot` / `doh`), détection des fenêtres de panne ou dégradation (`has_gap`, `unbound_available=0`, `SERVFAIL`, `NXDOMAIN`), et téléchargement CSV/JSON pour le rapport via `/api/supervision/export`.
- **Lien direct vers la Tâche 7 :** l'onglet *Détection ML* et *Pipeline E2E* appellent `prepare_ml_dataset.py` sur les données fraîchement collectées.
