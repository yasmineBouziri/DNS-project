# Tâche 3 — Résolveur DNS récursif et cache (Unbound)

## 1. Objectif et rôle dans le projet

La Tâche 3 déploie **Unbound** sur la machine `resolver` (`10.10.10.20`, dans `zone-clients`).
Unbound joue le rôle d'intermédiaire unique entre les clients (`10.10.10.10`) et les serveurs autoritaires BIND9 (`10.10.20.30` / `10.10.20.31`) : il met en cache les réponses, applique la validation **DNSSEC** (Tâche 4), expose les transports chiffrés **DoT / DoH** (Tâche 5) et publie ses métriques vers **Prometheus** (Tâche 6).

---

## 2. Composants utilisés

- **Unbound** et `dnsutils` (installés par [install-unbound.sh](install-unbound.sh)).
- **Configuration de base :** [lab.conf](lab.conf) (copiée dans `/etc/unbound/unbound.conf.d/lab.conf`).
- **Extensions intégrées par les tâches suivantes :**
  - `/etc/unbound/unbound.conf.d/dnssec.conf` (Tâche 4 : validation DNSSEC et ancre `/etc/unbound/lab.test.ds`).
  - `/etc/unbound/unbound.conf.d/dot-doh.conf` (Tâche 5 : ports `853` DoT et `443` DoH).
  - `/etc/unbound/unbound.conf.d/supervision-stats.conf` + `unbound_exporter.py` (Tâche 6 : métriques sur `:9167`).

---

## 3. Fonctionnement et note sur DNSSEC

1. `client` envoie ses requêtes vers `10.10.10.20` (ports `53`, `853` ou `443`).
2. Unbound vérifie son cache local : en cas de cache miss, il interroge la zone `lab.test` via le routeur (`10.10.10.1` → `10.10.20.30/31`).
3. **Note historique (Tâche 3 → Tâche 4) :** dans `dns/unbound/lab.conf`, la directive temporaire `domain-insecure: "lab.test."` désactivait DNSSEC durant la Tâche 3 ; elle est retirée par l'intégration Tâche 4/5 afin que la validation DNSSEC soit active.

---

## 4. Utilisation (Interface graphique et ligne de commande)

### Depuis l'interface graphique (`/unbound`)
- Consulter l'état `systemd` d'Unbound et l'ouverture des ports **`53` (DNS)**, **`853` (DoT)** et **`443` (DoH)**.
- Contrôler Unbound de façon sécurisée : **Statut** (`unbound-control status`), **Vider cache** (`flush_zone lab.test` + `flush_bogus`), **Recharger** et **Redémarrer**.
- Tester une résolution en direct (`10.10.10.20` direct ou chemin complet `stub → Unbound`), avec distinction des codes `NOERROR`, `NXDOMAIN`, `SERVFAIL` et `TIMEOUT`.

### En ligne de commande
```bash
vagrant ssh client -c "dig @10.10.10.20 www.lab.test A"
vagrant ssh resolver -c "sudo unbound-control status"
vagrant ssh resolver -c "sudo unbound-control flush_zone lab.test"
```

---

## 5. Tests réalisés et limites

- **Vérification réelle observée :** service `unbound` actif, ports `53`, `853` et `443` en écoute (`UP`), résolution de `www.lab.test` vers `10.10.20.30` (`NOERROR`) et `nexistepas.lab.test` (`NXDOMAIN`).
- **Limites connues :**
  - Les statistiques `unbound_recursion_time_avg_seconds` exposées par Unbound sont cumulatives depuis son démarrage ; pour la latence par fenêtre de 15 s (Tâche 6/7), le projet mesure la latence côté client (`run_dns_scenario.py`).
