# Tâche 2 — Serveurs DNS autoritaires BIND9 (Primary & Secondary)

## 1. Objectif et rôle dans le projet

La Tâche 2 déploie l'infrastructure DNS autoritaire pour la zone interne **`lab.test`** à l'aide de **BIND9** sur deux machines de la `zone-dns` :
- **`primary` (`10.10.20.30`)** : détient les fichiers officiels de la zone `lab.test`.
- **`secondary` (`10.10.20.31`)** : réplique automatiquement la zone depuis `primary` afin d'assurer la redondance et la tolérance aux pannes.

---

## 2. Composants utilisés

- **Paquets Ubuntu :** `bind9`, `bind9utils`, `dnsutils` (installés par [setup-bind9.sh](setup-bind9.sh)).
- **Configuration Primary :** [primary/named.conf.local](primary/named.conf.local) et [primary/db.lab.test](primary/db.lab.test).
- **Configuration Secondary :** [secondary/named.conf.local](secondary/named.conf.local).
- **Script de test :** [scripts/test-bind9.sh](../../scripts/test-bind9.sh).

---

## 3. Fonctionnement

1. Lors du provisioning Vagrant (`vagrant up primary secondary`), `setup-bind9.sh` installe BIND9, valide la configuration (`named-checkconf`, `named-checkzone`) et démarre le service `named`.
2. `secondary` récupère la zone `lab.test` auprès de `10.10.20.30` (transfert de zone AXFR) et maintient le même numéro de série (**Serial SOA**).
3. Toute résolution interne (`www.lab.test`, `ns1.lab.test`, `ns2.lab.test`, `mail.lab.test`, enregistrements `A`, `MX`, `NS`, `SOA`) est servie par ces deux serveurs (puis signée par la Tâche 4 DNSSEC sur `primary`).

---

## 4. Utilisation (Interface graphique et ligne de commande)

### Depuis l'interface graphique (`/dns-classic`)
- Vérifier que **BIND9 Primary** et **BIND9 Secondary** sont actifs (`systemd · active`).
- Utiliser **Recharger** (`reload`) ou **Redémarrer** (`restart`) en cas de changement de zone.
- Cliquer sur **Inspecter BIND9 & SOA** pour vérifier `named-checkconf` et l'égalité des Serials SOA (**Synchronisée**).
- Exécuter des requêtes `dig` depuis `client` vers `10.10.20.30` ou `10.10.20.31` pour `A`, `AAAA`, `MX`, `NS`, `SOA`, `TXT`, etc.

### En ligne de commande
```bash
bash scripts/test-bind9.sh
vagrant ssh client -c "dig @10.10.20.30 www.lab.test A +short"
vagrant ssh client -c "dig @10.10.20.31 lab.test SOA +short"
```

---

## 5. Tests réalisés et limites

- **Vérification réelle observée :** services `named` actifs sur `primary` et `secondary`, réplication **Synchronisée** (Serial SOA identique `1796220188`), résolution de `www.lab.test` vers `10.10.20.30`.
- **Limites connues :**
  - Le domaine `lab.test` est purement local au laboratoire (non résolu sur Internet sans passer par `primary`/`secondary` ou `resolver`).
  - L'édition directe des fichiers de zone (`db.lab.test`) reste volontairement effectuée via les fichiers versionnés du dépôt (pas d'éditeur de zone libre dans l'interface).
