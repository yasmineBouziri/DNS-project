# Tâche 4 — DNSSEC et validation cryptographique

**Responsable :** Mariem Cherif
**S'appuie sur :** Tâche 2 (BIND9, `dns/bind9/`) et Tâche 3 (Unbound, `dns/unbound/`)

Objectif : le Resolver ne se contente plus de renvoyer une IP, il **vérifie l'authenticité**
des données. Réponse valide → `NOERROR` + flag `AD`. Réponse falsifiée → `SERVFAIL`.

## Machines concernées

| VM | IP | Rôle DNSSEC |
|---|---|---|
| `primary` | 10.10.20.30 | Génère les clés, signe la zone d'Ilef et la sert |
| `secondary` | 10.10.20.31 | Reçoit la zone déjà signée par transfert (rien à configurer) |
| `resolver` | 10.10.10.20 | Unbound valide les signatures avec l'ancre de confiance |
| `client` | 10.10.10.10 | Point de départ des tests |
| `attacker` | 10.10.10.40 | Adresse utilisée pour la falsification simulée |

## Contenu

```text
dnssec/
├── scripts/
│   ├── setup-primary.sh     à lancer sur primary  (après setup-bind9.sh)
│   ├── setup-resolver.sh    à lancer sur resolver (après install-unbound.sh)
│   ├── 01-generate-keys.sh  ZSK + KSK (ECDSAP256SHA256, algo 13), réutilisées si elles existent
│   ├── 02-sign-zone.sh      signature, dnssec-verify, export du DS vers /vagrant/dnssec/generated/
│   └── 03-tamper-zone.sh    scénario d'attaque : break / restore
├── unbound/dnssec.conf      validation + ancre de confiance (copié dans /etc/unbound/unbound.conf.d/)
├── tests/test-dnssec.sh     14 tests, lancés depuis le PC comme scripts/test-bind9.sh
├── captures/                captures Wireshark
└── generated/               (ignoré par Git) ancre lab.test.ds produite par le primary
```

Fichiers des autres tâches :
- `dns/bind9/primary/db.lab.test` et `named.conf.local` (Ilef) ne sont **pas modifiés dans le dépôt**.
  `setup-primary.sh` signe la zone installée et fait pointer la copie installée de
  `/etc/bind/named.conf.local` vers `db.lab.test.signed`.
- `dns/unbound/lab.conf` (Yasmine, tâche 3) : seule la ligne temporaire `domain-insecure: "lab.test."` a été retirée,
  comme demandé dans `dns/unbound/README.md`. Le `forward-zone` vers le primary est conservé.

## Utilisation

```bash
vagrant up router client resolver primary secondary
vagrant ssh primary  -c "sudo bash /vagrant/dnssec/scripts/setup-primary.sh"
vagrant ssh resolver -c "sudo bash /vagrant/dnssec/scripts/setup-resolver.sh"
bash dnssec/tests/test-dnssec.sh        # attendu : Result: 14 passed, 0 failed
```

L'ordre compte : le primary produit `dnssec/generated/lab.test.ds`, que le resolver installe ensuite.
Les deux scripts peuvent être relancés sans risque (les clés sont réutilisées, le serial augmente,
le secondary se met à jour).

### Pour automatiser dans le Vagrantfile (à faire par Wala, responsable de l'environnement)

```ruby
# bloc "primary", après le provisioner bind9-primary
machine.vm.provision "dnssec-primary", type: "shell", run: "once",
  inline: "bash /vagrant/dnssec/scripts/setup-primary.sh"

# bloc "resolver", après install-unbound.sh
machine.vm.provision "dnssec-resolver", type: "shell", run: "once",
  inline: "bash /vagrant/dnssec/scripts/setup-resolver.sh"
```

`vagrant up` démarre les VM dans l'ordre du Vagrantfile (primary avant resolver), donc l'ancre existe
quand le resolver est configuré.

## Ce que vérifie `test-dnssec.sh`

1. **Zone signée** : KSK (257) et ZSK (256) publiées, RRSIG sur `www.lab.test`, secondary à jour, `dnssec-verify` OK.
2. **Validation** depuis le client : `NOERROR`, flag `AD`, bonne IP (10.10.20.30), `NXDOMAIN` prouvé par NSEC et validé.
3. **Attaque** : `www.lab.test` modifié en 10.10.10.40 sans re-signature → le primary sert la fausse IP,
   le resolver répond `SERVFAIL` ; avec `+cd` (validation désactivée) la fausse IP passerait.
   Après restauration, la réponse est de nouveau validée.

## Points d'attention

- **Nouvelle KSK = nouvelle ancre.** Si la VM primary est recréée (`vagrant destroy`), de nouvelles clés sont
  générées : relancer `setup-resolver.sh` pour installer le nouveau DS.
- **Re-signer après toute modification de `db.lab.test`** (relancer `setup-primary.sh`), et avant la démo :
  les signatures expirent au bout de 30 jours.
- **DoT/DoH (tâche 5)** : `dot-doh-certificats/unbound/dot-doh.conf` contient encore
  `domain-insecure: "lab.test"`. Cette ligne doit être retirée, sinon la validation est désactivée en DoT/DoH.
- Les clés privées restent dans `/etc/bind/keys` sur le primary et ne sont jamais dans le dépôt.

## Commandes utiles pour le rapport / Wireshark

```bash
vagrant ssh primary -c "dig @127.0.0.1 lab.test DNSKEY +dnssec +multiline"   # clés 256 et 257
vagrant ssh client  -c "dig @10.10.10.20 www.lab.test +dnssec"               # flag ad + RRSIG
vagrant ssh client  -c "dig @10.10.10.20 www.lab.test +cd"                   # sans validation
vagrant ssh resolver -c "sudo journalctl -u unbound | grep -i 'validation failure'"
vagrant ssh router  -c "sudo tcpdump -i any -w /vagrant/dnssec/captures/dnssec.pcap port 53"
```

---

## Intégration dans l'interface graphique (`/dnssec`)

- **État temps réel :** vérifie `dnssec-verify` sur `primary`, la réplication signée sur `secondary`, l'ancre `/etc/unbound/lab.test.ds` et l'absence de `domain-insecure` sur `resolver`, ainsi que l'intégrité active de la zone.
- **Clés & Signatures :** affiche les clés publiques `DNSKEY` (`KSK 257` / `ZSK 256`), l'ancre `DS` et les `RRSIG` (les clés privées restent isolées sur `primary`).
- **Requêtes en direct :** exécute `dig @10.10.10.20 +dnssec` (ou `+cd`) depuis `client` et classe clairement le résultat (`VALIDÉE (AD)`, `REJETÉE (SERVFAIL)`, `NON VALIDÉE`).
- **Test contrôlé de falsification :** boutons **Simuler altération (break)** (avec confirmation obligatoire) et **Restaurer la zone (restore)** appelant `03-tamper-zone.sh` sur `primary` et vidant le cache Unbound.
- **Vérification observée :** `zone_verified=True`, `resolver_ok=True`, requête normale `validated` (`AD`), requête `+cd` `unvalidated`.

