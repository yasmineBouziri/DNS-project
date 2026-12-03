#!/usr/bin/env bash
# Tests DNSSEC de bout en bout, depuis le PC (comme scripts/test-bind9.sh).
# Prérequis : vagrant up router client resolver primary secondary
#             puis setup-primary.sh et setup-resolver.sh (voir dnssec/README.md)
# Usage (depuis le dossier du dépôt) : bash dnssec/tests/test-dnssec.sh

cd "$(dirname "$0")/../.." || exit 1

pass=0
fail=0

# check <vm> <command> <expected-output> <description>
check() {
  vm="$1"; command="$2"; expected="$3"; label="$4"
  out=$(vagrant ssh "$vm" -c "$command" 2>/dev/null | tr -d '\r')
  if echo "$out" | grep -Eq -- "$expected"; then
    echo "PASS  $label"; pass=$((pass+1))
  else
    echo "FAIL  $label"
    echo "      Expected: $expected"
    echo "      Received: $out"
    fail=$((fail+1))
  fi
}
flush() { vagrant ssh resolver -c "sudo unbound-control flush_zone lab.test >/dev/null; sudo unbound-control flush_bogus >/dev/null" >/dev/null 2>&1; }

echo "== Zone signée sur les serveurs autoritaires =="
check primary   "dig @127.0.0.1 lab.test DNSKEY +short" "^257 3 13 " "Primary publie la KSK (257)"
check primary   "dig @127.0.0.1 lab.test DNSKEY +short" "^256 3 13 " "Primary publie la ZSK (256)"
check primary   "dig @127.0.0.1 www.lab.test A +dnssec +short" "^A 13 3 " "Primary signe www.lab.test (RRSIG)"
check secondary "dig @127.0.0.1 www.lab.test A +dnssec +short" "^A 13 3 " "Secondary sert la zone signée"
check primary   "sudo dnssec-verify -q -o lab.test /etc/bind/zones/db.lab.test.signed && echo VERIFY_OK" "VERIFY_OK" "dnssec-verify sur la zone signée"

echo "== Validation par le Resolver (depuis le Client) =="
flush
check client "dig @10.10.10.20 www.lab.test A" "status: NOERROR" "Réponse valide acceptée (NOERROR)"
check client "dig @10.10.10.20 www.lab.test A" "flags:[^;]* ad" "Flag AD présent (donnée authentifiée)"
check client "dig @10.10.10.20 www.lab.test A +short" "^10\.10\.20\.30$" "Bonne adresse pour www.lab.test"
check client "dig @10.10.10.20 nexistepas.lab.test A" "status: NXDOMAIN" "Nom inexistant : NXDOMAIN"
check client "dig @10.10.10.20 nexistepas.lab.test A" "flags:[^;]* ad" "Non-existence prouvée et validée (NSEC + AD)"

echo "== Scénario d'attaque : zone modifiée sans re-signature =="
vagrant ssh primary -c "sudo bash /vagrant/dnssec/scripts/03-tamper-zone.sh break" >/dev/null 2>&1
flush
check primary "dig @127.0.0.1 www.lab.test A +short" "^10\.10\.10\.40$" "Le Primary sert la fausse adresse"
check client  "dig @10.10.10.20 www.lab.test A" "status: SERVFAIL" "Réponse falsifiée rejetée (SERVFAIL)"
check client  "dig @10.10.10.20 www.lab.test A +cd +short" "^10\.10\.10\.40$" "Sans validation (+cd) la fausse IP passerait"
vagrant ssh primary -c "sudo bash /vagrant/dnssec/scripts/03-tamper-zone.sh restore" >/dev/null 2>&1
flush
check client "dig @10.10.10.20 www.lab.test A" "flags:[^;]* ad" "Après restauration : de nouveau validée"

echo
echo "================================"
echo "Result: $pass passed, $fail failed"
echo "================================"
[ "$fail" -eq 0 ]
