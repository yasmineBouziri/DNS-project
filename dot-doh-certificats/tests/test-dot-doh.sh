#!/usr/bin/env bash
# Tests DoT/DoH depuis le client : TLS 1.3, NOERROR, flag AD.
# Usage : bash dot-doh-certificats/tests/test-dot-doh.sh
cd "$(dirname "$0")/../.." || exit 1
pass=0; fail=0
CA=/vagrant/dot-doh-certificats/pki/ca.crt
NAME=resolver.lab.test

check() {  # check <vm> <command> <expected> <description>
  out=$(vagrant ssh "$1" -c "$2" 2>&1 | tr -d '\r')
  if echo "$out" | grep -Fq "$3"; then
    echo "PASS  $4"; pass=$((pass+1))
  else
    echo "FAIL  $4"; echo "      Expected: $3"; echo "      Received: $out"; fail=$((fail+1))
  fi
}

DOT="kdig +tls @10.10.10.20 www.lab.test +tls-ca=$CA +tls-hostname=$NAME"
DOH="kdig +https @10.10.10.20 www.lab.test +tls-ca=$CA +tls-hostname=$NAME"

echo "== Resolver : ports et configuration =="
check resolver "sudo ss -tln | grep -E ':853 '" "LISTEN" "DoT : port 853 en écoute"
check resolver "sudo ss -tln | grep -E ':443 '" "LISTEN" "DoH : port 443 en écoute"
out=$(vagrant ssh resolver -c "sudo grep -r domain-insecure /etc/unbound/" 2>/dev/null)
if [ -z "$out" ]; then echo "PASS  Aucun domain-insecure"; pass=$((pass+1))
else echo "FAIL  domain-insecure présent : $out"; fail=$((fail+1)); fi

echo "== DoT =="
check client "$DOT" "TLS1.3"          "DoT : TLS 1.3"
check client "$DOT" "status: NOERROR" "DoT : NOERROR"
check client "$DOT" "ra ad;"          "DoT : flag AD"
check client "$DOT" "10.10.20.30"     "DoT : bonne adresse"

echo "== DoH =="
check client "$DOH" "TLS1.3"          "DoH : TLS 1.3"
check client "$DOH" "status: 200"     "DoH : HTTP 200"
check client "$DOH" "ra ad;"          "DoH : flag AD"
check client "$DOH" "10.10.20.30"     "DoH : bonne adresse"

echo; echo "================================"
echo "Result: $pass passed, $fail failed"
echo "================================"
[ "$fail" -eq 0 ]