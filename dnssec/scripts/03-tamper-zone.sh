#!/usr/bin/env bash
# Scénario d'échec, sur le Primary : modifie un enregistrement de la zone signée SANS la re-signer.
# La RRSIG ne correspond plus aux données -> Unbound doit répondre SERVFAIL.
# Usage : sudo bash 03-tamper-zone.sh break   puis   sudo bash 03-tamper-zone.sh restore
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo"; exit 1; }
ZONE="${ZONE:-lab.test}"
SIGNED="${SIGNED:-/etc/bind/zones/db.$ZONE.signed}"
NAME="${NAME:-www}"
FAKE_IP="${FAKE_IP:-10.10.10.40}"   # IP de la machine Attacker

case "${1:-}" in
  break)
    [[ -e "$SIGNED.orig" ]] || cp -p "$SIGNED" "$SIGNED.orig"
    # Fichier normalisé par dnssec-signzone : "www.lab.test.  TTL IN A IP"
    sed -i -E "s/^($NAME\.$ZONE\.[[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+A[[:space:]]+).*/\1$FAKE_IP/" "$SIGNED"
    grep -qE "^$NAME\.$ZONE\..*IN[[:space:]]+A[[:space:]]+$FAKE_IP" "$SIGNED" || { echo "Enregistrement $NAME introuvable"; exit 1; }
    rndc reload "$ZONE" >/dev/null
    echo "[DNSSEC] Zone falsifiée : $NAME.$ZONE -> $FAKE_IP (signature non refaite)"
    ;;
  restore)
    [[ -e "$SIGNED.orig" ]] || { echo "Rien à restaurer"; exit 0; }
    mv "$SIGNED.orig" "$SIGNED"
    touch "$SIGNED"   # sinon BIND voit un mtime plus ancien et ignore le reload
    rndc reload "$ZONE" >/dev/null
    echo "[DNSSEC] Zone restaurée"
    ;;
  *) echo "Usage : $0 break|restore"; exit 2 ;;
esac
