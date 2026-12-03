#!/usr/bin/env bash
# Génère la ZSK et la KSK de lab.test sur le Primary (10.10.20.30).
# Si des clés existent déjà, elles sont réutilisées (l'ancre de confiance ne change pas).
# Algorithme 13 = ECDSAP256SHA256 (recommandé, signatures courtes).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo"; exit 1; }
ZONE="${ZONE:-lab.test}"
KEYDIR="${KEYDIR:-/etc/bind/keys}"
ALG="${ALG:-ECDSAP256SHA256}"

mkdir -p "$KEYDIR"
cd "$KEYDIR"
if ls K"$ZONE".+*.key >/dev/null 2>&1; then
    echo "[DNSSEC] Clés existantes réutilisées :"; ls K"$ZONE".+*.key
    exit 0
fi

ZSK=$(dnssec-keygen -q -a "$ALG" -n ZONE "$ZONE")          # flags 256
KSK=$(dnssec-keygen -q -a "$ALG" -n ZONE -f KSK "$ZONE")   # flags 257
chown -R bind:bind "$KEYDIR"
chmod 600 "$KEYDIR"/*.private
echo "[DNSSEC] ZSK : $KEYDIR/$ZSK"
echo "[DNSSEC] KSK : $KEYDIR/$KSK"
