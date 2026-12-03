#!/usr/bin/env bash
# Signe la zone d'Ilef (installée par dns/bind9/setup-bind9.sh) et exporte l'ancre de confiance.
# Usage : sudo bash 02-sign-zone.sh [/etc/bind/zones/db.lab.test]
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo"; exit 1; }
ZONE="${ZONE:-lab.test}"
KEYDIR="${KEYDIR:-/etc/bind/keys}"
ZONEFILE="${1:-/etc/bind/zones/db.$ZONE}"
ZONEDIR="$(dirname "$ZONEFILE")"
VALIDITY="${VALIDITY:-+2592000}"   # signatures valables 30 jours
SHARED="${SHARED:-/vagrant/dnssec/generated}"

named-checkzone "$ZONE" "$ZONEFILE" >/dev/null

# -S : ajoute automatiquement les DNSKEY trouvées dans -K
# -N unixtime : serial = date de signature, il augmente à chaque signature,
#               donc le Secondary récupère toujours la nouvelle version.
dnssec-signzone -q -S -K "$KEYDIR" -o "$ZONE" -N unixtime -e "$VALIDITY" \
    -d "$ZONEDIR" -f "$ZONEFILE.signed" "$ZONEFILE"

# Vérification indépendante de toute la chaîne de signatures
dnssec-verify -q -o "$ZONE" "$ZONEFILE.signed"

cp "$ZONEDIR/dsset-$ZONE." "$ZONEDIR/$ZONE.ds"
chown bind:bind "$ZONEFILE.signed"

# Partage de l'ancre avec le Resolver via le dossier synchronisé de Vagrant
if [[ -d /vagrant ]]; then
    mkdir -p "$SHARED"
    cp "$ZONEDIR/$ZONE.ds" "$SHARED/$ZONE.ds"
    echo "[DNSSEC] Ancre de confiance copiée dans $SHARED/$ZONE.ds"
fi
echo "[DNSSEC] Zone signée : $ZONEFILE.signed"
cat "$ZONEDIR/$ZONE.ds"
