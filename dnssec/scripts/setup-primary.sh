#!/usr/bin/env bash
# Active DNSSEC sur le Primary, après dns/bind9/setup-bind9.sh primary.
# Usage : vagrant ssh primary -c "sudo bash /vagrant/dnssec/scripts/setup-primary.sh"
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo"; exit 1; }
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF=/etc/bind/named.conf.local
ZONEFILE=/etc/bind/zones/db.lab.test

[[ -f $ZONEFILE ]] || { echo "Zone absente : lancer d'abord dns/bind9/setup-bind9.sh primary"; exit 1; }
command -v dnssec-signzone >/dev/null || { apt-get update -qq; apt-get install -y -qq bind9-utils; }

bash "$DIR/01-generate-keys.sh"
bash "$DIR/02-sign-zone.sh" "$ZONEFILE"

# On garde le named.conf.local d'Ilef : seul le fichier servi passe à la version signée.
sed -i -E "s#file \"$ZONEFILE\";#file \"$ZONEFILE.signed\";#" "$CONF"
grep -q "$ZONEFILE.signed" "$CONF" || { echo "Impossible de pointer $CONF vers la zone signée"; exit 1; }

named-checkconf
systemctl restart named
echo "[DNSSEC] Primary : lab.test servie signée."
