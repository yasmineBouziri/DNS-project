#!/usr/bin/env bash
# Active la validation DNSSEC sur le Resolver, après dns/unbound/install-unbound.sh.
# Usage : vagrant ssh resolver -c "sudo bash /vagrant/dnssec/scripts/setup-resolver.sh"
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "À lancer avec sudo"; exit 1; }
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DS="${DS:-$DIR/generated/lab.test.ds}"

[[ -f $DS ]] || { echo "Ancre absente ($DS) : lancer d'abord setup-primary.sh sur le Primary"; exit 1; }

install -m 644 "$DS" /etc/unbound/lab.test.ds
install -m 644 "$DIR/unbound/dnssec.conf" /etc/unbound/unbound.conf.d/dnssec.conf
unbound-checkconf
systemctl restart unbound
echo "[DNSSEC] Resolver : validation active, ancre :"
cat /etc/unbound/lab.test.ds
