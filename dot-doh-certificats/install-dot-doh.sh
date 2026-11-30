#!/usr/bin/env bash
# install-dot-doh.sh - installe DoT/DoH sur Unbound (certificats + configuration)
# Usage : sudo ./install-dot-doh.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"

DIR="$(cd "$(dirname "$0")" && pwd)"
PKI="$DIR/pki"
DEST=/etc/unbound/certs
CONF_SRC="$DIR/unbound/dot-doh.conf"
CONF_DST=/etc/unbound/unbound.conf.d/dot-doh.conf
OWNER="${SUDO_USER:-root}"

command -v unbound >/dev/null || { echo "Unbound n'est pas installé (apt install unbound)"; exit 1; }
command -v openssl >/dev/null || { echo "openssl manquant"; exit 1; }
[ -r "$PKI/dns.cnf" ] || { echo "Manquant : $PKI/dns.cnf"; exit 1; }
[ -r "$CONF_SRC" ]    || { echo "Manquant : $CONF_SRC"; exit 1; }

pub_crt() { openssl x509 -in "$1" -noout -pubkey | openssl sha256; }
pub_key() { openssl pkey -in "$1" -pubout | openssl sha256; }

# 1. Clé du serveur : générée si absente
if [ ! -f "$PKI/dns.key" ]; then
  echo "[*] Génération de dns.key"
  openssl genrsa -out "$PKI/dns.key" 2048
fi

# 2. Certificat : (ré)émis s'il manque, n'est pas signé par la CA, ou ne correspond pas à la clé
need_cert=0
if [ ! -f "$PKI/dns.crt" ] || [ ! -f "$PKI/ca.crt" ]; then
  need_cert=1
elif ! openssl verify -CAfile "$PKI/ca.crt" "$PKI/dns.crt" >/dev/null 2>&1; then
  need_cert=1
elif [ "$(pub_crt "$PKI/dns.crt")" != "$(pub_key "$PKI/dns.key")" ]; then
  need_cert=1
fi

if [ "$need_cert" -eq 1 ]; then
  echo "[*] Émission du certificat serveur"
  if [ ! -f "$PKI/ca.key" ]; then
    echo "[!] ca.key absente : création d'une NOUVELLE CA (ca.crt à redistribuer à l'équipe)"
    openssl genrsa -out "$PKI/ca.key" 4096
    rm -f "$PKI/ca.crt"
  fi
  if [ ! -f "$PKI/ca.crt" ]; then
    openssl req -x509 -new -nodes -key "$PKI/ca.key" -sha256 -days 1825 \
      -subj "/C=TN/O=Lab DNS/CN=Lab DNS Root CA" -out "$PKI/ca.crt"
  fi
  openssl req -new -key "$PKI/dns.key" -out "$PKI/dns.csr" -config "$PKI/dns.cnf"
  openssl x509 -req -in "$PKI/dns.csr" -CA "$PKI/ca.crt" -CAkey "$PKI/ca.key" -CAcreateserial \
    -out "$PKI/dns.crt" -days 365 -sha256 -extensions v3_req -extfile "$PKI/dns.cnf"
fi
openssl verify -CAfile "$PKI/ca.crt" "$PKI/dns.crt"

# 3. Installation pour Unbound
mkdir -p "$DEST"
cp "$PKI/dns.crt" "$PKI/dns.key" "$PKI/ca.crt" "$DEST/"
chown root:unbound "$DEST" "$DEST"/*
chmod 750 "$DEST"
chmod 644 "$DEST/dns.crt" "$DEST/ca.crt"
chmod 640 "$DEST/dns.key"
chmod 600 "$PKI"/*.key
chown -R "$OWNER:$OWNER" "$PKI"

# 4. CA de confiance du système
cp "$PKI/ca.crt" /usr/local/share/ca-certificates/lab-ca.crt
update-ca-certificates >/dev/null

# 5. Configuration Unbound
cp "$CONF_SRC" "$CONF_DST"
unbound-checkconf
systemctl reset-failed unbound 2>/dev/null || true
systemctl restart unbound
sleep 1
systemctl is-active unbound
ss -tulpn | grep unbound || true
echo "OK : DoT (853) et DoH (443) installés"
