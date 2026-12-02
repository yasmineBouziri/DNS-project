#!/usr/bin/env bash
set -euo pipefail

echo "[Monitoring-BIND] Persistance des routes inter-zones via Netplan..."
cat <<'EOF' > /etc/netplan/60-supervision-routes.yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    eth1:
      routes:
        - to: 10.10.10.0/24
          via: 10.10.20.1
        - to: 10.10.30.0/24
          via: 10.10.20.1
EOF
chmod 600 /etc/netplan/60-supervision-routes.yaml
netplan apply

echo "[Monitoring-BIND] Installation de prometheus-node-exporter et prometheus-bind-exporter..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y prometheus-node-exporter prometheus-bind-exporter

echo "[Monitoring-BIND] Configuration de statistics-channels dans BIND9..."
if ! grep -q "statistics-channels" /etc/bind/named.conf.options; then
  cat <<'EOF' >> /etc/bind/named.conf.options

statistics-channels {
    inet 127.0.0.1 port 8053 allow { 127.0.0.1; };
};
EOF
fi

named-checkconf
systemctl reload named || systemctl restart named

echo "[Monitoring-BIND] Configuration de prometheus-bind-exporter..."
cat <<'EOF' > /etc/default/prometheus-bind-exporter
ARGS="--bind.stats-url=http://127.0.0.1:8053/ --web.listen-address=:9119"
EOF

systemctl enable --now prometheus-node-exporter prometheus-bind-exporter
systemctl restart prometheus-bind-exporter

bash /vagrant/monitoring/setup-ntp.sh

echo "[Monitoring-BIND] Vérification des services..."
systemctl is-active --quiet named
systemctl is-active --quiet prometheus-node-exporter
systemctl is-active --quiet prometheus-bind-exporter
echo "[Monitoring-BIND] Terminé."
