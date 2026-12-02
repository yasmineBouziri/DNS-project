#!/usr/bin/env bash
set -euo pipefail

echo "[Monitoring-Resolver] Persistance des routes inter-zones via Netplan..."
cat <<'EOF' > /etc/netplan/60-supervision-routes.yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    eth1:
      routes:
        - to: 10.10.20.0/24
          via: 10.10.10.1
        - to: 10.10.30.0/24
          via: 10.10.10.1
EOF
chmod 600 /etc/netplan/60-supervision-routes.yaml
netplan apply

echo "[Monitoring-Resolver] Installation de prometheus-node-exporter..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y prometheus-node-exporter python3

echo "[Monitoring-Resolver] Activation des statistiques étendues Unbound..."
cat <<'EOF' > /etc/unbound/unbound.conf.d/supervision-stats.conf
server:
    extended-statistics: yes
EOF
unbound-checkconf
systemctl restart unbound

echo "[Monitoring-Resolver] Installation de unbound_exporter..."
install -m 0755 /vagrant/monitoring/unbound_exporter.py /usr/local/bin/unbound_exporter.py

cat <<'EOF' > /etc/systemd/system/unbound-exporter.service
[Unit]
Description=Prometheus Unbound Exporter
After=network-online.target unbound.service
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /usr/local/bin/unbound_exporter.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now prometheus-node-exporter unbound-exporter
systemctl restart unbound-exporter

bash /vagrant/monitoring/setup-ntp.sh

echo "[Monitoring-Resolver] Vérification des services..."
systemctl is-active --quiet unbound
systemctl is-active --quiet prometheus-node-exporter
systemctl is-active --quiet unbound-exporter
echo "[Monitoring-Resolver] Terminé."
