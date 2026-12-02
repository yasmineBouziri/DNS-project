#!/usr/bin/env bash
set -euo pipefail

echo "[Supervision] Persistance des routes inter-zones via Netplan..."
cat <<'EOF' > /etc/netplan/60-supervision-routes.yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    eth1:
      routes:
        - to: 10.10.10.0/24
          via: 10.10.30.1
        - to: 10.10.20.0/24
          via: 10.10.30.1
EOF
chmod 600 /etc/netplan/60-supervision-routes.yaml
netplan apply

echo "[Supervision] Installation des paquets de base (Prometheus, Node Exporter, Python/Pandas)..."
export DEBIAN_FRONTEND=noninteractive
if [ ! -s /etc/apt/keyrings/grafana.gpg ]; then
  rm -f /etc/apt/sources.list.d/grafana.list /etc/apt/keyrings/grafana.gpg
fi
apt-get update -qq
apt-get install -y \
  prometheus \
  prometheus-node-exporter \
  python3 \
  python3-pandas \
  cron \
  curl \
  apt-transport-https \
  gnupg \
  ca-certificates

echo "[Supervision] Ajout du dépôt officiel Grafana..."
mkdir -p /etc/apt/keyrings
if [ ! -s /etc/apt/keyrings/grafana.gpg ]; then
  sleep 2
  curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors https://apt.grafana.com/gpg.key \
    | gpg --dearmor --yes -o /etc/apt/keyrings/grafana.gpg
fi
echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" \
  > /etc/apt/sources.list.d/grafana.list

apt-get update -qq
apt-get install -y grafana

echo "[Supervision] Déploiement de /etc/prometheus/prometheus.yml..."
install -m 0644 /vagrant/prometheus.yml /etc/prometheus/prometheus.yml
promtool check config /etc/prometheus/prometheus.yml

echo "[Supervision] Provisioning Grafana (datasource + dashboard)..."
mkdir -p /etc/grafana/provisioning/datasources \
         /etc/grafana/provisioning/dashboards \
         /var/lib/grafana/dashboards

cat <<'EOF' > /etc/grafana/provisioning/datasources/prometheus.yml
apiVersion: 1

datasources:
  - name: Prometheus
    type: prometheus
    uid: prometheus
    access: proxy
    url: http://localhost:9090
    isDefault: true
    editable: true
EOF

cat <<'EOF' > /etc/grafana/provisioning/dashboards/dns.yml
apiVersion: 1

providers:
  - name: 'DNS Supervision'
    orgId: 1
    folder: ''
    type: file
    disableDeletion: false
    editable: true
    options:
      path: /var/lib/grafana/dashboards
EOF

install -m 0644 /vagrant/dns-supervision-dashboard.json /var/lib/grafana/dashboards/dns-supervision-dashboard.json
chown -R grafana:grafana /var/lib/grafana/dashboards

echo "[Supervision] Configuration de la collecte périodique (Cron)..."
mkdir -p /home/vagrant/dns-supervision/data
chown -R vagrant:vagrant /home/vagrant/dns-supervision

CRON_LINE="* * * * * /usr/bin/python3 /vagrant/scripts/collect_data.py --data-dir /home/vagrant/dns-supervision/data >> /home/vagrant/dns-supervision/collector.log 2>&1"
(crontab -u vagrant -l 2>/dev/null | grep -v "collect_data.py" || true; echo "$CRON_LINE") | crontab -u vagrant -

echo "[Supervision] Activation et démarrage des services..."
systemctl daemon-reload
systemctl enable --now prometheus prometheus-node-exporter grafana-server cron
systemctl restart prometheus grafana-server

bash /vagrant/monitoring/setup-ntp.sh

echo "[Supervision] Vérification des services..."
systemctl is-active --quiet prometheus
systemctl is-active --quiet prometheus-node-exporter
systemctl is-active --quiet grafana-server
systemctl is-active --quiet cron
echo "[Supervision] Terminé."
