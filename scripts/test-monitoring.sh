#!/usr/bin/env bash
# Teste la supervision (tâche 6) depuis la VM supervision.
# Usage : bash scripts/test-monitoring.sh
cd "$(dirname "$0")/.." || exit 1
pass=0; fail=0
EXPECTED=8   # 1 prometheus + 4 node + 2 bind9 + 1 unbound

ok() { echo "PASS  $1"; pass=$((pass+1)); }
ko() { echo "FAIL  $1"; [ -n "${2:-}" ] && echo "      $2"; fail=$((fail+1)); }
sv() { vagrant ssh supervision -c "$1" 2>/dev/null | tr -d '\r'; }

echo "== Prometheus =="
[ "$(sv 'systemctl is-active prometheus')" = "active" ] && ok "Service prometheus actif" || ko "Service prometheus inactif"
out=$(sv "promtool check config /etc/prometheus/prometheus.yml 2>&1")
echo "$out" | grep -q "SUCCESS" && ok "prometheus.yml valide" || ko "prometheus.yml invalide" "$out"

echo "== Cibles =="
resp=$(sv "curl -s localhost:9090/api/v1/targets")
total=$(echo "$resp" | grep -o '"scrapeUrl"' | wc -l)
up=$(echo "$resp" | grep -o '"health":"up"' | wc -l)
[ "$total" -eq "$EXPECTED" ] && ok "$EXPECTED cibles configurées" || ko "$total cibles au lieu de $EXPECTED"
[ "$up" -eq "$total" ] && [ "$total" -gt 0 ] && ok "Toutes les cibles UP ($up/$total)" || ko "Cibles DOWN ($up/$total UP)"
for job in prometheus node bind9 unbound; do
  echo "$resp" | grep -q "\"job\":\"$job\"" && ok "Job $job présent" || ko "Job $job absent"
done

echo "== Exporters joignables depuis la supervision (via le routeur) =="
for url in 10.10.10.20:9100 10.10.20.30:9100 10.10.20.30:9119 10.10.20.31:9119 10.10.10.20:9167; do
  code=$(sv "curl -s -m 5 -o /dev/null -w '%{http_code}' http://$url/metrics")
  [ "$code" = "200" ] && ok "http://$url/metrics" || ko "http://$url/metrics" "code HTTP : ${code:-aucun}"
done

echo "== Métriques collectées =="
n=$(sv "curl -s 10.10.10.20:9167/metrics | grep -c '^unbound'")
[ "${n:-0}" -gt 0 ] && ok "Exporter Unbound : $n lignes" || ko "Exporter Unbound : aucune métrique unbound*"
n=$(sv "curl -s 10.10.20.30:9119/metrics | grep -c '^bind'")
[ "${n:-0}" -gt 0 ] && ok "Exporter BIND : $n lignes" || ko "Exporter BIND : aucune métrique bind*"
n=$(sv "curl -s 'localhost:9090/api/v1/query?query=node_cpu_seconds_total' | grep -o '\"metric\"' | wc -l")
[ "${n:-0}" -gt 0 ] && ok "node_cpu_seconds_total présente" || ko "node_cpu_seconds_total absente"

echo "== Collecte & NTP =="
sv "crontab -u vagrant -l 2>/dev/null" | grep -q "collect_data.py" && ok "Cron collect_data.py configuré" || ko "Cron collect_data.py absent"
sup_delta=""
for vm in supervision resolver primary secondary client; do
  t0=$(date -u +%s)
  ntp_out=$(vagrant ssh "$vm" -c "systemctl is-active systemd-timesyncd 2>/dev/null; timedatectl show -p NTPSynchronized --value 2>/dev/null; date -u +%s" 2>/dev/null | tr -d '\r' | paste -sd '/' -)
  t1=$(date -u +%s)
  if [ -z "$ntp_out" ]; then
    if [ "$vm" = "client" ]; then
      echo "SKIP  NTP sur client (VM non démarrée ou inaccessible)"
    else
      ko "NTP sur $vm" "VM injoignable"
    fi
  else
    svc_state=$(echo "$ntp_out" | cut -d/ -f1)
    sync_state=$(echo "$ntp_out" | cut -d/ -f2)
    vm_epoch=$(echo "$ntp_out" | cut -d/ -f3)
    mid=$(((t0 + t1) / 2))
    vm_delta=$((vm_epoch - mid))
    [ "$vm" = "supervision" ] && sup_delta="$vm_delta"
    if [ "$svc_state" = "active" ] && [ "$sync_state" = "yes" ]; then
      if [ -n "$sup_delta" ] && [ -n "$vm_epoch" ]; then
        drift=$((vm_delta - sup_delta))
        [ "$drift" -lt 0 ] && drift=$((-drift))
        if [ "$drift" -le 10 ]; then
          ok "NTP synchronisé sur $vm ($svc_state/$sync_state, écart vs supervision=${drift}s)"
        else
          ko "Horloge de $vm dérivée vs supervision" "écart=${drift}s (attendu <= 10s ; relancer setup-ntp.sh)"
        fi
      else
        ok "NTP synchronisé sur $vm ($svc_state/$sync_state)"
      fi
    else
      ko "NTP sur $vm" "état=$svc_state/$sync_state (attendu: active/yes)"
    fi
  fi
done

echo; echo "================================"
echo "Result: $pass passed, $fail failed"
echo "================================"
[ "$fail" -eq 0 ]