#!/usr/bin/env bash
# Active et vérifie la synchronisation horaire NTP (systemd-timesyncd) sans conflit.
set -euo pipefail

# Vérifier qu'aucun autre démon NTP concurrent n'est actif
for svc in chrony chronyd ntp ntpd ntpsec openntpd; do
  if systemctl is-active --quiet "$svc" 2>/dev/null; then
    echo "[NTP] Service NTP alternatif déjà actif ($svc) — pas de bascule vers systemd-timesyncd."
    exit 0
  fi
done

if ! dpkg -s systemd-timesyncd >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq systemd-timesyncd
fi

systemctl unmask systemd-timesyncd >/dev/null 2>&1 || true
timedatectl set-ntp true >/dev/null 2>&1 || true
systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || true

# Forcer un rafraîchissement NTP immédiat (utile après reprise d'une VM en état 'saved'
# où NTPSynchronized=yes peut être périmé avec un poll interval de 34 min).
# Attendre jusqu'à 35s qu'un paquet NTP soit réellement reçu (tolère 1 timeout + fallback).
systemctl restart systemd-timesyncd >/dev/null 2>&1 || true
for _ in $(seq 1 35); do
  sync_val="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo no)"
  ts_status="$(timedatectl timesync-status 2>/dev/null || true)"
  srv_ok=0
  pkt_ok=0
  if echo "$ts_status" | grep -Eq '^\s*Server:\s*[0-9a-fA-F:.]+'; then
    srv_ok=1
  fi
  if echo "$ts_status" | grep -Eq '^\s*Packet count:\s*[1-9][0-9]*'; then
    pkt_ok=1
  fi
  if [ "$sync_val" = "yes" ] && [ "$srv_ok" -eq 1 ] && [ "$pkt_ok" -eq 1 ]; then
    break
  fi
  sleep 1
done

SYNC_STATE="$(timedatectl show -p NTPSynchronized --value 2>/dev/null || echo unknown)"
UTC_NOW="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "[NTP] systemd-timesyncd actif (NTPSynchronized=${SYNC_STATE}, utc=${UTC_NOW})."
