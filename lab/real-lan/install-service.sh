#!/usr/bin/env bash
# install-service.sh — install systemd services for the HNS Device Lab (run inside the VM).
#
#   sudo bash install-service.sh              # boot-time restore of running devices
#   sudo bash install-service.sh --watchdog   # also: self-test + repair every 10 minutes
#   sudo bash install-service.sh --remove     # uninstall all HNS services
#
# hnslab-restore:   at boot, waits for Docker and the shared folder, then brings back exactly the
#                   devices that were running when the VM went down (same CVE setting, same IP).
#                   Devices you stopped with stop-real-lan.sh are not restored.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
UNIT_DIR=/etc/systemd/system

if [ "${1:-}" = --remove ]; then
  systemctl disable --now hnslab-restore.service hnslab-watchdog.timer 2>/dev/null || true
  rm -f "$UNIT_DIR/hnslab-restore.service" "$UNIT_DIR/hnslab-watchdog.service" "$UNIT_DIR/hnslab-watchdog.timer"
  systemctl daemon-reload; echo "removed"; exit 0
fi

WAIT="/bin/bash -c 'for i in \$(seq 1 90); do [ -f $HERE/start-real-lan.sh ] && exit 0; sleep 2; done; echo lab folder $HERE not available; exit 1'"

cat > "$UNIT_DIR/hnslab-restore.service" <<EOF
[Unit]
Description=HNS Device Lab - restore devices that were running before shutdown
Requires=docker.service
After=docker.service network-online.target vboxadd-service.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
TimeoutStartSec=1200
ExecStartPre=$WAIT
ExecStart=/bin/bash $HERE/start-real-lan.sh --restore

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable hnslab-restore.service >/dev/null
echo "installed + enabled: hnslab-restore.service"

if [ "${1:-}" = --watchdog ]; then
  cat > "$UNIT_DIR/hnslab-watchdog.service" <<EOF
[Unit]
Description=HNS Device Lab - self-test and repair failing devices
Requires=docker.service
After=docker.service hnslab-restore.service

[Service]
Type=oneshot
ExecStart=/bin/bash $HERE/watchdog.sh
EOF
  cat > "$UNIT_DIR/hnslab-watchdog.timer" <<EOF
[Unit]
Description=HNS Device Lab - run the watchdog every 10 minutes

[Timer]
OnBootSec=10min
OnUnitActiveSec=10min

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now hnslab-watchdog.timer >/dev/null
  echo "installed + enabled: hnslab-watchdog.timer (log: /var/log/hnslab/watchdog.log)"
fi

systemctl --no-pager --lines=0 status hnslab-restore.service | sed -n '1,3p'
