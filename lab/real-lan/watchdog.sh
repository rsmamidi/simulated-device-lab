#!/usr/bin/env bash
# watchdog.sh — self-test all running devices and restart the ones that fail.
#
#   sudo bash watchdog.sh              # one check + repair round
#   sudo bash watchdog.sh --dry-run    # only report what would be restarted
#
# Run on a timer by: sudo bash install-service.sh --watchdog   (every 10 minutes)
# A failing device is restarted in place: same MAC, same IP, same CVE setting.
# At most MAX_RESTARTS devices per round, so a network-wide problem can't cause a restart storm.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
DRY=0; [ "${1:-}" = --dry-run ] && DRY=1
MAX_RESTARTS=10
LOG=/var/log/hnslab/watchdog.log; mkdir -p /var/log/hnslab
log() { echo "$(date '+%F %T') $*" | tee -a "$LOG"; }

[ "$(docker ps -q --filter label=hnslab=1 | wc -l)" -gt 0 ] || { log "no devices running; nothing to check"; exit 0; }
OUT=$(mktemp); trap 'rm -f "$OUT"' EXIT
bash "$HERE/selftest-real-lan.sh" --json "$OUT" > /dev/null 2>&1
[ -s "$OUT" ] || { log "self-test did not run (probe problem?); skipping this round"; exit 1; }

FAILED=$(python3 -c 'import json,sys; [print(r["name"], "|", ", ".join(r["problems"])) for r in json.load(open(sys.argv[1])) if not r["pass"]]' "$OUT")
TOTAL=$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$OUT")
NFAIL=$(printf '%s' "$FAILED" | grep -c .)
if [ "$NFAIL" = 0 ]; then log "all $TOTAL devices healthy"; exit 0; fi
log "$NFAIL of $TOTAL devices failed the self-test"
if [ "$NFAIL" -gt "$MAX_RESTARTS" ]; then
  log "more than $MAX_RESTARTS failures: looks like a network-wide problem, not restarting anything"
  exit 1
fi

echo "$FAILED" | while IFS='|' read -r name why; do
  name=$(echo $name)
  cvep=$(docker inspect -f '{{index .Config.Labels "hnslab.cveprofile"}}' "$name" 2>/dev/null)
  if [ "$DRY" = 1 ]; then log "would restart $name ($why)"; continue; fi
  log "restarting $name ($why)"
  bash "$HERE/stop-real-lan.sh" "$name" >/dev/null 2>&1
  bash "$HERE/start-real-lan.sh" --only "$name" $([ "$cvep" = 1 ] && echo --cve || echo --no-cve) --no-pool-check >/dev/null 2>&1 \
    && log "  $name restarted" || log "  $name restart FAILED"
done
