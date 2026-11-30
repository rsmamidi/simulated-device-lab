#!/usr/bin/env bash
# stop-real-lan.sh — stop HNS Device Lab devices. Their macvlan interfaces disappear with the containers.
#
#   sudo bash stop-real-lan.sh                 # stop all; devices KEEP their IP for next start
#   sudo bash stop-real-lan.sh iphone dcs930l  # stop only these devices
#   sudo bash stop-real-lan.sh --release       # also hand the DHCP leases back to the router
#                                              #   (next start may give different IPs)
#
# Stopped devices are removed, so they are NOT brought back by the boot-time restore.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo $0"; exit 1; }
RELEASE=0; NAMES=()
for a in "$@"; do
  case "$a" in
    --release) RELEASE=1 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) NAMES+=("$a") ;;
  esac
done

all=$( { docker ps -aq --filter label=hnslab=1; docker ps -aq --filter label=sitlan=1; } | sort -u)   # sitlan = legacy label
if [ ${#NAMES[@]} -gt 0 ]; then
  ids=""
  for n in "${NAMES[@]}"; do
    id=$(docker ps -aq --filter "name=^${n}$" --filter label=hnslab=1)
    [ -n "$id" ] && ids="$ids $id" || echo "  not running: $n"
  done
else
  ids=$all
fi
[ -n "${ids// /}" ] || { echo "no HNS Device Lab devices to stop"; exit 0; }

if [ "$RELEASE" = 1 ]; then
  echo "==> releasing DHCP leases"
  for c in $ids; do timeout 5 docker exec "$c" dhclient -r eth0 >/dev/null 2>&1 & done
  wait
else
  echo "==> keeping DHCP leases (devices get the same IP on next start; use --release to hand them back)"
fi
stopped=$(docker inspect -f '{{.Name}}' $ids 2>/dev/null | sed 's|^/||')
echo "==> removing $(echo $ids | wc -w) device(s)"
docker rm -f $ids >/dev/null
left=$(docker ps -q --filter label=hnslab=1 | wc -l)

# run history (one JSON line per run)
mkdir -p /var/lib/hnslab
python3 - /var/lib/hnslab/history.jsonl "$RELEASE" "$left" $stopped <<'PY' || true
import json, sys, time
path, release, left, names = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]
with open(path, "a") as fh:
    fh.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "action": "stop",
                         "released": release == "1", "stopped": names, "running_after": left}) + "\n")
PY
echo "done. $left device(s) still running"
