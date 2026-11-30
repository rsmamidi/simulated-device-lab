#!/usr/bin/env bash
# selftest-real-lan.sh — check every running device from a temporary probe on the LAN.
#
#   sudo bash selftest-real-lan.sh            # exit code 0 = all devices passed
#   sudo bash selftest-real-lan.sh -i enp0s3
#   sudo bash selftest-real-lan.sh --json out.json   # also save per-device results (used by watchdog.sh)
#
# The VM itself cannot reach its macvlan devices, so the test runs inside a short-lived
# "hnslab-probe" container that is a macvlan sibling of the devices (it takes one DHCP lease,
# released again at the end).
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"; LAB="$(cd "$HERE/.." && pwd)"
IFACE=""; JSON_OUT=""
while [ $# -gt 0 ]; do
  case "$1" in -i) IFACE="$2"; shift 2 ;; --json) JSON_OUT="$2"; shift 2 ;; *) shift ;; esac
done
[ -n "$IFACE" ] || IFACE=$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
IMAGE="${IMAGE:-}"
[ -n "$IMAGE" ] || { docker image inspect hnslab/device:slim >/dev/null 2>&1 && IMAGE=hnslab/device:slim || IMAGE=kathara/base:latest; }
PROBE=hnslab-probe; PROBE_MAC=02:48:4e:53:50:01      # locally administered, fixed

n=$(docker ps -q --filter label=hnslab=1 | wc -l)
[ "$n" -gt 0 ] || { echo "no devices running"; exit 1; }
WORK=$(mktemp -d); trap 'docker exec $PROBE dhclient -r eth0 >/dev/null 2>&1; docker rm -f $PROBE >/dev/null 2>&1; rm -rf "$WORK"' EXIT

echo "==> building test plan for $n running device(s)"
python3 "$HERE/selftest.py" plan "$LAB" > "$WORK/plan.json" || { echo "plan failed"; exit 1; }

echo "==> starting probe on $IFACE"
docker rm -f $PROBE >/dev/null 2>&1
docker run -d --name $PROBE --hostname $PROBE --network none --cap-add NET_ADMIN --cap-add NET_RAW \
  "$IMAGE" sleep infinity >/dev/null || exit 1
pid=$(docker inspect -f '{{.State.Pid}}' $PROBE)
ip link add link "$IFACE" name hnsprobe address $PROBE_MAC type macvlan mode bridge &&
ip link set hnsprobe netns "$pid" &&
nsenter -t "$pid" -n ip link set hnsprobe name eth0 &&
nsenter -t "$pid" -n ip link set lo up &&
nsenter -t "$pid" -n ip link set eth0 up || { echo "probe network setup failed"; exit 1; }
docker exec $PROBE sh -c 'timeout 40 dhclient -1 eth0' >/dev/null 2>&1
docker exec $PROBE sh -c 'ip -4 -o addr show eth0 | grep -q inet' || { echo "probe got no DHCP lease"; exit 1; }
docker cp "$HERE/selftest.py" $PROBE:/selftest.py >/dev/null
docker cp "$WORK/plan.json"   $PROBE:/plan.json   >/dev/null

echo "==> testing"
docker exec $PROBE python3 /selftest.py run /plan.json /results.json; rc=$?
[ -n "$JSON_OUT" ] && docker cp $PROBE:/results.json "$JSON_OUT" >/dev/null
exit $rc
