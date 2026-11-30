#!/usr/bin/env bash
# start-lab.sh — bring up the Kathará HNS Device Lab end-to-end.
#   1. kathara lstart (no terminals)
#   2. wait for DHCP leases from router
#   3. scan devices + build dashboard.html
#
# Usage:
#   ./start-lab.sh            # lab + scan + dashboard
#
# Run from the lab directory (where lab.conf lives), in Git Bash.
set -euo pipefail
cd "$(dirname "$0")"

# Windows Kathará mode needs a Python venv with Kathará (not part of the repo). Create it once:
#   python -m venv ../../kathara-venv && ../../kathara-venv/Scripts/pip install kathara
PY="${KATHARA_PY:-../../kathara-venv/Scripts/python}"
[ -x "$PY" ] || [ -x "$PY.exe" ] || { echo "Kathará venv not found ($PY). Create it: python -m venv ../../kathara-venv && ../../kathara-venv/Scripts/pip install kathara (or set KATHARA_PY)"; exit 1; }
export PYTHONUTF8=1

rtr() { docker ps --format '{{.Names}}' | grep -i router | head -1; }
dex() { MSYS_NO_PATHCONV=1 docker exec "$@"; }

echo "==> [1/3] kathara lstart"
"$PY" -m kathara lclean >/dev/null 2>&1 || true
"$PY" -m kathara lstart --noterminals
N=$(docker ps --format '{{.Names}}' | grep -c .)
echo "    containers running: $N"

echo "==> [2/3] waiting for DHCP leases"
R=$(rtr)
dex "$R" sh -c 'for i in $(seq 1 24); do n=$(wc -l < /var/lib/misc/dnsmasq.leases 2>/dev/null || echo 0); echo "    t=$((i*5))s leases=$n"; [ "$n" -ge '"$((N-1))"' ] && break; sleep 5; done'

echo "==> [3/3] scan + dashboard"
MSYS_NO_PATHCONV=1 docker cp scan.py "$R:/root/scan.py"
dex "$R" python3 /root/scan.py > scan_out.json 2>scan_err.txt || { echo "scan failed:"; cat scan_err.txt; exit 1; }
"$PY" gen_dashboard.py

echo "==> DONE. Open dashboard.html"
