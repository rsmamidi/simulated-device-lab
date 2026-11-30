#!/usr/bin/env bash
# stop-lab.sh — tear down the lab and the WiFi-exposure helper.
#   1. remove the lab-expose helper container (WiFi forwarders)
#   2. kathara lclean (stop + remove all device containers and collision domains)
#
# Usage: ./stop-lab.sh
set -euo pipefail
cd "$(dirname "$0")"
# Windows Kathará mode needs a Python venv with Kathará (not part of the repo). Create it once:
#   python -m venv ../../kathara-venv && ../../kathara-venv/Scripts/pip install kathara
PY="${KATHARA_PY:-../../kathara-venv/Scripts/python}"
[ -x "$PY" ] || [ -x "$PY.exe" ] || { echo "Kathará venv not found ($PY). Create it: python -m venv ../../kathara-venv && ../../kathara-venv/Scripts/pip install kathara (or set KATHARA_PY)"; exit 1; }
export PYTHONUTF8=1

echo "==> removing WiFi-exposure helper"
docker rm -f lab-expose >/dev/null 2>&1 && echo "    lab-expose removed" || echo "    lab-expose not present"

echo "==> kathara lclean"
"$PY" -m kathara lclean

echo "==> stopped. containers left: $(docker ps --format '{{.Names}}' | grep -c . || true)"
