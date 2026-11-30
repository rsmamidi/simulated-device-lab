#!/usr/bin/env bash
# build-image.sh — build the slim device image hnslab/device:slim (run inside the VM).
# start-real-lan.sh and selftest-real-lan.sh use it automatically once it exists.
# Devices already running keep their old image until they are restarted.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
docker build -t hnslab/device:slim "$HERE/image"
for c in dhclient ip python3 hostname awk sed useradd chpasswd sysctl service ping timeout; do
  docker run --rm hnslab/device:slim sh -c "command -v $c >/dev/null" || { echo "MISSING in image: $c"; exit 1; }
done
docker image ls hnslab/device:slim --format 'built {{.Repository}}:{{.Tag}}  {{.Size}}'
