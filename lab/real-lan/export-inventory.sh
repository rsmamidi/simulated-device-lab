#!/usr/bin/env bash
# export-inventory.sh — ground truth of what is running right now, for comparing scanner results.
#
#   sudo bash export-inventory.sh                  # writes /var/lib/hnslab/inventory-<time>.{json,csv}
#   sudo bash export-inventory.sh -o ~/hnslab/out  # pick the output folder (e.g. the shared folder)
#
# One row per running device: name, hostname (as sent in DHCP), IP, MAC, CVE, description.
# Feed the JSON to compare_scan.py together with a scanner export.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"; LAB="$(cd "$HERE/.." && pwd)"
OUT=/var/lib/hnslab; [ "${1:-}" = -o ] && OUT="$2"
mkdir -p "$OUT"
STAMP=$(date +%Y%m%d-%H%M%S)

rows=$(for c in $(docker ps --filter label=hnslab=1 --format '{{.Names}}' | sort); do
  info=$(docker exec "$c" sh -c 'cat /sys/class/net/eth0/address; ip -4 -o addr show eth0 | awk "{print \$4}" | cut -d/ -f1' 2>/dev/null)
  cve=$(docker inspect -f '{{index .Config.Labels "hnslab.cve"}}' "$c" 2>/dev/null)
  printf '%s\t%s\t%s\t%s\n' "$c" "$(echo "$info" | sed -n 1p)" "$(echo "$info" | sed -n 2p)" "$cve"
done)

ROWS=$(mktemp); trap 'rm -f "$ROWS"' EXIT
printf '%s\n' "$rows" > "$ROWS"
python3 - "$LAB" "$OUT/inventory-$STAMP" "$ROWS" <<'PY'
import csv, json, os, re, sys, time
lab, base, rows_file = sys.argv[1], sys.argv[2], sys.argv[3]
devs = []
for line in open(rows_file).read().splitlines():
    if not line.strip():
        continue
    name, mac, ip, cve = (line.split("\t") + ["", "", "", ""])[:4]
    src = ""
    p = os.path.join(lab, name + ".startup")
    if os.path.exists(p):
        src = open(p, encoding="utf-8").read()
    m = re.search(r'send host-name \\?"([^"\\]+)', src)
    t = re.match(r"#\s*\S+\s+—\s+(.+)", src)
    devs.append({"name": name, "hostname": m.group(1) if m else name, "ip": ip, "mac": mac.lower(),
                 "cve": cve, "description": t.group(1).strip() if t else ""})
doc = {"generated": time.strftime("%Y-%m-%dT%H:%M:%S"), "count": len(devs), "devices": devs}
json.dump(doc, open(base + ".json", "w"), indent=1)
with open(base + ".csv", "w", newline="") as fh:
    w = csv.DictWriter(fh, fieldnames=["name", "hostname", "ip", "mac", "cve", "description"])
    w.writeheader(); w.writerows(devs)
print("wrote %s.json and %s.csv (%d devices)" % (base, base, len(devs)))
PY
