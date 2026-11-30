#!/usr/bin/env bash
# status-real-lan.sh — list simulated devices on the real LAN with MAC, DHCP IP and CVE marker.
printf "%-24s %-19s %-16s %s\n" DEVICE MAC IP CVE
for c in $(docker ps --filter label=hnslab=1 --format '{{.Names}}' | sort); do
  info=$(docker exec "$c" sh -c 'cat /sys/class/net/eth0/address; ip -4 -o addr show eth0 | awk "{print \$4}" | cut -d/ -f1' 2>/dev/null)
  mac=$(echo "$info" | sed -n 1p); ip=$(echo "$info" | sed -n 2p)
  cve=$(docker inspect -f '{{index .Config.Labels "hnslab.cve"}}' "$c" 2>/dev/null)
  printf "%-24s %-19s %-16s %s\n" "$c" "${mac:-?}" "${ip:-<no lease>}" "$cve"
done
total=$(ls "$(dirname "$0")"/../*.startup 2>/dev/null | grep -vc '/router\.startup$')
running=$(docker ps --filter label=hnslab=1 -q | wc -l)
ncve=$(docker ps --filter label=hnslab=1 --format '{{.Label "hnslab.cve"}}' | grep -c .)
echo "$running of $total devices running ($ncve showing a CVE banner)"
