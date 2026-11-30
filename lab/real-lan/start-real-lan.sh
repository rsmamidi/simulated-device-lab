#!/usr/bin/env bash
# start-real-lan.sh — put every simulated lab device on the REAL LAN as its own host.
#
# Each device becomes a Docker container whose eth0 is a macvlan child of the
# host's physical Ethernet NIC. The container spoofs the device MAC, runs its
# original <device>.startup (DHCP fingerprint + services) against YOUR router's
# DHCP server, then runs announce.py (mDNS + SSDP). A WiFi/LAN scanner then
# sees one new device per container, with its own MAC, IP and hostname.
#
# Must run on LINUX (native or a VM with a *bridged* adapter, promiscuous
# mode "Allow All"), as root, with the parent NIC on wired Ethernet.
#
# Usage:
#   sudo bash start-real-lan.sh                  # interactive: shows total / running and
#                                                #   asks how many more devices to start
#   sudo bash start-real-lan.sh --count 20       # start 20 more (no prompt)
#   sudo bash start-real-lan.sh --all            # start every device not yet running
#   sudo bash start-real-lan.sh --random ...     # pick devices in random order (default: lab.conf order)
#   sudo bash start-real-lan.sh --only "dcs930l iphone philipshue"
#   sudo bash start-real-lan.sh -i enp0s3        # pick NIC
#   sudo bash start-real-lan.sh --allow-weak-creds  # keep admin/admin + telnetd
#   sudo bash start-real-lan.sh --delay 2        # seconds between devices
#   sudo bash start-real-lan.sh --cve            # CVE profile: devices in cve-profile.conf also show a
#                                                #   known-vulnerable banner (banner-only); CVE devices start first
#   sudo bash start-real-lan.sh --no-cve         # don't ask about the CVE profile
#   sudo bash start-real-lan.sh --scenario smart-home-20   # start a preset device set (scenarios/*.list)
#   bash start-real-lan.sh --list-scenarios      # show presets
#   sudo bash start-real-lan.sh --restore        # bring back the devices that were running before a
#                                                #   VM reboot (used by the boot service)
#   sudo bash start-real-lan.sh --shard 1/2      # multi-VM: this VM runs every 2nd device (1st half of 2)
#   sudo bash start-real-lan.sh --no-probes      # skip the "# probe:" fingerprint probes (probes.py)
# Already-running devices are never restarted, so each run adds to what's running.
# Image: hnslab/device:slim if it was built (build-image.sh), else kathara/base. Override with IMAGE=...
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
LAB="$(cd "$HERE/.." && pwd)"
ENV_IMAGE="${IMAGE:-}"
IFACE=""; ONLY=""; WEAK=0; FORCE=0; DELAY=1; COUNT=""; ALL=0; RANDOM_ORDER=0; CVE=""; IMAGE=""
SCENARIO=""; RESTORE=0; SHARD=""; POOL_CHECK=1; PROBES=1
POOL_START=""; POOL_END=""; POOL_RESERVE=20
# defaults from hnslab.conf (flags below override them; IMAGE=... in the environment wins too)
[ -f "$HERE/hnslab.conf" ] && . "$HERE/hnslab.conf"
[ -n "$ENV_IMAGE" ] && IMAGE="$ENV_IMAGE"
STATE_DIR=/var/lib/hnslab; LOG_DIR=/var/log/hnslab
CVE_PROFILE="$HERE/cve-profile.conf"
SCEN_DIR="$HERE/scenarios"
MB_PER_DEVICE=20          # measured ~17.5 MiB per running device (either image), plus headroom
declare -A CVE_FOR=()     # per-device CVE profile flag (used by --restore)

usage() { sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'; }
list_scenarios() {
  echo "Scenarios (scenarios/*.list):"
  for f in "$SCEN_DIR"/*.list; do
    [ -f "$f" ] || continue
    printf "  %-22s %3d devices  %s %s\n" "$(basename "$f" .list)" "$(grep -vcE '^\s*(#|$)' "$f")" \
      "$(sed -n 's/^# description: //p' "$f")" "$(sed -n 's/^# options: /[/p' "$f" | sed 's/$/]/')"
  done
}
die()   { echo "ERROR: $*" >&2; exit 1; }
warn()  { echo "  WARN: $*" >&2; }

while [ $# -gt 0 ]; do
  case "$1" in
    -i|--iface)         IFACE="$2"; shift 2 ;;
    --only)             ONLY="$2"; shift 2 ;;
    --count)            COUNT="$2"; shift 2 ;;
    --all)              ALL=1; shift ;;
    --random)           RANDOM_ORDER=1; shift ;;
    --cve)              CVE=1; shift ;;
    --no-cve)           CVE=0; shift ;;
    --scenario)         SCENARIO="$2"; shift 2 ;;
    --list-scenarios)   list_scenarios; exit 0 ;;
    --restore)          RESTORE=1; shift ;;
    --shard)            SHARD="$2"; shift 2 ;;
    --allow-weak-creds) WEAK=1; shift ;;
    --delay)            DELAY="$2"; shift 2 ;;
    --force)            FORCE=1; shift ;;
    --no-pool-check)    POOL_CHECK=0; shift ;;
    --no-probes)        PROBES=0; shift ;;
    -h|--help)          usage; exit 0 ;;
    *)                  usage; die "unknown argument: $1" ;;
  esac
done

[ "$(uname -s)" = Linux ] || die "Linux only (Docker Desktop on Windows/macOS cannot bridge containers to the LAN)."
[ "$(id -u)" = 0 ]        || die "run as root: sudo $0 $*"
for c in docker ip nsenter; do command -v "$c" >/dev/null || die "missing command: $c"; done
# per-run log (everything shown on screen is also written to /var/log/hnslab/)
mkdir -p "$LOG_DIR" "$STATE_DIR"
RUN_LOG="$LOG_DIR/start-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$RUN_LOG") 2>&1
ls -1t "$LOG_DIR"/start-*.log 2>/dev/null | tail -n +51 | xargs -r rm -f    # keep the last 50 runs
if [ -z "$IMAGE" ]; then
  if docker image inspect hnslab/device:slim >/dev/null 2>&1; then IMAGE=hnslab/device:slim; else IMAGE=kathara/base:latest; fi
fi
if [ -n "$SCENARIO" ]; then
  [ -f "$SCEN_DIR/$SCENARIO.list" ] || { list_scenarios; die "unknown scenario: $SCENARIO"; }
fi
if [ -n "$SHARD" ]; then
  [[ "$SHARD" =~ ^([0-9]+)/([0-9]+)$ ]] && [ "${BASH_REMATCH[1]}" -ge 1 ] && [ "${BASH_REMATCH[1]}" -le "${BASH_REMATCH[2]}" ] \
    || die "--shard needs I/N, e.g. 1/2"
  SHARD_I=${BASH_REMATCH[1]}; SHARD_N=${BASH_REMATCH[2]}
fi

default_iface() { ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'; }
if [ "$RESTORE" = 1 ]; then
  # Boot-time restore: nothing to do if no leftovers (don't fail just because the link is down),
  # and give the link time to come up (cable plugged in late, slow DHCP) before giving up.
  if [ -z "$(docker ps -aq --filter label=hnslab=1)" ]; then
    echo "==> restore: nothing to restore"; exit 0
  fi
  if [ -z "$IFACE" ]; then
    for _ in $(seq 1 60); do IFACE=$(default_iface); [ -n "$IFACE" ] && break; sleep 2; done
    [ -n "$IFACE" ] || die "no default route after 120 s (Ethernet cable unplugged?). Devices are kept; run 'sudo bash $0 --restore' once the link is up."
  fi
fi
[ -n "$IFACE" ] || IFACE=$(default_iface)
[ -n "$IFACE" ] && [ -e "/sys/class/net/$IFACE" ] || die "parent interface not found (use -i <nic>)"
if [ -d "/sys/class/net/$IFACE/wireless" ] && [ "$FORCE" = 0 ]; then
  die "$IFACE is WiFi. WiFi client mode drops frames from extra MACs, so devices will not appear. Use Ethernet (or --force to try anyway)."
fi
echo "==> parent NIC: $IFACE   image: $IMAGE"
if [ "$(sysctl -n fs.inotify.max_user_instances 2>/dev/null || echo 1024)" -lt 1024 ]; then
  warn "fs.inotify.max_user_instances is below 1024: with >120 devices containerd runs out of inotify instances. Fix: sudo bash setup-vm.sh"
fi
# accept frames for all device MACs (VM bridged adapters also need "Allow All")
ip link set "$IFACE" promisc on || warn "could not enable promiscuous mode on $IFACE"

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull "$IMAGE" || die "cannot pull $IMAGE"

# ---------------------------------------------------------------- choose devices
# all devices, in lab.conf order (base devices first), then any startup not listed there
ALL_DEVICES=$(
  { grep -oE '^[a-z0-9]+\[0\]=' "$LAB/lab.conf" 2>/dev/null | sed 's/\[0\]=//'
    for f in "$LAB"/*.startup; do basename "$f" .startup; done; } |
  awk '$0 != "router" && !seen[$0]++' |
  while read -r d; do [ -f "$LAB/$d.startup" ] && echo "$d"; done
)
if [ -n "$SHARD" ]; then   # multi-VM: keep every N-th device (stable split by lab.conf order)
  ALL_DEVICES=$(echo "$ALL_DEVICES" | awk -v i="$SHARD_I" -v n="$SHARD_N" '(NR-1) % n == i-1')
  echo "==> shard $SHARD: this VM handles $(echo "$ALL_DEVICES" | grep -c .) devices"
fi
TOTAL=$(echo "$ALL_DEVICES" | grep -c .)

# Leftovers from a previous run that are no longer running (e.g. after a VM reboot). Their
# macvlan link is gone. They can be restored (same devices, same CVE setting) or discarded.
STALE=$(docker ps -a --filter label=hnslab=1 --filter status=exited --filter status=created --filter status=dead --format '{{.Names}}')
RESTORE_LIST=""
if [ -n "$STALE" ]; then
  NSTALE=$(echo "$STALE" | grep -c .)
  if [ "$RESTORE" = 0 ] && [ -z "$ONLY$SCENARIO$COUNT" ] && [ "$ALL" = 0 ] && [ -t 0 ]; then
    read -r -p "$NSTALE device(s) were running before (e.g. before a VM reboot). Restore them? [Y/n]: " yn
    [[ "${yn:-y}" =~ ^[Yy] ]] && RESTORE=1
  fi
  if [ "$RESTORE" = 1 ]; then
    for s in $STALE; do
      cp_lbl=$(docker inspect -f '{{index .Config.Labels "hnslab.cveprofile"}}' "$s" 2>/dev/null)
      if [ -z "$cp_lbl" ]; then   # started by an older script version: infer from the CVE label
        cve_lbl=$(docker inspect -f '{{index .Config.Labels "hnslab.cve"}}' "$s" 2>/dev/null)
        grep -qE "^${s}[[:space:]]" "$CVE_PROFILE" 2>/dev/null && [ -n "$cve_lbl" ] && cp_lbl=1
      fi
      [ "$cp_lbl" = 1 ] && CVE_FOR[$s]=1 || CVE_FOR[$s]=0
    done
    RESTORE_LIST=$(echo "$STALE" | grep -xF -f <(echo "$ALL_DEVICES"))
  fi
  # Restore keeps the leftovers it will recreate: each one is removed only just before its own
  # restart (start_device), so a reboot in the middle of a long restore loses nothing.
  DROP=$(echo "$STALE" | grep -vxF -f <(echo "$RESTORE_LIST"; echo "__none__"))
  if [ -n "$DROP" ]; then
    echo "==> removing $(echo "$DROP" | grep -c .) stopped leftover container(s) from a previous run"
    docker rm -f $DROP >/dev/null
  fi
fi
if [ "$RESTORE" = 1 ] && [ -z "$RESTORE_LIST" ]; then
  echo "==> restore: nothing to restore"; exit 0
fi
RUNNING_LIST=$(docker ps --filter label=hnslab=1 --format '{{.Names}}' | grep -xF -f <(echo "$ALL_DEVICES") | sort)
RUNNING=$(echo "$RUNNING_LIST" | grep -c .)
NOT_RUNNING_LIST=$(echo "$ALL_DEVICES" | grep -vxF -f <(echo "$RUNNING_LIST"; echo "__none__"))
[ "$RANDOM_ORDER" = 1 ] && NOT_RUNNING_LIST=$(echo "$NOT_RUNNING_LIST" | shuf)
AVAIL=$(echo "$NOT_RUNNING_LIST" | grep -c .)
MEM_MB=$(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo)
FIT=$(( MEM_MB > 300 ? (MEM_MB - 300) / MB_PER_DEVICE : 0 ))   # keep ~300 MB for the OS

if [ "$RESTORE" = 1 ]; then
  DEVICES=$(echo "$RESTORE_LIST" | tr '\n' ' ')
  echo "==> restoring $(echo "$RESTORE_LIST" | grep -c .) device(s) that were running before"
elif [ -n "$SCENARIO" ]; then
  SF="$SCEN_DIR/$SCENARIO.list"
  grep -q '^# options:.*--cve' "$SF" && CVE=1
  SDEVS=$(grep -vE '^\s*(#|$)' "$SF" | grep -xF -f <(echo "$ALL_DEVICES"))
  DEVICES=$(echo "$SDEVS" | grep -vxF -f <(echo "$RUNNING_LIST"; echo "__none__") | tr '\n' ' ')
  echo "==> scenario '$SCENARIO': $(echo "$SDEVS" | grep -c .) devices ($(echo $DEVICES | wc -w) to start, rest already running), CVE profile $([ "${CVE:-0}" = 1 ] && echo ON || echo off)"
  [ -n "${DEVICES// /}" ] || { echo "All devices of '$SCENARIO' are already running."; exit 0; }
elif [ -n "$ONLY" ]; then
  DEVICES="$ONLY"
else
  echo
  echo "==> HNS Device Lab"
  printf "    devices available : %d\n" "$TOTAL"
  printf "    running now       : %d\n" "$RUNNING"
  printf "    not running       : %d\n" "$AVAIL"
  printf "    memory free       : %d MB (room for ~%d more devices)\n" "$MEM_MB" "$FIT"
  echo
  [ "$AVAIL" -gt 0 ] || { echo "All $TOTAL devices are already running. Nothing to start."; exit 0; }

  # CVE devices: dedicated banner mocks (header mentions a CVE) + devices in cve-profile.conf
  PROFILE_DEVS=$(grep -vE '^\s*(#|$)' "$CVE_PROFILE" 2>/dev/null | awk '{print $1}')
  MOCK_DEVS=$(for d in $ALL_DEVICES; do sed -n '1,4p' "$LAB/$d.startup" | grep -q 'CVE-[0-9]' && echo "$d"; done)
  if [ -z "$CVE" ] && [ -t 0 ] && [ -z "$COUNT" ] && [ "$ALL" = 0 ]; then
    echo "    CVE devices       : $(echo "$MOCK_DEVS" | grep -c .) dedicated CVE mocks always available;"
    echo "                        $(echo "$PROFILE_DEVS" | grep -c .) cameras/routers can also show a CVE banner (cve-profile.conf)"
    read -r -p "Turn on the CVE profile for this run? (banner-only, CVE devices start first) [y/N]: " yn
    [[ "$yn" =~ ^[Yy] ]] && CVE=1 || CVE=0
    echo
  fi
  if [ "${CVE:-0}" = 1 ]; then
    CVE_FIRST=$(printf "%s\n%s\n" "$PROFILE_DEVS" "$MOCK_DEVS" | grep -xF -f <(echo "$NOT_RUNNING_LIST") | awk '!s[$0]++')
    NOT_RUNNING_LIST=$(printf "%s\n%s\n" "$CVE_FIRST" "$NOT_RUNNING_LIST" | grep . | awk '!s[$0]++')
    echo "    CVE profile ON: $(echo "$CVE_FIRST" | grep -c .) CVE device(s) not running yet are queued first"
  fi

  if [ "$ALL" = 1 ]; then
    N=$AVAIL
  elif [ -n "$COUNT" ]; then
    [[ "$COUNT" =~ ^[0-9]+$ ]] || die "--count needs a number"
    N=$(( COUNT > AVAIL ? AVAIL : COUNT ))
    [ "$COUNT" -gt "$AVAIL" ] && echo "    (only $AVAIL not running; starting $AVAIL)"
  elif [ -t 0 ]; then
    list_scenarios | sed 's/^/    /'
    echo
    while :; do
      read -r -p "How many more devices do you want to start? [1-$AVAIL, 'all', 0 = none, or a scenario name] (Enter = all): " ans
      ans=${ans:-all}
      case "$ans" in
        all|ALL|a) N=$AVAIL; break ;;
        *) if [[ "$ans" =~ ^[0-9]+$ ]] && [ "$ans" -le "$AVAIL" ]; then N=$ans; break; fi
           if [ -f "$SCEN_DIR/$ans.list" ]; then
             exec "$0" --scenario "$ans" -i "$IFACE" $( [ "${CVE:-0}" = 1 ] && echo --cve ) \
                  $( [ "$WEAK" = 1 ] && echo --allow-weak-creds ) ${SHARD:+--shard "$SHARD"} --delay "$DELAY"
           fi
           echo "    please enter a number from 0 to $AVAIL, 'all', or a scenario name" ;;
      esac
    done
  else
    N=$AVAIL
    echo "    (no terminal for the prompt; starting all $AVAIL. Use --count N to choose.)"
  fi

  [ "$N" -gt 0 ] || { echo "Nothing started. $RUNNING device(s) still running."; exit 0; }
  if [ "$N" -gt "$FIT" ]; then
    warn "$N devices may not fit in free memory (~$FIT). Add VM RAM, or start fewer."
    if [ -t 0 ] && [ -z "$COUNT" ] && [ "$ALL" = 0 ]; then
      read -r -p "Start $N anyway? [y/N]: " yn
      [[ "$yn" =~ ^[Yy] ]] || { echo "Cancelled."; exit 0; }
    fi
  fi
  DEVICES=$(echo "$NOT_RUNNING_LIST" | head -n "$N" | tr '\n' ' ')
  echo "==> starting $N of $AVAIL not-running devices ($([ "$RANDOM_ORDER" = 1 ] && echo random order || echo lab.conf order)); $RUNNING already running"
fi

# ---------------------------------------------------------------- DHCP pool check
# Free addresses = pool size - lab devices running - other hosts that answer ping in the pool.
# (The VM can't reach its own macvlan devices, so lab devices don't answer the sweep.)
ip2int() { local IFS=.; read -r a b c d <<< "$1"; echo $(( (a<<24) + (b<<16) + (c<<8) + d )); }
int2ip() { echo "$(( ($1>>24)&255 )).$(( ($1>>16)&255 )).$(( ($1>>8)&255 )).$(( $1&255 ))"; }
NSTART=$(echo $DEVICES | wc -w)
if [ "$POOL_CHECK" = 1 ] && [ -n "$POOL_START" ] && [ -n "$POOL_END" ] && [ "$NSTART" -gt 0 ]; then
  ps_=$(ip2int "$POOL_START"); pe_=$(ip2int "$POOL_END"); POOL_SIZE=$(( pe_ - ps_ + 1 ))
  LAB_USED=$(docker ps -q --filter label=hnslab=1 | wc -l)
  OTHER_USED=$(for ((x=ps_; x<=pe_; x++)); do int2ip $x; done |
               xargs -P 64 -I{} sh -c 'ping -c1 -W1 {} >/dev/null 2>&1 && echo {}' | wc -l)
  FREE=$(( POOL_SIZE - LAB_USED - OTHER_USED ))
  printf "    DHCP pool         : %s-%s (%d addresses): %d lab devices, ~%d other hosts, ~%d free\n" \
    "$POOL_START" "$POOL_END" "$POOL_SIZE" "$LAB_USED" "$OTHER_USED" "$FREE"
  if [ $(( FREE - NSTART )) -lt "$POOL_RESERVE" ]; then
    warn "starting $NSTART would leave ~$(( FREE - NSTART )) free addresses (reserve: $POOL_RESERVE for real devices)."
    warn "Widen the router's DHCP pool, start fewer, or adjust POOL_* in hnslab.conf. (--no-pool-check skips this)"
    if [ -t 0 ] && [ "$RESTORE" = 0 ]; then
      read -r -p "Start $NSTART anyway? [y/N]: " yn
      [[ "$yn" =~ ^[Yy] ]] || { echo "Cancelled."; exit 0; }
    fi
  fi
fi

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
IDX=0

start_dev() {
  local dev="$1" f="$LAB/$1.startup" name="$1"
  [ -f "$f" ] || { warn "$dev: no $dev.startup"; return 1; }

  local mac
  mac=$(grep -m1 -oiE 'ip link set eth0 address ([0-9a-f]{2}:){5}[0-9a-f]{2}' "$f" | awk '{print tolower($NF)}')
  [ -n "$mac" ] || { warn "$dev: no MAC in startup"; return 1; }
  (( 16#${mac:0:2} & 1 )) && { warn "$dev: $mac is multicast, skipped"; return 1; }

  if docker ps -a --format '{{.Names}}' | grep -qx "$name"; then
    if [ "$(docker inspect -f '{{index .Config.Labels "hnslab"}}' "$name" 2>/dev/null)" != 1 ]; then
      warn "$dev: a non-lab container named '$name' exists; skipped"; return 1
    fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ]; then
      echo "  $dev: already running"; return 0
    fi
    docker rm -f "$name" >/dev/null     # stopped leftover: recreate it
  fi

  # DHCP host-name from the fingerprint -> mDNS label; fallback to device id
  local hn upnp
  hn=$(grep -m1 -oE 'send host-name [\]?"[^"\]+' "$f" | sed -E 's/.*"//')
  [ -n "$hn" ] || hn="$dev"
  upnp=$(grep -m1 -oE 'cd /etc/linuxigd && python3 -m http.server [0-9]+' "$f" | awk '{print $NF}')
  # UPnP description file name differs per device (gatedesc.xml, setup.xml, dmr.xml, ...)
  local xml desc ssdpsrv=""
  xml=$(grep -m1 -oE '> /etc/linuxigd/[A-Za-z0-9_.-]+\.xml' "$f" | sed 's|.*/||')
  [ -n "$xml" ] || xml=gatedesc.xml
  desc="/etc/linuxigd/$xml"

  # Optional discovery directives (comment lines in the .startup file):
  #   # upnp: PORT PATH DESCFILE [SSDP SERVER STRING...]   (overrides linuxigd detection)
  #   # mdns-model: iPhone16,1                             (_device-info._tcp model=)
  #   # mdns-service: _type._tcp PORT [k=v;k=v]            (repeatable DNS-SD service)
  local d_upnp
  d_upnp=$(grep -m1 -E '^# upnp: ' "$f" | sed 's/^# upnp: //')
  if [ -n "$d_upnp" ]; then
    read -r upnp xml desc ssdpsrv <<< "$d_upnp"
  fi
  local -a ann=(python3 /announce.py --name "$hn")
  local model
  model=$(grep -m1 -E '^# mdns-model: ' "$f" | sed 's/^# mdns-model: //')
  [ -n "$model" ] && ann+=(--model "$model")
  local svc
  while IFS= read -r svc; do
    [ -n "$svc" ] && ann+=(--service "$svc")
  done < <(grep -E '^# mdns-service: ' "$f" | sed 's/^# mdns-service: //')
  if [ -n "$upnp" ]; then
    ann+=(--upnp-port "$upnp" --upnp-path "$xml" --desc "$desc")
    [ -n "$ssdpsrv" ] && ann+=(--ssdp-server "$ssdpsrv")
  fi
  printf '%q ' "${ann[@]}" > "$WORK/$dev.ann.sh"

  # startup script copy; strip weak creds unless explicitly allowed
  tr -d '\r' < "$f" > "$WORK/$dev.sh"
  [ "$WEAK" = 1 ] || sed -i -E '/chpasswd/d; /telnetd/d' "$WORK/$dev.sh"

  # CVE profile (banner-only): extra vulnerable-version banner on one port
  local cve_id="" cve_line="" cve_on="${CVE_FOR[$dev]:-${CVE:-0}}"
  if [ "$cve_on" = 1 ]; then
    cve_line=$(grep -vE '^\s*(#|$)' "$CVE_PROFILE" 2>/dev/null | awk -v d="$dev" '$1==d' | head -1)
  fi
  local cve_xml=""
  if [ -n "$cve_line" ]; then
    local c_proto c_port c_banner
    read -r _ c_proto c_port cve_id c_banner <<< "$cve_line"
    if [ "$c_proto" = upnp ]; then
      # UPnP entry: description XML from cve-upnp/<device>/<path>.xml, SERVER header = banner,
      # and announce.py's SSDP points at it (later argparse options win over earlier ones)
      cve_xml=$(ls "$HERE/cve-upnp/$dev/"*.xml 2>/dev/null | head -1)
      if [ -z "$cve_xml" ]; then
        warn "$dev: cve-profile upnp entry but no cve-upnp/$dev/*.xml, CVE banner skipped"; cve_line=""
      else
        printf '\n# CVE profile (banner-only, UPnP): %s\npython3 /cvebanner.py upnp %q %q %q &\n' \
          "$cve_id" "$c_port" "$c_banner" "/cve-upnp/${cve_xml##*/}" >> "$WORK/$dev.sh"
        printf '%q ' --upnp-port "$c_port" --upnp-path "${cve_xml##*/}" \
          --desc "/cve-upnp/${cve_xml##*/}" --ssdp-server "$c_banner" >> "$WORK/$dev.ann.sh"
        upnp=$c_port xml=${cve_xml##*/}
      fi
    else
      printf '\n# CVE profile (banner-only): %s\npython3 /cvebanner.py %q %q %q &\n' \
        "$cve_id" "$c_proto" "$c_port" "$c_banner" >> "$WORK/$dev.sh"
    fi
  fi
  if [ -z "$cve_id" ]; then
    cve_id=$(sed -n '1,4p' "$f" | grep -oE 'CVE-[0-9]{4}-[0-9]+' | head -1)
  fi

  # Fingerprint probes (probes.py): "# probe: KIND k=v;k=v" lines in the .startup file
  local -a prb=()
  local p pports="" cn org cert=""
  if [ "$PROBES" = 1 ]; then
    while IFS= read -r p; do [ -n "$p" ] && prb+=(--probe "$p"); done \
      < <(grep -E '^# probe: ' "$f" | sed 's/^# probe: //' | tr -d '\r')
  fi
  if [ ${#prb[@]} -gt 0 ]; then
    if ! pports=$(python3 "$HERE/probes.py" --ports "${prb[@]}" 2>&1); then
      warn "$dev: bad '# probe:' line, probes skipped: $(echo "$pports" | tail -1)"; prb=()
    fi
  fi
  if [ ${#prb[@]} -gt 0 ]; then
    printf '%q ' python3 /probes.py "${prb[@]}" > "$WORK/$dev.probes.sh"
    # a probe replaces the accept-and-close stub on its port
    for p in $(echo "$pports" | sed -n 's|^tcp/||p'); do
      sed -i -E "/tcpstub\.py/ s/ $p\b//" "$WORK/$dev.sh"
    done
    [ -n "$cve_line" ] && echo "$pports" | grep -qx "tcp/$c_port" \
      && warn "$dev: probe and CVE banner both on $c_port"
    # TLS probes: one self-signed certificate per device, kept across restarts (like real firmware)
    if printf '%s\n' "${prb[@]}" | grep -qE '^tls |(^|;| )tls=1'; then
      cn=$(printf '%s\n' "${prb[@]}" | grep -m1 -oE '(^| |;)cn=[^;]*' | sed 's/.*cn=//; s|/|-|g')
      org=$(printf '%s\n' "${prb[@]}" | grep -m1 -oE '(^| |;)org=[^;]*' | sed 's/.*org=//; s|/|-|g')
      cert="$STATE_DIR/certs/$dev.pem"
      local subj="/CN=${cn:-$hn}${org:+/O=$org}"
      if [ ! -s "$cert" ] || [ "$(cat "$cert.subject" 2>/dev/null)" != "$subj" ]; then
        mkdir -p "$STATE_DIR/certs"; chmod 700 "$STATE_DIR/certs"
        if openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "$subj" \
             -keyout "$WORK/$dev.key" -out "$WORK/$dev.crt" >/dev/null 2>&1; then
          cat "$WORK/$dev.key" "$WORK/$dev.crt" > "$cert"; chmod 600 "$cert"; echo "$subj" > "$cert.subject"
        else
          warn "$dev: openssl failed, TLS probes will be skipped"; cert=""
        fi
      fi
    fi
  fi

  docker run -d --name "$name" --hostname "$dev" --label hnslab=1 --label "hnslab.cve=$cve_id" \
      --label "hnslab.cveprofile=$([ -n "$cve_line" ] && echo 1 || echo 0)" \
      --label "hnslab.probes=$([ ${#prb[@]} -gt 0 ] && echo 1 || echo 0)" \
      --network none --cap-add NET_ADMIN --cap-add NET_RAW \
      "$IMAGE" sleep infinity >/dev/null || { warn "$dev: docker run failed"; return 1; }

  local pid tmp="slv$IDX"
  pid=$(docker inspect -f '{{.State.Pid}}' "$name")
  if ! { ip link add link "$IFACE" name "$tmp" address "$mac" type macvlan mode bridge &&
         ip link set "$tmp" netns "$pid" &&
         nsenter -t "$pid" -n ip link set "$tmp" name eth0 &&
         nsenter -t "$pid" -n ip link set lo up &&
         nsenter -t "$pid" -n ip link set eth0 up; }; then
    warn "$dev: macvlan setup failed"; ip link del "$tmp" 2>/dev/null; docker rm -f "$name" >/dev/null; return 1
  fi

  docker cp "$WORK/$dev.sh"      "$name:/startup.sh"  >/dev/null
  docker cp "$HERE/announce.py"  "$name:/announce.py" >/dev/null
  docker cp "$WORK/$dev.ann.sh"  "$name:/announce.sh" >/dev/null
  [ -n "$cve_line" ] && docker cp "$HERE/cvebanner.py" "$name:/cvebanner.py" >/dev/null
  if [ -n "$cve_xml" ]; then
    docker exec "$name" mkdir -p /cve-upnp && docker cp "$cve_xml" "$name:/cve-upnp/${cve_xml##*/}" >/dev/null
  fi
  if [ ${#prb[@]} -gt 0 ]; then
    docker cp "$HERE/probes.py"        "$name:/probes.py"  >/dev/null
    docker cp "$WORK/$dev.probes.sh"   "$name:/probes.sh"  >/dev/null
    [ -s "$cert" ] && docker cp "$cert" "$name:/probes.pem" >/dev/null
  fi
  docker exec -d "$name" bash -c "bash /startup.sh > /var/log/startup.log 2>&1; \
    [ -f /probes.sh ] && { bash /probes.sh > /var/log/probes.log 2>&1 & }; \
    bash /announce.sh > /var/log/announce.log 2>&1"

  local plist=""
  [ -n "$pports" ] && [ ${#prb[@]} -gt 0 ] && plist=" probes=$(echo $pports | tr ' ' ,)"
  echo "  $dev: mac=$mac host=$hn${model:+ model=$model}${upnp:+ upnp=$upnp/$xml}${plist}${cve_id:+ [$cve_id]}"
}

echo "==> starting devices"
OK=0
for dev in $DEVICES; do
  IDX=$((IDX+1))
  start_dev "$dev" && OK=$((OK+1))
  sleep "$DELAY"     # stagger DHCP so the home router is not flooded
done
NOW=$(docker ps --filter label=hnslab=1 -q | wc -l)
echo "==> $OK device(s) started this run; $NOW of $TOTAL now running. Waiting for DHCP leases from your router"

for i in $(seq 1 30); do
  pending=0
  for c in $(docker ps -q --filter label=hnslab=1); do
    docker exec "$c" sh -c 'ip -4 -o addr show eth0 | grep -q inet' 2>/dev/null || pending=$((pending+1))
  done
  [ "$pending" = 0 ] && break
  echo "    t=$((i*3))s waiting on $pending"
  sleep 3
done

"$HERE/status-real-lan.sh"
echo
echo "Scan from ANOTHER device on the network (phone/Fing, router admin page, nmap -sn <subnet>/24)."
echo "This Linux host cannot reach its own macvlan children directly — that is normal."

# ---------------------------------------------------------------- run history (one JSON line per run)
MODE=$( [ "$RESTORE" = 1 ] && echo restore || { [ -n "$SCENARIO" ] && echo "scenario:$SCENARIO"; } || { [ -n "$ONLY" ] && echo only; } || echo count )
python3 - "$STATE_DIR/history.jsonl" "$MODE" "${CVE:-0}" "$NOW" "$RUN_LOG" $DEVICES <<'PY' || true
import json, sys, time
path, mode, cve, now, log, devs = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5], sys.argv[6:]
with open(path, "a") as fh:
    fh.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "action": "start", "mode": mode,
                         "cve_profile": cve == "1", "started": devs, "running_after": now, "log": log}) + "\n")
PY
echo "Run log: $RUN_LOG   History: $STATE_DIR/history.jsonl"
