#!/usr/bin/env bash
# hnslab-menu.sh — visual terminal menu for the HNS Device Lab (arrow keys + Enter).
#
#   sudo bash hnslab-menu.sh                     # open the menu
#   bash hnslab-menu.sh --install-launcher       # add "HNS Device Lab" to the app menu (no sudo)
#
# Local only: it runs the existing lab scripts (start/stop/status/self-test) in this VM.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TITLE="HNS Device Lab"
LOG_DIR="${HNSLAB_LOG_DIR:-/var/log/hnslab}"       # overridable for tests/test_menu.sh
STATE_DIR="${HNSLAB_STATE_DIR:-/var/lib/hnslab}"

if [ "${1:-}" = --install-launcher ]; then
  APPS="$HOME/.local/share/applications"; mkdir -p "$APPS"
  cat > "$APPS/hnslab.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=HNS Device Lab
Comment=Start, stop and check the simulated devices
Exec=sudo bash $HERE/hnslab-menu.sh
Icon=network-wired
Terminal=true
Categories=Network;System;
EOF
  chmod +x "$APPS/hnslab.desktop"
  if [ -d "$HOME/Desktop" ]; then
    cp "$APPS/hnslab.desktop" "$HOME/Desktop/"; chmod +x "$HOME/Desktop/hnslab.desktop"
    gio set "$HOME/Desktop/hnslab.desktop" metadata::trusted true 2>/dev/null || true
  fi
  echo "Installed. Open 'HNS Device Lab' from the app menu (Super key, type HNS), or pin it to the dock."
  exit 0
fi

[ "$(id -u)" = 0 ] || exec sudo bash "$0" "$@"
command -v whiptail >/dev/null || { echo "whiptail missing: sudo apt install -y whiptail"; exit 1; }

OUT=$(mktemp); trap 'rm -f "$OUT"' EXIT
size() { H=$(( $(tput lines 2>/dev/null || echo 24) - 4 )); W=$(( $(tput cols 2>/dev/null || echo 80) - 6 ))
         [ "$H" -lt 18 ] && H=18; [ "$W" -lt 70 ] && W=70; [ "$W" -gt 130 ] && W=130; L=$(( H - 8 )); }
running() { docker ps --filter label=hnslab=1 -q | wc -l; }
total()   { ls "$HERE"/../*.startup | grep -vc '/router\.startup$'; }

# run a lab script without prompts (stdin closed), then show its output in a scrollable window
run_show() {
  local title="$1"; shift
  whiptail --title "$TITLE" --infobox "$title ...\n\nThis can take a few minutes (devices start 1 s apart)." 9 64
  "$@" < /dev/null > "$OUT" 2>&1
  sed -i 's/\x1b\[[0-9;]*m//g' "$OUT"
  size; whiptail --title "$title" --scrolltext --textbox "$OUT" "$H" "$W"
}

show_status() {
  bash "$HERE/status-real-lan.sh" > "$OUT" 2>&1
  sed -i 's/\x1b\[[0-9;]*m//g' "$OUT"
  size; whiptail --title "Devices: $(running) of $(total) running" --scrolltext --textbox "$OUT" "$H" "$W"
}

ask_cve() {   # sets CVE_FLAG
  if whiptail --title "CVE profile" --defaultno --yesno \
      "Turn on the CVE profile?\n\nCameras/routers in cve-profile.conf also show a known-vulnerable\nversion banner (banner-only, nothing exploitable). CVE devices start first." 12 72
  then CVE_FLAG=--cve; else CVE_FLAG=--no-cve; fi
}

start_count() {
  local free=$(( $(total) - $(running) ))
  [ "$free" -gt 0 ] || { whiptail --title "$TITLE" --msgbox "All $(total) devices are already running." 8 50; return; }
  local n
  n=$(whiptail --title "Start devices" --inputbox \
      "Running now: $(running) of $(total).\n\nHow many more devices to start? (1-$free)" 12 60 "10" 3>&1 1>&2 2>&3) || return
  [[ "$n" =~ ^[0-9]+$ ]] && [ "$n" -ge 1 ] && [ "$n" -le "$free" ] || { whiptail --msgbox "Please enter a number from 1 to $free." 8 50; return; }
  ask_cve
  run_show "Starting $n device(s)" bash "$HERE/start-real-lan.sh" --count "$n" "$CVE_FLAG"
}

start_scenario() {
  local items=() f n d
  for f in "$HERE"/scenarios/*.list; do
    n=$(basename "$f" .list)
    d="$(grep -vcE '^\s*(#|$)' "$f") devices - $(sed -n 's/^# description: //p' "$f")"
    items+=("$n" "${d:0:90}")
  done
  size
  local s
  s=$(whiptail --title "Start a scenario" --menu "Devices already running are skipped." "$H" "$W" "$L" \
      "${items[@]}" 3>&1 1>&2 2>&3) || return
  run_show "Scenario $s" bash "$HERE/start-real-lan.sh" --scenario "$s"
}

stop_some() {
  local items=() c cve
  for c in $(docker ps --filter label=hnslab=1 --format '{{.Names}}' | sort); do
    cve=$(docker inspect -f '{{index .Config.Labels "hnslab.cve"}}' "$c" 2>/dev/null)
    items+=("$c" "${cve:-}" OFF)
  done
  [ ${#items[@]} -gt 0 ] || { whiptail --title "$TITLE" --msgbox "No devices are running." 8 40; return; }
  size
  local sel
  sel=$(whiptail --title "Stop devices" --separate-output --checklist \
        "Space = select, Enter = stop the selected devices (they keep their IP)." "$H" "$W" "$L" \
        "${items[@]}" 3>&1 1>&2 2>&3) || return
  [ -n "$sel" ] || return
  # shellcheck disable=SC2086
  run_show "Stopping $(echo "$sel" | wc -l) device(s)" bash "$HERE/stop-real-lan.sh" $sel
}

stop_all() {
  [ "$(running)" -gt 0 ] || { whiptail --title "$TITLE" --msgbox "No devices are running." 8 40; return; }
  whiptail --title "Stop all" --defaultno --yesno "Stop all $(running) running devices?" 8 50 || return
  local rel=""
  whiptail --title "Stop all" --defaultno --yesno \
    "Also hand their IP addresses back to the router?\n\n(No = they get the same IPs next time)" 10 60 && rel=--release
  run_show "Stopping all devices" bash "$HERE/stop-real-lan.sh" $rel
}

show_logs() {
  local f
  f=$(whiptail --title "Logs" --menu "Which log?" 14 70 4 \
      "start"    "Last start run" \
      "watchdog" "Watchdog (self-repair) log" \
      "history"  "Start/stop history (last 30)" 3>&1 1>&2 2>&3) || return
  case "$f" in
    start)    cp "$(ls -t "$LOG_DIR"/start-*.log 2>/dev/null | head -1)" "$OUT" 2>/dev/null || echo "no start log yet" > "$OUT" ;;
    watchdog) tail -200 "$LOG_DIR/watchdog.log" > "$OUT" 2>/dev/null || echo "no watchdog log yet" > "$OUT" ;;
    history)  tail -30 "$STATE_DIR/history.jsonl" 2>/dev/null | python3 -c '
import json,sys
for l in sys.stdin:
    try: d=json.loads(l)
    except ValueError: continue
    n=d.get("started") or d.get("stopped") or []
    mode=d.get("mode") or ("released IPs" if d.get("released") else "")
    print("%s  %-5s %-28s %3d devices  -> %d running" % (d.get("time","?"), d.get("action","?"), mode, len(n), d.get("running_after",0)))' > "$OUT" 2>/dev/null
              [ -s "$OUT" ] || echo "no history yet" > "$OUT" ;;
  esac
  sed -i 's/\x1b\[[0-9;]*m//g' "$OUT"
  size; whiptail --title "Log: $f" --scrolltext --textbox "$OUT" "$H" "$W"
}

while :; do
  size
  choice=$(whiptail --title "$TITLE" --cancel-button "Exit" --menu \
    "Devices running: $(running) of $(total)        (arrow keys + Enter)" 20 72 9 \
    "1" "Show devices (name, MAC, IP, CVE)" \
    "2" "Start more devices (choose how many)" \
    "3" "Start a scenario (preset device set)" \
    "4" "Stop selected devices" \
    "5" "Stop all devices" \
    "6" "Self-test all running devices" \
    "7" "Export inventory (ground truth, for scanner tests)" \
    "8" "Logs and history" 3>&1 1>&2 2>&3) || break
  case "$choice" in
    1) show_status ;;
    2) start_count ;;
    3) start_scenario ;;
    4) stop_some ;;
    5) stop_all ;;
    6) [ "$(running)" -gt 0 ] && run_show "Self-test" bash "$HERE/selftest-real-lan.sh" \
         || whiptail --title "$TITLE" --msgbox "No devices are running." 8 40 ;;
    7) run_show "Export inventory" bash "$HERE/export-inventory.sh" -o "$HERE/../results" ;;
    8) show_logs ;;
  esac
done
clear
