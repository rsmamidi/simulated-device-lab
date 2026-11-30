#!/usr/bin/env bash
# test_menu.sh — offline test of hnslab-menu.sh (no root, devices, terminal or whiptail needed).
#
#   bash tests/test_menu.sh
#
# Runs the menu against stubs: whiptail answers from a scripted list, docker reports a fake
# set of running devices, and the lab scripts only record how they were called.
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
FAILS=0; N=0

mkdir -p "$T/bin" "$T/lab/real-lan/scenarios" "$T/log" "$T/state"
cp "$HERE/hnslab-menu.sh" "$T/lab/real-lan/"
cp "$HERE"/scenarios/*.list "$T/lab/real-lan/scenarios/"
touch "$T/lab/a.startup" "$T/lab/b.startup" "$T/lab/c.startup" "$T/lab/router.startup"   # 3 devices
for s in start-real-lan stop-real-lan status-real-lan selftest-real-lan export-inventory; do
  printf '#!/usr/bin/env bash\necho "%s.sh $*" >> "$CALLS"\nprintf "\\033[1mOUTPUT-%s\\033[0m\\n"\n' "$s" "$s" \
    > "$T/lab/real-lan/$s.sh"
done

cat > "$T/bin/whiptail" <<'EOF'
#!/usr/bin/env bash
# answers: one per line; "yes"/"no" for --yesno, "ESC" = cancel, "a|b" = checklist selection
echo "$*" >> "$T/whiptail.log"
case " $* " in
  *" --textbox "*) args=("$@"); cat "${args[${#args[@]}-3]}" >> "$T/textbox"; exit 0 ;;
  *" --infobox "*|*" --msgbox "*) [[ " $* " == *" --msgbox "* ]] && echo "MSGBOX $*" >> "$T/textbox"; exit 0 ;;
esac
n=$(( $(cat "$T/ptr") + 1 )); echo "$n" > "$T/ptr"
a=$(sed -n "${n}p" "$T/answers")
[ -n "$a" ] || exit 1                      # out of answers = Esc (ends the main loop)
case "$a" in
  yes) exit 0 ;; no|ESC) exit 1 ;;
  *) printf '%s' "$a" | tr '|' '\n' >&2; exit 0 ;;
esac
EOF
cat > "$T/bin/docker" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  ps)      for d in $RUNNING; do [[ "$*" == *--format* ]] && echo "$d" || echo "id-$d"; done ;;
  inspect) [ "${*: -1}" = a ] && echo "CVE-2017-0001" ;;
esac
exit 0
EOF
printf '#!/bin/sh\n[ "$1" = -u ] && echo 0 && exit 0\nexec /usr/bin/id "$@"\n' > "$T/bin/id"
printf '#!/bin/sh\nexit 1\n' > "$T/bin/tput"
printf '#!/bin/sh\nexit 0\n' > "$T/bin/clear"
chmod +x "$T"/bin/* "$T"/lab/real-lan/*.sh

# run_menu "running devices" answer...
run_menu() {
  export RUNNING="$1"; shift
  printf '%s\n' "$@" > "$T/answers"; echo 0 > "$T/ptr"
  : > "$T/calls"; : > "$T/textbox"; : > "$T/whiptail.log"
  T="$T" CALLS="$T/calls" HNSLAB_LOG_DIR="$T/log" HNSLAB_STATE_DIR="$T/state" PATH="$T/bin:$PATH" \
    timeout 20 bash "$T/lab/real-lan/hnslab-menu.sh" < /dev/null > /dev/null 2>&1
  RC=$?
}
check() {   # check "description" test-command...
  N=$((N+1))
  if "${@:2}"; then echo "  ok   $1"; else echo "  FAIL $1"; FAILS=$((FAILS+1))
    sed 's/^/         calls: /' "$T/calls"; sed 's/^/         shown: /' "$T/textbox" | head -5; fi
}
called()    { grep -qxF -- "$1" "$T/calls"; }
no_calls()  { [ ! -s "$T/calls" ]; }
shown()     { grep -qF -- "$1" "$T/textbox"; }

echo "==> hnslab-menu.sh"
run_menu "" ;                               check "Esc on main menu exits cleanly"        [ "$RC" = 0 ]
run_menu "a" 1;                             check "1 shows status output"                  shown OUTPUT-status-real-lan
                                            check "  ... with colour codes stripped"       bash -c "! grep -q $'\e' '$T/textbox'"
grep -q "Devices: 1 of 3 running" "$T/whiptail.log"; check "  ... title counts running/total"   [ $? = 0 ]
run_menu "a" 2 2 no;                        check "2 starts N devices, CVE off"           called "start-real-lan.sh --count 2 --no-cve"
run_menu "" 2 1 yes;                        check "2 with CVE profile on"                 called "start-real-lan.sh --count 1 --cve"
run_menu "a" 2 9;                           check "2 rejects a count above free"           no_calls
run_menu "a" 2 abc;                         check "2 rejects a non-number"                 no_calls
run_menu "a b c" 2;                         check "2 when all running: no start"           no_calls
run_menu "" 3 smart-home-20;                check "3 starts the chosen scenario"           called "start-real-lan.sh --scenario smart-home-20"
run_menu "" 3 ESC;                          check "3 cancel: no start"                     no_calls
run_menu "a b" 4 "a|b";                     check "4 stops the selected devices"           called "stop-real-lan.sh a b"
run_menu "a b" 4 "";                        check "4 with nothing selected: no stop"      no_calls
run_menu "" 4;                              check "4 with no devices: no stop"            no_calls
run_menu "a" 5 yes no;                      check "5 stop all, keep leases"                called "stop-real-lan.sh "
run_menu "a" 5 yes yes;                     check "5 stop all + release"                   called "stop-real-lan.sh --release"
run_menu "a" 5 no;                          check "5 cancel: no stop"                      no_calls
run_menu "a" 6;                             check "6 runs the self-test"                   called "selftest-real-lan.sh "
run_menu "" 6;                              check "6 with no devices: no self-test"       no_calls
run_menu "a" 7;                             check "7 exports the inventory"                grep -q "^export-inventory.sh -o .*/results$" "$T/calls"

run_menu "a" 8 start;                       check "8 start log: none yet"                  shown "no start log yet"
echo old > "$T/log/start-1.log"; sleep 1; printf '\033[32mnewest run\033[0m\n' > "$T/log/start-2.log"
run_menu "a" 8 start;                       check "8 start log: newest file shown"         shown "newest run"
run_menu "a" 8 watchdog;                    check "8 watchdog log: none yet"               shown "no watchdog log yet"
if command -v python3 >/dev/null; then
  { echo '{"time":"T1","action":"start","mode":"count","started":["a","b"],"running_after":2}'
    echo 'not json'
    echo '{"time":"T2","action":"stop","released":true,"stopped":["a"],"running_after":1}'; } > "$T/state/history.jsonl"
  run_menu "a" 8 history
  check "8 history: start line"             shown "T1  start count"
  check "8 history: bad line skipped, stop shows release" shown "T2  stop  released IPs"
else
  echo "  skip history (no python3)"
fi

echo; echo "$((N-FAILS)) of $N menu checks passed"
[ "$FAILS" = 0 ]
