#!/usr/bin/env bash
# run-tests.sh — offline checks for the HNS Device Lab (no devices or root needed).
#
#   bash tests/run-tests.sh          # syntax + shellcheck (if installed) + Python unit tests
#
# Install shellcheck once for the lint step:  sudo apt install -y shellcheck
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"; LAB="$(cd "$HERE/.." && pwd)"
FAIL=0
step() { printf "\n==> %s\n" "$*"; }

step "bash syntax (scripts + device startup files)"
n=0; for f in "$HERE"/*.sh "$HERE"/tests/*.sh "$LAB"/*.startup "$LAB"/*.sh; do
  [ -f "$f" ] || continue; n=$((n+1)); bash -n "$f" || { echo "  syntax error: $f"; FAIL=1; }
done; echo "  $n files checked"

step "python syntax"
python3 -m py_compile "$HERE"/*.py "$LAB"/*.py && echo "  ok" || FAIL=1

step "shellcheck (errors only)"
if command -v shellcheck >/dev/null; then
  # -S error: report real bugs, not style. SC1091: sourced files; SC2034: vars used by sourced conf.
  shellcheck -S error -e SC1091,SC2034 "$HERE"/*.sh "$HERE"/tests/*.sh && echo "  ok" || FAIL=1
else
  echo "  skipped (install with: sudo apt install -y shellcheck)"
fi

step "python unit tests"
( cd "$HERE" && python3 -m unittest discover -s tests -p 'test_*.py' 2>&1 | tail -4 ) | tee /tmp/hnslab-unittest.txt
grep -q '^OK' /tmp/hnslab-unittest.txt || FAIL=1
find "$HERE" "$LAB" -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null

step "menu (hnslab-menu.sh with stubbed whiptail/docker)"
bash "$HERE/tests/test_menu.sh" > /tmp/hnslab-menutest.txt 2>&1 || FAIL=1
grep -v -e '^  ok ' -e '^==>' -e '^$' /tmp/hnslab-menutest.txt   # failures + summary only

echo; [ "$FAIL" = 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAIL
