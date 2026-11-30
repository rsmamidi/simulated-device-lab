#!/usr/bin/env bash
# setup-vm.sh — one-command setup of a new Ubuntu VM for the HNS Device Lab.
#
#   sudo bash setup-vm.sh                     # everything below
#   sudo bash setup-vm.sh --watchdog          # also install the 10-minute self-repair timer
#   sudo bash setup-vm.sh --harden            # also make SSH key-only (needs a key installed)
#
# Safe to run again: finished steps are skipped. Do the Windows-side steps first (GUIDE.md
# Parts 2-4.2: bridge driver, RSC off, bridged NIC "Allow All", shared folder "hnslab").
# On a brand-new VM, copy this one file in (e.g. scp it from Windows), or insert the Guest
# Additions CD first so the shared folder works.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0"; exit 1; }
WATCHDOG=0; HARDEN=0
for a in "$@"; do case "$a" in --watchdog) WATCHDOG=1 ;; --harden) HARDEN=1 ;; esac; done
USER_NAME="${SUDO_USER:-root}"
HOME_DIR=$(getent passwd "$USER_NAME" | cut -d: -f6)
SHARE=/mnt/hnslab
ok()   { printf "  [ok]   %s\n" "$*"; }
did()  { printf "  [done] %s\n" "$*"; }
todo() { printf "  [TODO] %s\n" "$*"; TODOS=$((TODOS+1)); }
TODOS=0
export DEBIAN_FRONTEND=noninteractive

echo "==> 1. packages (docker, ssh, build tools for Guest Additions)"
need=""
for p in docker.io openssh-server build-essential "linux-headers-$(uname -r)" python3 iputils-ping; do
  dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"
done
if [ -n "$need" ]; then
  apt-get update -qq && apt-get install -y -qq $need >/dev/null && did "installed:$need" || todo "apt install failed:$need"
else ok "all packages present"; fi
systemctl enable --now docker ssh >/dev/null 2>&1 && ok "docker + ssh enabled"

echo "==> 2. VirtualBox Guest Additions (shared folder, clipboard)"
if ls -d /opt/VBoxGuestAdditions-* >/dev/null 2>&1; then
  ok "official Guest Additions installed ($(ls -d /opt/VBoxGuestAdditions-* | head -1 | sed 's|.*-||'))"
else
  dpkg -s virtualbox-guest-utils >/dev/null 2>&1 && apt-get remove -y -qq virtualbox-guest-utils virtualbox-guest-x11 >/dev/null 2>&1 \
    && did "removed Ubuntu's virtualbox-guest-* packages (they conflict)"
  ISO=$(ls -d /run/media/*/VBox_GAs_* /media/*/VBox_GAs_* /media/cdrom* 2>/dev/null | head -1)
  if [ -n "$ISO" ] && [ -f "$ISO/VBoxLinuxAdditions.run" ]; then
    sh "$ISO/VBoxLinuxAdditions.run" --nox11 -- --force >/tmp/vboxadd-install.log 2>&1
    did "Guest Additions installed from $ISO (reboot needed; log /tmp/vboxadd-install.log)"
    REBOOT=1
  else
    todo "VirtualBox window -> Devices -> Insert Guest Additions CD image, then run this script again"
  fi
fi

echo "==> 3. user groups"
for g in docker vboxsf; do
  getent group "$g" >/dev/null || continue
  id -nG "$USER_NAME" | grep -qw "$g" && ok "$USER_NAME in $g" || { usermod -aG "$g" "$USER_NAME"; did "added $USER_NAME to $g (log out/in to apply)"; }
done

echo "==> 3b. kernel limits for 150 containers"
# Default inotify limit (128 instances per user) is below one-per-container: containerd then
# logs "failed to create inotify fd: too many open files" and loses OOM events for the rest.
SYSCTL_F=/etc/sysctl.d/90-hnslab.conf
if [ "$(sysctl -n fs.inotify.max_user_instances)" -ge 1024 ] 2>/dev/null; then
  ok "inotify limits raised"
else
  printf 'fs.inotify.max_user_instances = 1024\nfs.inotify.max_user_watches = 524288\n' > "$SYSCTL_F"
  sysctl -q -p "$SYSCTL_F" && did "inotify limits raised ($SYSCTL_F)"
fi

echo "==> 4. shared folder $SHARE"
if mountpoint -q "$SHARE" && [ -f "$SHARE/real-lan/start-real-lan.sh" ]; then
  ok "mounted"
else
  mkdir -p "$SHARE"; mount -t vboxsf hnslab "$SHARE" 2>/dev/null
  if [ -f "$SHARE/real-lan/start-real-lan.sh" ]; then did "mounted $SHARE"
  else todo "shared folder 'hnslab' not available (Windows: VBoxManage sharedfolder add ..., GUIDE.md 4.2)"; fi
fi
if [ -d "$HOME_DIR" ]; then
  [ -e "$HOME_DIR/hnslab" ] || { ln -s "$SHARE" "$HOME_DIR/hnslab"; chown -h "$USER_NAME:" "$HOME_DIR/hnslab"; did "~/hnslab -> $SHARE"; }
  B="$HOME_DIR/.config/gtk-3.0/bookmarks"
  if [ -d "$(dirname "$B")" ] && ! grep -q "^file://$SHARE" "$B" 2>/dev/null; then
    echo "file://$SHARE HNS Device Lab" >> "$B"; chown "$USER_NAME:" "$B"; did "Files sidebar bookmark 'HNS Device Lab'"
  fi
fi

LABDIR="$SHARE/real-lan"; [ -f "$(dirname "$0")/start-real-lan.sh" ] && LABDIR="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$LABDIR/start-real-lan.sh" ]; then
  echo "==> 5. device image"
  if docker image inspect hnslab/device:slim >/dev/null 2>&1; then ok "hnslab/device:slim present"
  else bash "$LABDIR/build-image.sh" >/tmp/hnslab-build.log 2>&1 && did "built hnslab/device:slim" || todo "image build failed (see /tmp/hnslab-build.log)"; fi

  echo "==> 6. services"
  if systemctl is-enabled hnslab-restore.service >/dev/null 2>&1 && { [ "$WATCHDOG" = 0 ] || systemctl is-enabled hnslab-watchdog.timer >/dev/null 2>&1; }; then
    ok "boot restore$([ "$WATCHDOG" = 1 ] && echo " + watchdog") installed"
  else
    bash "$LABDIR/install-service.sh" $([ "$WATCHDOG" = 1 ] && echo --watchdog) >/dev/null && did "installed boot restore$([ "$WATCHDOG" = 1 ] && echo " + watchdog timer")"
  fi

  if [ "$HARDEN" = 1 ]; then
    echo "==> 7. SSH key-only"
    if [ -f /etc/ssh/sshd_config.d/10-hnslab-keyonly.conf ]; then ok "already key-only"
    else bash "$LABDIR/harden-vm.sh" >/dev/null 2>&1 && did "SSH is key-only" || todo "no SSH key for $USER_NAME yet (see GUIDE.md 4.6), then: sudo bash harden-vm.sh"; fi
  fi
else
  todo "lab scripts not found (steps 5-7 skipped). Fix the shared folder, then run again"
fi

echo "==> checks"
NIC=$(ip route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
IP4=$(ip -4 -o addr show "$NIC" 2>/dev/null | awk '{print $4}' | head -1)
case "$IP4" in
  10.0.2.*) todo "VM has a NAT address ($IP4): set the VirtualBox adapter to Bridged (GUIDE.md 4.2)" ;;
  "")       todo "no IPv4 address on $NIC" ;;
  *)        ok "network: $NIC $IP4" ;;
esac
[ -d "/sys/class/net/$NIC/wireless" ] && todo "$NIC is Wi-Fi: devices won't appear; use wired Ethernet"
LONG=$(ethtool -S "$NIC" 2>/dev/null | awk '/rx_long_length_errors/{print $2}')
[ -n "$LONG" ] && [ "$LONG" -gt 1000 ] && todo "many oversized frames dropped ($LONG): on Windows run Disable-NetAdapterRsc -Name Ethernet"

echo
if [ "${REBOOT:-0}" = 1 ]; then echo "Reboot now (sudo reboot), then run this script once more."
elif [ "$TODOS" -gt 0 ]; then echo "$TODOS item(s) need your attention (see [TODO] above)."
else echo "VM ready. Start devices:  cd $LABDIR && sudo bash start-real-lan.sh"; fi
