#!/usr/bin/env bash
# harden-vm.sh — basic hardening of the lab VM's SSH (run inside the VM).
#
#   sudo bash harden-vm.sh          # SSH: keys only, no passwords, no root login
#   sudo bash harden-vm.sh --undo   # back to the Ubuntu defaults
#
# Refuses to switch to key-only unless the calling user already has a key in
# ~/.ssh/authorized_keys, so you can't lock yourself out. The VM console (VirtualBox
# window) still accepts your password either way.
# Not done here (your choice): change the VM password with `passwd`.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root: sudo bash $0"; exit 1; }
CONF=/etc/ssh/sshd_config.d/10-hnslab-keyonly.conf
USER_NAME="${SUDO_USER:-root}"
HOME_DIR=$(getent passwd "$USER_NAME" | cut -d: -f6)

if [ "${1:-}" = --undo ]; then
  rm -f "$CONF"
  sshd -t && systemctl reload ssh
  echo "removed $CONF; SSH password login allowed again"; exit 0
fi

KEYS="$HOME_DIR/.ssh/authorized_keys"
if ! grep -qE '^(ssh-|ecdsa-|sk-)' "$KEYS" 2>/dev/null; then
  echo "No SSH key in $KEYS for $USER_NAME. Add one first, e.g. from Windows:"
  echo "  type \$env:USERPROFILE\\.ssh\\id_ed25519.pub | ssh $USER_NAME@<vm-ip> \"cat >> ~/.ssh/authorized_keys\""
  exit 1
fi

cat > "$CONF" <<'EOF'
# HNS Device Lab: SSH keys only (installed by harden-vm.sh; remove with harden-vm.sh --undo)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
EOF
sshd -t
systemctl reload ssh
echo "SSH is now key-only for all users ($(grep -cE '^(ssh-|ecdsa-|sk-)' "$KEYS") key(s) installed for $USER_NAME)."
sshd -T 2>/dev/null | grep -E '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin) '
