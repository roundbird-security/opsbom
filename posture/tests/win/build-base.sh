#!/usr/bin/env bash
# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Build one Windows base image for the posture VM tests, unattended, from Microsoft evaluation media.
#
# Usage: bash tests/win/build-base.sh BASE [--force|--finish]
#   BASE: ws2019 ws2022 ws2025 win10 win11   (--force rebuilds an existing base; --finish completes a build
#   whose installer VM already shut down but whose build script was interrupted)
# Result in $POSTURE_VM_ROOT/base: BASE.qcow2 (read-only backing file), BASE.nvram (UEFI vars template),
# BASE.ready (removed when the verification boot over SSH fails). A rebuild works on hidden temporary
# files and renames them into place at the end, so VMs already running on the old image are not disturbed.
# Passwords of the test accounts are generated into $POSTURE_VM_ROOT/secrets/BASE.pw (mode 600); logins use the key in $POSTURE_VM_ROOT/keys.
# ISOs are read from $POSTURE_ISO_DIR (required; Microsoft evaluation media, downloaded by the tester):
#   ws2019.iso ws2022.iso ws2025.iso win10.iso win11.iso, and ws2022-lof.iso (Korean language pack).
# The image stays near the OS defaults: see unattend/posture-setup.ps1 for the few changes it makes.
# Needs what tests/win/vm.sh needs, plus genisoimage. Exit: 0 ready (or already built), 1 installation timed out,
# verification failed, or POSTURE_VM_ROOT or POSTURE_ISO_DIR not set, 2 usage error or missing input, 3 not enough
# space, or a VM or disk could not be created.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=vm.sh
. "$HERE/vm.sh"
BASE="${1:-}"; FORCE="${2:-}"
ISO_DIR="${POSTURE_ISO_DIR:?set POSTURE_ISO_DIR to the directory that holds the installation ISO files}"

case "$BASE" in
  ws2019) INDEX=2; ROLE=server; LANG_=en; EXTRA="" ;;
  ws2022) INDEX=2; ROLE=server; LANG_=ko-KR; EXTRA="$ISO_DIR/ws2022-lof.iso" ;;
  ws2025) INDEX=2; ROLE=server; LANG_=en; EXTRA="" ;;
  win10)  INDEX=1; ROLE=client; LANG_=en; EXTRA="" ;;
  win11)  INDEX=1; ROLE=client; LANG_=ko-KR; EXTRA="" ;;
  *) echo "usage: $0 ws2019|ws2022|ws2025|win10|win11 [--force|--finish]" >&2; exit 2 ;;
esac
ISO="$ISO_DIR/$BASE.iso"
B="$VM_ROOT/base/$BASE"
N="$VM_ROOT/base/.$BASE.new"   # built here, renamed over $B at the end (VMs of the old base keep running)
NAME="posture-build-$BASE"
[ -f "$ISO" ] || { echo "missing $ISO" >&2; exit 2; }
[ -z "$EXTRA" ] || [ -f "$EXTRA" ] || { echo "missing $EXTRA" >&2; exit 2; }
[ -f "$VM_ROOT/keys/id_ed25519.pub" ] || { echo "missing key pair in $VM_ROOT/keys" >&2; exit 2; }
if _vm_virsh domstate "$NAME" >/dev/null 2>&1; then echo "$NAME is running; destroy it first" >&2; exit 2; fi
SEEDISO="$VM_ROOT/base/seed-$BASE.iso"
# --finish skips the installation and goes on with the rename and the verification boot
if [ "$FORCE" = --finish ]; then
  [ -f "$N.qcow2" ] && [ -f "$N.nvram" ] || { echo "no interrupted build of $BASE" >&2; exit 2; }
else
if [ -f "$B.ready" ] && [ "$FORCE" != --force ]; then echo "$BASE exists (use --force to rebuild)"; exit 0; fi
vm_free_ok || exit 3

rm -f "$N.qcow2" "$N.nvram"
mkdir -p "$VM_ROOT/base" "$VM_ROOT/secrets"
# pw - random password of a test account; the fixed parts add the character classes Windows requires
pw() { printf 'Pt-%s-9x' "$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 18)"; }
ADMINPW=$(pw); POSTUREPW=$(pw); TESTERPW=$(pw)
umask 077
printf 'Administrator=%s\nposture=%s\ntester=%s\n' "$ADMINPW" "$POSTUREPW" "$TESTERPW" > "$VM_ROOT/secrets/$BASE.pw"
SEED="$VM_ROOT/secrets/seed-$BASE"; rm -rf "$SEED"; mkdir -p "$SEED"
sed -e "s|@IMAGE_INDEX@|$INDEX|" -e "s|@COMPUTERNAME@|PT-${BASE^^}|" -e "s|@SETUP_LANG@|en-US|g" \
    -e "s|@ADMINPW@|$ADMINPW|" -e "s|@POSTUREPW@|$POSTUREPW|g" "$HERE/unattend/autounattend.xml.in" > "$SEED/autounattend.xml"
cp "$HERE/unattend/posture-setup.ps1" "$VM_ROOT/keys/id_ed25519.pub" "$SEED/"
printf 'role=%s\nlang=%s\ntester_password=%s\n' "$ROLE" "$LANG_" "$TESTERPW" > "$SEED/posture-config.txt"
genisoimage -quiet -J -r -V POSTURE_SEED -o "$SEEDISO" "$SEED" || exit 3
rm -rf "$SEED"
umask 022
qemu-img create -q -f qcow2 "$N.qcow2" 64G || exit 3
cp "$VM_OVMF_VARS" "$N.nvram"
MEM=4096; TPM=0; [ "$BASE" = win11 ] && { MEM=6144; TPM=1; }
# shellcheck disable=SC2086
_vm_xml "$NAME" "$N.qcow2" "$N.nvram" "$MEM" 4 "$TPM" "$ISO" "$SEEDISO" $EXTRA > "$VM_ROOT/base/$BASE.build.xml"
_vm_virsh create "$VM_ROOT/base/$BASE.build.xml" >/dev/null || exit 3
echo "[$BASE] installing (started $(date +%H:%M:%S))"
# The DVD boot loader waits for a key press ("Press any key to boot from CD or DVD"). Keep the window
# short: later key presses reach Windows 11 Setup, where Enter hits "Cancel".
for _ in $(seq 1 20); do _vm_virsh send-key "$NAME" KEY_ENTER >/dev/null 2>&1; sleep 1; done
# Setup ends with posture-setup.ps1 shutting the machine down; the transient domain then disappears.
END=$(( $(date +%s) + ${POSTURE_BUILD_TIMEOUT:-10800} ))
while _vm_virsh domstate "$NAME" >/dev/null 2>&1; do
  if [ "$(date +%s)" -gt "$END" ]; then
    echo "[$BASE] timed out; $NAME left running for inspection (virsh -c $VM_URI screenshot $NAME)" >&2
    exit 1
  fi
  sleep 30
done
fi
rm -f "$SEEDISO" "$VM_ROOT/base/$BASE.build.xml"
chmod 444 "$N.qcow2"; chmod 644 "$N.nvram"
mv -f "$N.nvram" "$B.nvram" && mv -f "$N.qcow2" "$B.qcow2" || exit 3
echo "[$BASE] installed (finished $(date +%H:%M:%S)); verification boot"
touch "$B.ready"
VM=$(vm_up "$BASE") || { rm -f "$B.ready"; echo "[$BASE] verification boot failed" >&2; exit 1; }
if vm_ssh "$VM" admin 'if exist C:\posture-setup.done (exit 0) else (exit 1)' && vm_ssh "$VM" user 'whoami' >/dev/null; then
  vm_down "$VM"; echo "[$BASE] ready"
else
  vm_ssh "$VM" admin 'type C:\posture-setup.log' 2>/dev/null | tail -30 >&2
  vm_down "$VM"; rm -f "$B.ready"; echo "[$BASE] setup incomplete" >&2; exit 1
fi
