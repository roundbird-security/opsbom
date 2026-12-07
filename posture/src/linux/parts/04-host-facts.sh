# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- host facts
IS_ROOT=0; [ "$(id -u)" = 0 ] && IS_ROOT=1
HAS_SYSTEMD=0; [ -d /run/systemd/system ] && HAS_SYSTEMD=1
OS_ID=unknown; OS_VERSION=unknown; OS_NAME=unknown; OS_LIKE=""
if [ -r /etc/os-release ]; then
  # KEY=value lines are parsed, not sourced: the file is never executed
  osr() { awk -v k="$1" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2); sub(/[ \t\r]+$/, "", v)
      if (v ~ /^".*"$/ || v ~ /^\047.*\047$/) v = substr(v, 2, length(v) - 2); gsub(/\\(["$`\\])/, "", v); print v; exit }' /etc/os-release 2>/dev/null; }
  OS_ID="$(osr ID)"; OS_ID="${OS_ID:-unknown}"
  OS_VERSION="$(osr VERSION_ID)"; OS_VERSION="${OS_VERSION:-unknown}"
  OS_NAME="$(osr PRETTY_NAME)"; [ -n "$OS_NAME" ] || OS_NAME="$(osr NAME)"; OS_NAME="${OS_NAME:-unknown}"
  OS_LIKE="$(osr ID_LIKE)"
fi
# OS_FAMILY selects the PAM file names and the package tools: debian, rhel or other
case " $OS_ID $OS_LIKE " in
  *" debian "*|*" ubuntu "*) OS_FAMILY=debian ;;
  *" rhel "*|*" fedora "*|*" centos "*|*" amzn "*) OS_FAMILY=rhel ;;
  *) OS_FAMILY=other ;;
esac
# first id of regular accounts: UID_MIN in /etc/login.defs, default 1000
UID_MIN=1000
if [ -r /etc/login.defs ]; then
  _u="$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs | tail -n1)"
  case "$_u" in ''|*[!0-9]*) ;; *) UID_MIN="$_u" ;; esac
fi

# detect_platform - where the host runs: container, ec2, vm, physical or unknown, from container marker
# files and /proc/1/cgroup, DMI vendor data, the Xen hypervisor UUID and the CPU hypervisor flag
detect_platform() {
  if [ -f /.dockerenv ] || [ -f /run/.containerenv ] || grep -qaE '(docker|containerd|kubepods|lxc)' /proc/1/cgroup 2>/dev/null; then
    echo container; return
  fi
  local v; v="$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)$(cat /sys/class/dmi/id/board_asset_tag 2>/dev/null)"
  case "$v" in *Amazon*|*i-[0-9a-f]*) echo ec2; return ;; esac
  case "$(cat /sys/hypervisor/uuid 2>/dev/null)" in ec2*) echo ec2; return ;; esac
  if grep -q '^flags.* hypervisor' /proc/cpuinfo 2>/dev/null; then echo vm; return; fi
  [ -r /sys/class/dmi/id/sys_vendor ] && { echo physical; return; }
  echo unknown
}

