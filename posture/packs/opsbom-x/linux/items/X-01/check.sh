# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# X-01: members of the docker, podman, lxd, incus and libvirt groups in /etc/group
c_X-01() {
  need_file /etc/group || return
  local g line members=""
  for g in docker podman lxd incus libvirt; do
    line="$(awk -F: -v g="$g" '$1==g {print $1":"$3":"$4}' /etc/group)"   # name:gid:members, members last
    [ -n "$line" ] || continue
    ev "group $line"; [ -n "${line##*:}" ] && members="$members ${line##*:}"
  done
  [ -z "$members" ] && { res PASS "No members in container or VM runtime groups"; return; }
  res MANUAL "Runtime group members have root-equivalent rights: $(echo "$members" | tr ', ' '\n\n' | sed '/^$/d' | sort -u | tr '\n' ' ' | sed 's/ $//')"
}

