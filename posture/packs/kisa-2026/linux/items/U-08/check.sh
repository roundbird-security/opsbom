# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-08: name, GID and members of administrator groups in /etc/group
c_U-08() {
  local g line
  for g in root sudo wheel admin adm docker lxd; do
    line="$(awk -F: -v g="$g" '$1==g {print $1":"$3":"$4}' /etc/group)"   # name:gid:members (no password field)
    [ -n "$line" ] && ev "group $line"
  done
  res MANUAL "Review administrator group members"
}

