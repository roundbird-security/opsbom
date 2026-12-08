# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-09: groups in /etc/group without members that are no account's primary group (/etc/passwd); GID_MIN
c_U-09() {
  need_file /etc/passwd && need_file /etc/group || return
  local gid_min; gid_min="$(login_defs GID_MIN || echo 1000)"
  local unused; unused="$(awk -F: -v m="$gid_min" 'NR==FNR {prim[$4]=1; next} $3>=m && $3!=65534 && $4=="" && !($3 in prim) {print $1"("$3")"}' /etc/passwd /etc/group)"
  if [ -z "$unused" ]; then res PASS "Every regular group has members or is a primary group"; return; fi
  ev "groups without members and not used as a primary group: $(echo $unused)"
  res MANUAL "Review groups without members"
}

