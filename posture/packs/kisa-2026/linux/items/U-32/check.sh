# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-32: home directory of each login account in /etc/passwd
c_U-32() {
  need_file /etc/passwd || return
  local bad="" n uid g h s
  while IFS=: read -r n uid g h s; do
    is_login_shell "$s" || continue
    [ -d "$h" ] || bad="$bad $n($h)"
  done < <(passwd_rows)
  [ -n "$bad" ] && { ev "login accounts without a home directory:$bad"; res FAIL "Login accounts point to a missing home directory"; return; }
  res PASS "Every login account has an existing home directory"
}

