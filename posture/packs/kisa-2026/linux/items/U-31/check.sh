# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-31: owner and mode of the home directories of root and regular login accounts
c_U-31() {
  need_file /etc/passwd || return
  local bad="" n uid g h s
  while IFS=: read -r n uid g h s; do
    { [ "$uid" -ge "$UID_MIN" ] && [ "$uid" != 65534 ]; } || [ "$n" = root ] || continue
    is_login_shell "$s" || continue
    [ -d "$h" ] || continue
    ev "$(meta "$h")"
    [ "$(owner_of "$h")" = "$n" ] || bad="$bad $n:$h(owner)"
    other_writable "$h" && bad="$bad $n:$h(writable by others)"
  done < <(passwd_rows)
  [ -n "$bad" ] && { res FAIL "Home directory issues:$bad"; return; }
  res PASS "Home directories are owned by their account and not writable by others"
}

