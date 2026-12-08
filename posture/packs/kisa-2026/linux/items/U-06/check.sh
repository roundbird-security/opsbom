# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-06: pam_wheel in /etc/pam.d/su (pam_lines); mode and group of the su binary; regular login accounts in /etc/passwd
c_U-06() {
  local su; su="$(command -v su || echo /bin/su)"
  ev "$(meta "$su")"
  local users; users="$(passwd_rows | while IFS=: read -r n uid g h s; do [ "$uid" -ge "$UID_MIN" ] && [ "$uid" != 65534 ] && is_login_shell "$s" && echo "$n"; done)"
  if pam_lines /etc/pam.d/su | cut -f2- | grep -Eq '^auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so'; then
    ev "pam.d/su: $(pam_lines /etc/pam.d/su | cut -f2- | grep pam_wheel | head -n1)"
    res PASS "su is limited to a group by pam_wheel"; return
  fi
  local m; m="$(mode_of "$su")"
  if [ -n "$m" ] && [ $(( 8#$m & 8#001 )) -eq 0 ] && [ "$(group_of "$su")" != root ]; then
    res PASS "su is executable only by group $(group_of "$su")"; return
  fi
  need_file /etc/passwd || return
  if [ -z "$users" ]; then res PASS "No regular login accounts (su restriction not required)"; return; fi
  ev "regular login accounts: $(echo $users)"
  res FAIL "Any user can run su (no pam_wheel, su executable by others)"
}

