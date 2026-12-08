# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-03: deny= of pam_faillock, pam_tally2 or pam_tally in the auth stack, else faillock.conf
c_U-03() {
  local l deny="" f
  for f in $(pam_files_auth); do [ -e "$f" ] && ev "$(meta "$f")"; done
  l="$(pam_mod_lines auth pam_faillock.so $(pam_files_auth) | head -n1)"
  if [ -n "$l" ]; then
    ev "pam: $l"
    deny="$(arg_val "$l" deny || kv_file /etc/security/faillock.conf deny || echo 3)"
  else
    l="$(pam_mod_lines auth pam_tally2.so $(pam_files_auth) | head -n1)"
    [ -n "$l" ] || l="$(pam_mod_lines auth pam_tally.so $(pam_files_auth) | head -n1)"
    if [ -n "$l" ]; then ev "pam: $l"; deny="$(arg_val "$l" deny || echo 0)"; fi
  fi
  ev "deny=${deny:-not configured}"
  case "$deny" in
    ''|*[!0-9]*) res FAIL "No account lockout module in the authentication stack" ;;
    0) res FAIL "Lockout module present but deny=0 (no lockout)" ;;
    *) if [ "$deny" -le 10 ]; then res PASS "Account locks after $deny failed attempts"; else res FAIL "Lockout threshold $deny exceeds 10"; fi ;;
  esac
}

