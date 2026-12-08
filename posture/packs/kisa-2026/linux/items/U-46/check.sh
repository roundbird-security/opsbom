# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-46: sendmail PrivacyOptions restrictqrun in sendmail.cf; mode of postsuper or exiqgrep
c_U-46() {
  local m; m="$(mta)"
  case "$m" in
    "") res NA "No mail service" ;;
    sendmail) if grep -Eq '^O PrivacyOptions=.*restrictqrun' /etc/mail/sendmail.cf 2>/dev/null; then res PASS "sendmail restrictqrun is set"; else res FAIL "sendmail PrivacyOptions lacks restrictqrun"; fi ;;
    postfix) ev "$(meta /usr/sbin/postsuper)"; m="$(mode_of /usr/sbin/postsuper)"
      if [ -n "$m" ] && [ $(( 8#$m & 8#001 )) -eq 0 ]; then res PASS "postsuper is not executable by others"; else res FAIL "postsuper is executable by others"; fi ;;
    exim) ev "$(meta /usr/sbin/exiqgrep)"; m="$(mode_of /usr/sbin/exiqgrep)"
      if [ -z "$m" ]; then res MANUAL "exiqgrep was not found; check who can run the mail queue"
      elif [ $(( 8#$m & 8#001 )) -eq 0 ]; then res PASS "exiqgrep is not executable by others"; else res FAIL "exiqgrep is executable by others"; fi ;;
    *) res MANUAL "Unrecognized mail service on port 25" ;;
  esac
}

