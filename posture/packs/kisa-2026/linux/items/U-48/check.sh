# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# U-48: postfix disable_vrfy_command (postconf); sendmail PrivacyOptions in sendmail.cf
c_U-48() {
  local m; m="$(mta)"
  case "$m" in
    "") res NA "No mail service" ;;
    postfix) local v; v="$(postconf -h disable_vrfy_command 2>/dev/null)"; ev "disable_vrfy_command=$v"
      if [ "$v" = yes ]; then res PASS "VRFY disabled (postfix has no EXPN)"; else res FAIL "VRFY is enabled"; fi ;;
    sendmail) local p; p="$(grep -E '^O PrivacyOptions=' /etc/mail/sendmail.cf 2>/dev/null)"; ev "${p:-PrivacyOptions unset}"
      if printf '%s' "$p" | grep -q goaway || { printf '%s' "$p" | grep -q noexpn && printf '%s' "$p" | grep -q novrfy; }; then res PASS "noexpn and novrfy are set"; else res FAIL "noexpn or novrfy missing"; fi ;;
    *) res MANUAL "Review EXPN and VRFY settings of the mail service" ;;
  esac
}

