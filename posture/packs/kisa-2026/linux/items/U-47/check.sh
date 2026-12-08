# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-47: postfix relay restrictions and mynetworks (postconf); sendmail promiscuous_relay in sendmail.mc or .cf
c_U-47() {
  local m; m="$(mta)"
  case "$m" in
    "") res NA "No mail service" ;;
    postfix) local r; r="$(postconf -h smtpd_relay_restrictions smtpd_recipient_restrictions 2>/dev/null | tr '\n' ' ')"
      ev "smtpd restrictions: $r"; ev "mynetworks: $(postconf -h mynetworks 2>/dev/null)"
      if postconf -h mynetworks 2>/dev/null | grep -Eq '(^|[ ,])0\.0\.0\.0/0'; then res FAIL "mynetworks allows every address"
      elif printf '%s' "$r" | grep -Eq '(reject|defer)_unauth_destination'; then res PASS "Relay limited by reject_unauth_destination"
      else res FAIL "No unauthorized relay restriction"; fi ;;
    sendmail) if grep -Ev '^[[:space:]]*dnl' /etc/mail/sendmail.mc 2>/dev/null | grep -q promiscuous_relay || grep -Ev '^[[:space:]]*#' /etc/mail/sendmail.cf 2>/dev/null | grep -q promiscuous_relay; then
        res FAIL "sendmail promiscuous_relay is set"; else res MANUAL "Review /etc/mail/access relay rules"; fi ;;
    *) res MANUAL "Review relay restrictions of the mail service" ;;
  esac
}

