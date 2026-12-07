# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-48: postfix disable_vrfy_command of every smtpd service, master.cf -o overrides included (pf_smtpd); sendmail
# PrivacyOptions in sendmail.cf
c_U-48() {
  local m; m="$(mta)"
  case "$m" in
    "") res NA "No mail service" ;;
    postfix) local s v bad=""
      while IFS=$'\t' read -r s v; do ev "$s: disable_vrfy_command=$v"; [ "$v" = yes ] || bad="$bad $s"; done < <(pf_smtpd disable_vrfy_command)
      if [ -z "$bad" ]; then res PASS "VRFY disabled for every smtpd service (postfix has no EXPN)"; else res FAIL "VRFY is enabled:$bad"; fi ;;
    sendmail) local p; p="$(grep -E '^O PrivacyOptions=' /etc/mail/sendmail.cf 2>/dev/null)"; ev "${p:-PrivacyOptions unset}"
      if printf '%s' "$p" | grep -q goaway || { printf '%s' "$p" | grep -q noexpn && printf '%s' "$p" | grep -q novrfy; }; then res PASS "noexpn and novrfy are set"; else res FAIL "noexpn or novrfy missing"; fi ;;
    *) res MANUAL "Review EXPN and VRFY settings of the mail service" ;;
  esac
}

