# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-45: mail service package version; pending security updates in the apt simulation (Debian family)
c_U-45() {
  local m; m="$(mta)"
  [ -z "$m" ] && { res NA "No mail service"; return; }
  local pkg; case "$m" in postfix) pkg=postfix ;; sendmail) pkg=sendmail-bin ;; exim) pkg=exim4-daemon-light ;; *) pkg="" ;; esac
  ev "mail service: $m ${pkg:+version $(pkg_version "$pkg" || pkg_version "$m")}"
  # without a known package the pending-update match would be empty (and match every package)
  [ -n "$pkg" ] || { res MANUAL "Mail service on port 25 could not be identified; compare its version with the vendor's release"; return; }
  if [ "$OS_FAMILY" = debian ] && [ -n "$(apt_sim)" ]; then
    local p; p="$(security_pending "^($m|$pkg)([:=]|$)")"
    [ -n "$p" ] && { ev "$p"; res FAIL "Security update pending for the mail service"; return; }
    apt_lists_current || { res MANUAL "No mail service update pending in the package lists, but the lists are missing or older than 30 days; check with the package manager"; return; }
    res PASS "No security update pending for the mail service"; return
  fi
  res MANUAL "Compare the mail service version with the vendor's current release"
}

