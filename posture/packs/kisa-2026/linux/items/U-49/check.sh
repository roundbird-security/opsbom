# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-49: BIND package version; pending security updates in the apt simulation (Debian family)
c_U-49() {
  dns_on || { res NA "No DNS service"; return; }
  ev "bind version: $(pkg_version bind9 || pkg_version bind)"
  if [ "$OS_FAMILY" = debian ] && [ -n "$(apt_sim)" ]; then
    local p; p="$(security_pending '^bind9')"
    [ -n "$p" ] && { ev "$p"; res FAIL "Security update pending for BIND"; return; }
    apt_lists_current || { res MANUAL "No BIND update pending in the package lists, but the lists are missing or older than 30 days; check with the package manager"; return; }
    res PASS "No security update pending for BIND"; return
  fi
  res MANUAL "Compare the BIND version with the ISC security matrix"
}
