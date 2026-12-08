# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-50: allow-transfer in the BIND configuration (named_conf)
c_U-50() {
  dns_on || { res NA "No DNS service"; return; }
  local t; t="$(named_conf | tr '\n' ' ' | grep -oE 'allow-transfer[[:space:]]*\{[^}]*\}' )"
  ev "${t:-allow-transfer not set}"
  [ -z "$t" ] && { res FAIL "allow-transfer is not set"; return; }
  printf '%s' "$t" | grep -Eq '(^|[^A-Za-z0-9_-])any([^A-Za-z0-9_-]|$)' && { res FAIL "Zone transfer allowed to any host"; return; }
  res PASS "Zone transfer limited to named hosts"
}
