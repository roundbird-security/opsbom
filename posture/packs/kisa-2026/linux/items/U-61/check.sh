# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-61: source field of the community lines of the snmpd configuration
c_U-61() {
  snmp_on || { none_na "No SNMP service"; return; }
  local open; open="$(snmp_lines | awk 'tolower($1) ~ /^r[ow]community6?$/ && (NF<3 || $3=="default") {c++} tolower($1) ~ /^com2sec6?$/ && $3=="default" {c++} END{print c+0}')"
  local total; total="$(snmp_lines | grep -Eic '^[[:space:]]*(rocommunity6?|rwcommunity6?|com2sec6?)[[:space:]]')"
  ev "community entries without a source restriction: $open of $total"
  [ "$total" = 0 ] && { res MANUAL "SNMP v3 only: review view-based access control"; return; }
  [ "$open" -gt 0 ] && { res FAIL "SNMP communities accept every source address"; return; }
  res PASS "SNMP communities are limited to source addresses"
}

