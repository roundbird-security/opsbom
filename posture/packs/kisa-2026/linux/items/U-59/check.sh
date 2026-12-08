# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-59: community and v3 user lines of the snmpd configuration
c_U-59() {
  snmp_on || { none_na "No SNMP service"; return; }
  local v12; v12="$(snmp_lines | grep -Eic '^[[:space:]]*(rocommunity6?|rwcommunity6?|com2sec6?)[[:space:]]')"
  ev "v1/v2c community lines: $v12"; ev "v3 user lines: $(snmp_lines | grep -Eic '^[[:space:]]*(rouser|rwuser|createUser)')"
  [ "$v12" -gt 0 ] && { res FAIL "SNMP v1/v2c communities are configured"; return; }
  local f unread=""; for f in /etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf; do [ -e "$f" ] && [ ! -r "$f" ] && unread="$unread $f"; done
  [ -n "$unread" ] && { ev "not readable:$unread"; res MANUAL "SNMP service runs but its configuration is not readable"; return; }
  [ -n "$(snmp_lines)" ] || { res MANUAL "SNMP service runs but no configuration lines were read"; return; }
  res PASS "Only SNMP v3 users are configured"
}
