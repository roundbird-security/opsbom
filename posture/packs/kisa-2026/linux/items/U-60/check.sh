# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# U-60: community strings of the snmpd configuration (the evidence holds counts only, never a value)
c_U-60() {
  snmp_on || { none_na "No SNMP service"; return; }
  local weak=0 i=0 dflt=0 c
  for c in $(snmp_lines | awk 'tolower($1) ~ /^r[ow]community6?$/ {print $2} tolower($1) ~ /^com2sec6?$/ {print $4}'); do
    i=$((i+1))
    case "$c" in public|private) weak=1; dflt=$((dflt+1)); continue ;; esac
    if printf '%s' "$c" | grep -q '[^A-Za-z0-9]'; then [ ${#c} -ge 8 ] && printf '%s' "$c" | grep -q '[A-Za-z]' && printf '%s' "$c" | grep -q '[0-9]' || weak=1
    else [ ${#c} -ge 10 ] && printf '%s' "$c" | grep -q '[A-Za-z]' && printf '%s' "$c" | grep -q '[0-9]' || weak=1; fi
  done
  ev "community strings configured: $i (values not recorded); default names (public/private): $dflt"
  [ "$i" = 0 ] && { res MANUAL "SNMP v3 only: confirm that the v3 passwords match the complexity rule (not collected)"; return; }
  [ "$weak" = 1 ] && { res FAIL "Weak or default SNMP community string"; return; }
  res PASS "Community strings match the complexity rule"
}
