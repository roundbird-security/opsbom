# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-29: SNMP service state and the number of community strings (names not recorded)
function c_W_29 {
    ev (SvcText 'SNMP')
    if (-not (SvcRunning 'SNMP')) { res 'PASS' 'The SNMP service is not running'; return }
    $c = RegNames ((SnmpParams) + '\ValidCommunities')
    if ($null -ne $c) { ev "community strings configured: $($c.Count) (values not recorded)" }
    res 'MANUAL' 'The SNMP service is running; confirm it is needed and see W-30 and W-31'
}
