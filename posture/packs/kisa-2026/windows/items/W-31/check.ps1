# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# W-31: SNMP PermittedManagers
function c_W_31 {
    if (-not (SvcRunning 'SNMP')) { res 'NA' 'The SNMP service is not running'; return }
    $m = RegNames ((SnmpParams) + '\PermittedManagers')
    if ($null -eq $m) {
        if (RegKeyExists ((SnmpParams) + '\PermittedManagers')) { res 'MANUAL' 'SNMP permitted managers could not be read'; return }
        $m = @()
    }
    ev "permitted managers: $($m.Count)"
    if ($m.Count -eq 0) { res 'FAIL' 'SNMP accepts packets from any host'; return }
    res 'PASS' 'SNMP accepts packets only from listed hosts'
}
