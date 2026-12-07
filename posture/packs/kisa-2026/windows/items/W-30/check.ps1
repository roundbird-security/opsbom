# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-30: names of the SNMP community strings under ValidCommunities (only counts are recorded)
function c_W_30 {
    if (-not (SvcRunning 'SNMP')) { res 'NA' 'The SNMP service is not running'; return }
    $c = RegNames ((SnmpParams) + '\ValidCommunities')
    if ($null -eq $c) {
        if (RegKeyExists ((SnmpParams) + '\ValidCommunities')) { res 'MANUAL' 'SNMP communities are not readable; run as administrator'; return }
        $c = @()
    }
    ev "community strings configured: $($c.Count) (values not recorded)"
    $weak = @($c | Where-Object { $_ -match '^(public|private)$' })
    if ($weak.Count -gt 0) { res 'FAIL' "$($weak.Count) community string(s) use a default name (public/private)"; return }
    res 'PASS' 'No default community string (public/private)'
}
