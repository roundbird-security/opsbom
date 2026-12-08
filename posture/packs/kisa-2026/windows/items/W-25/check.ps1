# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-25: zone transfer setting (SecureSecondaries) of each primary DNS zone
function c_W_25 {
    ev (SvcText 'DNS')
    if (-not (SvcRunning 'DNS')) { res 'NA' 'The DNS Server service is not running'; return }
    try { $z = DnsZones } catch { res 'MANUAL' 'DNS zones are not readable; run as administrator'; return }
    if ($z.Count -eq 0) { res 'PASS' 'No primary zone is hosted'; return }
    $bad = 0
    foreach ($x in $z) {
        $t = switch ([int]$x.SecureSecondaries) { 0 { 'to any server' } 1 { 'to name servers only' } 2 { 'to listed servers only' } 3 { 'not allowed' } default { "$($x.SecureSecondaries)" } }
        ev "zone $($x.Name): zone transfer $t"
        if ([int]$x.SecureSecondaries -eq 0) { $bad++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad zone(s) allow zone transfer to any server"; return }
    res 'PASS' 'Zone transfers are disabled or limited to specific servers'
}
