# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-32: dynamic update setting (AllowUpdate) of each primary DNS zone
function c_W_32 {
    if (-not (SvcRunning 'DNS')) { res 'NA' 'The DNS Server service is not running'; return }
    try { $z = DnsZones } catch { res 'MANUAL' 'DNS zones are not readable; run as administrator'; return }
    if ($z.Count -eq 0) { res 'PASS' 'No primary zone is hosted'; return }
    $bad = 0; $secure = 0
    foreach ($x in $z) {
        $t = switch ([int]$x.AllowUpdate) { 0 { 'none' } 1 { 'nonsecure and secure' } 2 { 'secure only' } default { "$($x.AllowUpdate)" } }
        ev "zone $($x.Name): dynamic update $t"
        if ([int]$x.AllowUpdate -eq 1) { $bad++ } elseif ([int]$x.AllowUpdate -eq 2) { $secure++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad zone(s) accept nonsecure dynamic updates"; return }
    if ($secure -gt 0) { res 'MANUAL' "$secure zone(s) accept secure dynamic updates; confirm they are needed"; return }
    res 'PASS' 'Dynamic updates are disabled'
}
