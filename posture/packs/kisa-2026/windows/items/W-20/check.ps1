# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-20: TcpipNetbiosOptions of each IP-enabled network adapter (WMI)
function c_W_20 {
    $ads = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)
    if ($ads.Count -eq 0) { res 'MANUAL' 'No IP-enabled network adapter could be read'; return }
    $on = 0
    foreach ($a in $ads) {
        $o = [int]$a.TcpipNetbiosOptions
        $t = switch ($o) { 0 { 'default (enabled unless DHCP disables it)' } 1 { 'enabled' } 2 { 'disabled' } default { "$o" } }
        ev "adapter $($a.Description): NetBIOS over TCP/IP $t"
        if ($o -ne 2) { $on++ }
    }
    if ($on -eq 0) { res 'PASS' 'NetBIOS over TCP/IP is disabled on every adapter' } else { res 'FAIL' "NetBIOS over TCP/IP is bound on $on adapter(s)" }
}
