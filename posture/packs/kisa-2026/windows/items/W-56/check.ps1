# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-56: EnableForcedLogOff and AutoDisconnect under LanmanServer\Parameters
function c_W_56 {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $fl = RegGet $p 'EnableForcedLogOff'; $ad = RegGet $p 'AutoDisconnect'
    ev "EnableForcedLogOff: $(if ($null -eq $fl) { 'not set (1)' } else { $fl }); AutoDisconnect: $(if ($null -eq $ad) { 'not set (15)' } else { $ad }) minutes"
    $f = @()
    if ((AsInt $fl 1) -ne 1) { $f += 'clients are not disconnected when logon hours expire' }
    $a = AsInt $ad 15
    if ($a -lt 0 -or $a -gt 15) { $f += 'idle SMB sessions are kept longer than 15 minutes' }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    res 'PASS' 'SMB sessions end at logon hour expiry and after at most 15 idle minutes'
}
