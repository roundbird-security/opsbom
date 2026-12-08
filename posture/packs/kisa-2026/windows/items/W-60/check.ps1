# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-60: RequireSignOrSeal, SealSecureChannel and SignSecureChannel under Netlogon\Parameters
function c_W_60 {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $bad = @()
    foreach ($n in @('RequireSignOrSeal', 'SealSecureChannel', 'SignSecureChannel')) {
        $v = RegGet $p $n
        ev "${n}: $(if ($null -eq $v) { 'not set (1)' } else { $v })"
        if ((AsInt $v 1) -ne 1) { $bad += $n }
    }
    if ($bad.Count -gt 0) { res 'FAIL' ('Secure channel protection disabled: ' + ($bad -join ', ')); return }
    res 'PASS' 'Secure channel data is always signed or encrypted'
}
