# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-54: SynAttackProtect, EnableDeadGWDetect, KeepAliveTime and NoNameReleaseOnDemand under Tcpip\Parameters
function c_W_54 {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    $want = @(@('SynAttackProtect', { param($v) $v -ge 1 }, '1 or more'), @('EnableDeadGWDetect', { param($v) $v -eq 0 }, '0'),
        @('KeepAliveTime', { param($v) $v -gt 0 -and $v -le 300000 }, '300000'), @('NoNameReleaseOnDemand', { param($v) $v -eq 1 }, '1'))
    $bad = @()
    foreach ($w in $want) {
        $v = RegGet $p $w[0]
        ev "$($w[0]): $(if ($null -eq $v) { 'not set' } else { $v }) (baseline $($w[2]))"
        if ($null -eq $v -or -not (& $w[1] (AsInt $v -1))) { $bad += $w[0] }
    }
    ev 'SynAttackProtect is ignored by Windows 2008 and later; it is checked as the guide requires'
    if ($bad.Count -gt 0) { res 'FAIL' ('DoS protection values not set: ' + ($bad -join ', ')); return }
    res 'PASS' 'All four DoS protection registry values are set'
}
