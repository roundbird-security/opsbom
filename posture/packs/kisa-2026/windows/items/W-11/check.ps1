# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-11: holders of SeInteractiveLogonRight from the security policy export
function c_W_11 {
    if (NeedSecPol) { return }
    $sids = @(RightSids 'SeInteractiveLogonRight')
    $bad = @()
    foreach ($s in $sids) {
        $n = SidName $s
        ev "Allow log on locally: $n ($s)"
        if ($s -eq $SID_ADMINS -or $s -eq $SID_IUSR -or $n -match '\\IUSR(_|$)') { continue }
        $bad += $n
    }
    if ($bad.Count -eq 0) { res 'PASS' 'Only Administrators (and IUSR) may log on locally'; return }
    res 'FAIL' ('Local logon is also allowed for: ' + ($bad -join ', '))
}
