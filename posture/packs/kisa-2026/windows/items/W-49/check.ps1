# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-49: holders of SeRemoteShutdownPrivilege from the security policy export
function c_W_49 {
    if (NeedSecPol) { return }
    $sids = @(RightSids 'SeRemoteShutdownPrivilege')
    $bad = @()
    foreach ($s in $sids) { ev "Force shutdown from a remote system: $(SidName $s) ($s)"; if ($s -ne $SID_ADMINS) { $bad += (SidName $s) } }
    if ($bad.Count -eq 0) { res 'PASS' 'Only Administrators may force a shutdown remotely'; return }
    res 'FAIL' ('Remote shutdown is also allowed for: ' + ($bad -join ', '))
}
