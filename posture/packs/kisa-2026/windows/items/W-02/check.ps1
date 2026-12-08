# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-02: the Guest account (RID 501) from the local accounts
function c_W_02 {
    $g = LocalUsers | Where-Object { (Rid $_.SID) -eq '501' } | Select-Object -First 1
    if ($null -eq $g) { res 'MANUAL' 'The Guest account (RID 501) is not readable'; return }
    ev "Guest (RID 501): name=$($g.Name) disabled=$($g.Disabled)"
    if ($g.Disabled) { res 'PASS' 'The Guest account is disabled' } else { res 'FAIL' 'The Guest account is enabled' }
}
