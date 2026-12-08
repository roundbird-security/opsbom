# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-01: name of the built-in Administrator account (RID 500) from the local accounts
function c_W_01 {
    $adm = LocalUsers | Where-Object { (Rid $_.SID) -eq '500' } | Select-Object -First 1
    if ($null -eq $adm) { res 'MANUAL' 'The built-in Administrator account (RID 500) is not readable'; return }
    ev "built-in Administrator (RID 500): name=$($adm.Name) disabled=$($adm.Disabled)"
    if ($adm.Name -ne 'Administrator') { res 'PASS' 'The built-in Administrator account is renamed'; return }
    res 'MANUAL' 'The built-in Administrator account keeps its default name; confirm it has a strong password or rename it'
}
