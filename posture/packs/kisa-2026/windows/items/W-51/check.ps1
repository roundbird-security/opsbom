# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-51: RestrictAnonymous and RestrictAnonymousSAM under Lsa
function c_W_51 {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $ra = RegGet $lsa 'RestrictAnonymous'; $rs = RegGet $lsa 'RestrictAnonymousSAM'
    ev "RestrictAnonymous: $(if ($null -eq $ra) { 'not set (0)' } else { $ra }); RestrictAnonymousSAM: $(if ($null -eq $rs) { 'not set (1)' } else { $rs })"
    $f = @()
    if ((AsInt $ra 0) -lt 1) { $f += 'anonymous enumeration of SAM accounts and shares is allowed' }
    if ((AsInt $rs 1) -lt 1) { $f += 'anonymous enumeration of SAM accounts is allowed' }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    res 'PASS' 'Anonymous enumeration of SAM accounts and shares is not allowed'
}
