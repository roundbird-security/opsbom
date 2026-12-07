# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-15: ForceKeyProtection policy value under Policies\Microsoft\Cryptography
function c_W_15 {
    $v = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography' '' 'ForceKeyProtection'
    ev "ForceKeyProtection: $(if ($null -eq $v.Value) { 'not set (no prompt)' } else { $v.Value })$(SrcNote $v.Source)"
    if ((AsInt $v.Value 0) -eq 2) { res 'PASS' 'A password is required every time a user key is used' }
    else { res 'FAIL' 'Strong key protection does not ask for a password each time a user key is used' }
}
