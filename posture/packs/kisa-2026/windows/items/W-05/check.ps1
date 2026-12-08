# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-05: ClearTextPassword from the security policy export
function c_W_05 {
    if (NeedSecPol) { return }
    $v = AsInt (SecPol 'System Access' 'ClearTextPassword') -1
    ev "ClearTextPassword: $v"
    if ($v -eq 0) { res 'PASS' 'Passwords are not stored with reversible encryption' }
    elseif ($v -eq 1) { res 'FAIL' 'Passwords are stored with reversible encryption' }
    else { res 'MANUAL' 'The reversible encryption setting is not in the policy export' }
}
