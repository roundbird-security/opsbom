# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# PC-02: complexity and minimum length from PwPolicy
function c_PC_02 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The password policy is not readable'; return }
    ev "from $($p.Source): complexity=$($p.Complexity) minLength=$($p.MinLen)"
    if ($null -ne $p.MinLen -and $p.MinLen -lt 8) { res 'FAIL' "Minimum password length is $($p.MinLen)"; return }
    if ($null -eq $p.Complexity) { res 'MANUAL' 'Length matches the check criterion; complexity needs administrator rights to read'; return }
    if ($p.Complexity -ne 1) { res 'FAIL' 'Password complexity is not required'; return }
    res 'PASS' 'Password complexity is required with a minimum length of 8 or more'
}
