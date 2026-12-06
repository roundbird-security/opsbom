# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# W-09: complexity, length, ages and history from PwPolicy
function c_W_09 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The password policy is not readable'; return }
    ev "from $($p.Source): complexity=$($p.Complexity) minLength=$($p.MinLen) maxAge=$($p.MaxAge) days minAge=$($p.MinAge) days history=$($p.History)"
    $f = @()
    if ($null -ne $p.Complexity -and $p.Complexity -ne 1) { $f += 'complexity off' }
    if ($null -ne $p.MinLen -and $p.MinLen -lt 8) { $f += "minimum length $($p.MinLen)" }
    if ($null -ne $p.MaxAge -and ($p.MaxAge -le 0 -or $p.MaxAge -gt 90)) { $f += 'maximum age not 1-90 days' }
    if ($null -ne $p.MinAge -and $p.MinAge -lt 1) { $f += 'minimum age below 1 day' }
    if ($null -ne $p.History -and $p.History -lt 4) { $f += "history $($p.History)" }
    if ($f.Count -gt 0) { res 'FAIL' ('Password policy: ' + ($f -join ', ')); return }
    if ($null -eq $p.Complexity) { res 'MANUAL' 'Length, age and history match the check criterion; complexity needs administrator rights to read'; return }
    res 'PASS' 'Password policy matches the check criterion (complexity, length 8, age 1-90 days, history 4)'
}
