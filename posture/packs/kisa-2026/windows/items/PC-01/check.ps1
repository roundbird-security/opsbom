# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-01: maximum password age from PwPolicy
function c_PC_01 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The password policy is not readable'; return }
    ev "maximum password age: $($p.MaxAge) days (from $($p.Source); 0 or -1 = never expires)"
    if ($null -eq $p.MaxAge) { res 'MANUAL' 'The maximum password age is not in the policy export'; return }
    if ($p.MaxAge -ge 1 -and $p.MaxAge -le 90) { res 'PASS' "Passwords expire after $($p.MaxAge) days" } else { res 'FAIL' 'Passwords do not expire within 90 days' }
}
