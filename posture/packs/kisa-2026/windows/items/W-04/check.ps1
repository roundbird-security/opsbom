# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-04: lockout threshold from PwPolicy
function c_W_04 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The account lockout policy is not readable'; return }
    ev "lockout threshold: $($p.LockCount) (from $($p.Source))"
    if ($null -eq $p.LockCount) { res 'MANUAL' 'The lockout threshold is not in the policy export'; return }
    if ($p.LockCount -ge 1 -and $p.LockCount -le 5) { res 'PASS' "Account lockout after $($p.LockCount) failed attempts"; return }
    if ($p.LockCount -eq 0) { res 'FAIL' 'Accounts are never locked out (threshold 0)'; return }
    res 'FAIL' "Lockout threshold $($p.LockCount) is above 5"
}
