# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-08: lockout duration and reset period from PwPolicy
function c_W_08 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The account lockout policy is not readable'; return }
    ev "lockout threshold: $($p.LockCount), lockout duration: $($p.LockDuration) min, reset counter after: $($p.LockReset) min (from $($p.Source); -1 = until an administrator unlocks)"
    if ($p.LockCount -eq 0) { res 'FAIL' 'Account lockout is not enabled, so no lockout duration applies'; return }
    if ($null -eq $p.LockDuration -or $null -eq $p.LockReset) { res 'MANUAL' 'The lockout duration is not in the policy export'; return }
    $durOk = ($p.LockDuration -eq -1 -or $p.LockDuration -ge 60)
    $rstOk = ($p.LockReset -eq -1 -or $p.LockReset -ge 60)
    if ($durOk -and $rstOk) { res 'PASS' 'Lockout duration and reset period are 60 minutes or more'; return }
    res 'FAIL' 'Lockout duration or reset period is shorter than 60 minutes'
}
