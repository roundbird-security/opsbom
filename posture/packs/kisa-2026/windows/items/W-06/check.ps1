# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-06: members of the local Administrators group (by SID)
function c_W_06 {
    $m = GroupMembers $SID_ADMINS
    if ($null -eq $m) { res 'MANUAL' 'The Administrators group is not readable'; return }
    foreach ($x in $m) { ev "Administrators member: $($x.Name) ($($x.Sid))$(if ($x.Disabled) { ' disabled' })" }
    $active = @($m | Where-Object { -not $_.Disabled })
    if ($active.Count -eq 0) { res 'MANUAL' 'No enabled member of the Administrators group could be read'; return }
    if ($active.Count -eq 1) { res 'PASS' 'The Administrators group has 1 enabled member'; return }
    res 'MANUAL' "The Administrators group has $($active.Count) enabled members; confirm each needs administrator rights"
}
