# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# W-14: Remote Desktop state and the members of Remote Desktop Users (by SID)
function c_W_14 {
    if (-not (RdpEnabled)) { res 'NA' 'Remote Desktop is not enabled'; return }
    ev 'Remote Desktop: enabled'
    $m = GroupMembers $SID_RDU
    if ($null -eq $m) { res 'MANUAL' 'The Remote Desktop Users group could not be read'; return }
    foreach ($x in $m) { ev "Remote Desktop Users member: $($x.Name)$(if ($x.Disabled) { ' (disabled)' })" }
    if ($m.Count -eq 0) { res 'FAIL' 'No separate remote access account: the Remote Desktop Users group is empty, so only administrators connect'; return }
    res 'MANUAL' "The Remote Desktop Users group has $($m.Count) member(s); confirm each needs remote access"
}
