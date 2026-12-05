# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# DefaultShareCheck VALUE (W-17, PC-04) - AutoShareServer or AutoShareWks under LanmanServer\Parameters and the
# administrative disk shares other than IPC$; @{RegOk; Shares}, Shares -1 when the share list cannot be read
function DefaultShareCheck([string]$Value) {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' $Value
    ev "${Value}: $(if ($null -eq $v) { 'not set (default shares are created)' } else { $v })"
    $all = AdminShares
    if ($null -eq $all) { ev 'shares could not be read (needs WMI access)'; return @{ RegOk = ((AsInt $v 1) -eq 0); Shares = -1 } }
    $adm = @($all | Where-Object { $_.Name -ne 'IPC$' })
    foreach ($a in $adm) { ev "default share: $($a.Name) $($a.Path)" }
    return @{ RegOk = ((AsInt $v 1) -eq 0); Shares = $adm.Count }
}
