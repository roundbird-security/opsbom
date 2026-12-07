# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-08: entries of the Windows Boot Manager display order, from the BCD store that Windows keeps loaded as
# HKLM\BCD00000000 (no hive is loaded); elevated only
function c_PC_08 {
    if (NeedElevated) { return }
    $bm = 'HKLM:\BCD00000000\Objects\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\Elements\24000001'
    $v = RegGet $bm 'Element'
    if ($null -eq $v) { res 'MANUAL' 'The boot menu is not readable'; return }
    $n = @($v).Count
    ev "Windows Boot Manager menu entries: $n (firmware boot entries of other disks are not visible here)"
    if ($n -le 1) { res 'PASS' 'One operating system in the Windows boot menu' } else { res 'FAIL' "$n operating systems in the Windows boot menu" }
}
