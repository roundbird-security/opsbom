# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# NtfsCheck (W-61, PC-07) - file system of each local fixed disk (WMI, else .NET DriveInfo)
function NtfsCheck {
    $d = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)
    if ($d.Count -eq 0) {
        $d = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { [pscustomobject]@{ DeviceID = $_.Name.TrimEnd('\'); FileSystem = $_.DriveFormat } })
    }
    if ($d.Count -eq 0) { res 'MANUAL' 'Local disks are not readable'; return }
    $bad = @()
    foreach ($x in $d) { ev "$($x.DeviceID) $($x.FileSystem)"; if ($x.FileSystem -notin @('NTFS', 'ReFS')) { $bad += "$($x.DeviceID) $($x.FileSystem)" } }
    if ($bad.Count -gt 0) { res 'FAIL' ('Volumes without NTFS: ' + ($bad -join ', ')); return }
    res 'PASS' 'All local fixed volumes use NTFS or ReFS'
}
