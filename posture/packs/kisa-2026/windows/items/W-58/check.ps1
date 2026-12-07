# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-58: Everyone entries on the profile directories of S-1-5-21 accounts in ProfileList (below them with -Full)
function c_W_58 {
    $dirs = @()
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        if ($k.PSChildName -notmatch '^S-1-5-21-') { continue }
        $pth = [Environment]::ExpandEnvironmentVariables([string](RegGet $k.PSPath 'ProfileImagePath'))
        if ($pth -and (Test-Path -LiteralPath $pth)) { $dirs += $pth }
    }
    if ($dirs.Count -eq 0) { res 'MANUAL' 'No user profile directory could be found'; return }
    $sc = ScanEveryone $dirs
    foreach ($d in $dirs) { ev "home directory: $d" }
    foreach ($h in $sc.Hits) { ev $h }
    foreach ($u in ($sc.Unreadable | Select-Object -First 20)) { ev "not readable: $u" }
    if ($sc.Hits.Count -gt 0) { res 'FAIL' 'Everyone has permissions on a user home directory'; return }
    if ($sc.Unreadable.Count -gt 0) { res 'MANUAL' "$($sc.Unreadable.Count) home path(s) not readable; run as administrator"; return }
    res 'PASS' "No Everyone permission on $($dirs.Count) user home directories"
}
