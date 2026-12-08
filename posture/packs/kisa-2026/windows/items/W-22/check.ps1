# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-22: Everyone entries on the root directory of each FTP site (below it with -Full)
function c_W_22 {
    $st = FtpState
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'IIS configuration is not readable; run as administrator'; return }
    if (-not $st.InUse) { res 'NA' $st.Why; return }
    $roots = @(); $unresolved = 0
    foreach ($s in $st.Sites) { $r = FtpRoot $s; ev "FTP site $($s.name) root: $r"; if ($r) { $roots += $r } else { $unresolved++ } }
    $sc = ScanEveryone $roots
    foreach ($h in $sc.Hits) { ev $h }
    foreach ($u in $sc.Unreadable) { ev "not readable: $u" }
    if ($sc.Hits.Count -gt 0) { res 'FAIL' 'Everyone has permissions on an FTP home directory'; return }
    if ($sc.Unreadable.Count -gt 0) { res 'MANUAL' 'Some FTP directories are not readable'; return }
    if ($unresolved -gt 0 -or $roots.Count -eq 0) { res 'MANUAL' 'The home directory of an FTP site could not be resolved; check its permissions manually'; return }
    res 'PASS' 'No Everyone permission on the FTP home directories'
}
