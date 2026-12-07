# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-04: share permissions (SharesCheck) and default shares (DefaultShareCheck with AutoShareWks)
function c_PC_04 {
    $s = SharesCheck
    $d = DefaultShareCheck 'AutoShareWks'
    $f = @()
    if ($s.Bad -gt 0) { $f += "$($s.Bad) shared folder(s) grant access to Everyone" }
    if (-not $d.RegOk) { $f += 'default administrative shares are recreated at restart (AutoShareWks is not 0)' }
    elseif ($d.Shares -gt 0) { $f += 'default administrative shares are present' }
    elseif ($d.Shares -lt 0) { $s.Unknown++ }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    if ($s.Unknown -gt 0) { res 'MANUAL' 'Share permissions are not readable; run as administrator'; return }
    if ($s.Count -gt 0) { res 'MANUAL' "$($s.Count) shared folder(s) with permissions; confirm each is needed"; return }
    res 'PASS' 'No shared folders and no default administrative shares'
}
