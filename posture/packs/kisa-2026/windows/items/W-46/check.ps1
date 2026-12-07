# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-46: allow entries on the SAM file (System32\config\SAM)
function c_W_46 {
    $sam = Join-Path $env:SystemRoot 'System32\config\SAM'
    $rules = AclRules $sam
    if ($null -eq $rules) { res 'MANUAL' 'The SAM file permissions are not readable; run as administrator'; return }
    $bad = @()
    foreach ($r in $rules) {
        if (-not $r.Allow) { continue }
        ev "SAM: $(SidName $r.Sid) $($r.Rights)"
        if ($r.Sid -ne $SID_ADMINS -and $r.Sid -ne $SID_SYSTEM) { $bad += (SidName $r.Sid) }
    }
    if ($bad.Count -gt 0) { res 'FAIL' ('SAM file permissions include: ' + (($bad | Select-Object -Unique) -join ', ')); return }
    res 'PASS' 'Only Administrators and SYSTEM have permissions on the SAM file'
}
