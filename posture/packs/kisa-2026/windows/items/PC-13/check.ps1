# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-13: signature state of the products in Security Center, else Defender status
function c_PC_13 {
    $p = AvProducts
    if ($p.Count -eq 0) {
        $d = DefenderStatus
        if ($null -eq $d) { res 'MANUAL' 'Antivirus status is not readable'; return }
        ev "Microsoft Defender: antivirus=$($d.AntivirusEnabled) signatures $($d.AntivirusSignatureAge) days old"
        if (-not $d.AntivirusEnabled) { res 'FAIL' 'No active antivirus'; return }
        if ([int]$d.AntivirusSignatureAge -le 7) { res 'PASS' 'Microsoft Defender is active with current signatures' } else { res 'FAIL' "Antivirus signatures are $($d.AntivirusSignatureAge) days old" }
        return
    }
    $cur = $false
    foreach ($x in $p) { $s = AvState $x; ev "antivirus: $($x.displayName) signatures up to date=$($s.Current)"; if ($s.Current) { $cur = $true } }
    if ($cur) { res 'PASS' 'An antivirus product is installed with current signatures' } else { res 'FAIL' 'The installed antivirus reports out-of-date signatures' }
}
