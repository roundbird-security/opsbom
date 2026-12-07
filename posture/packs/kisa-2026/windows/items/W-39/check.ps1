# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-39: Defender signature age, else the signature state of the products in Security Center
function c_W_39 {
    $d = DefenderStatus
    if ($d -and $d.AMServiceEnabled -and $d.AntivirusEnabled) {
        $age = [int]$d.AntivirusSignatureAge
        ev "Microsoft Defender signatures v$($d.AntivirusSignatureVersion) updated $($d.AntivirusSignatureLastUpdated) ($age days old)"
        if ($age -le 7) { res 'PASS' "Antivirus signatures are $age day(s) old"; return }
        res 'MANUAL' "Antivirus signatures are $age days old; confirm the update procedure (isolated networks)"; return
    }
    foreach ($p in (AvProducts)) { $s = AvState $p; ev "antivirus: $($p.displayName) up to date=$($s.Current)"; if ($s.Current) { res 'PASS' "$($p.displayName) reports current signatures"; return } }
    res 'MANUAL' 'Antivirus status is not readable; confirm the engine and signature updates'
}
