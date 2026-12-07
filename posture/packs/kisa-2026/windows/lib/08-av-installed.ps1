# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# AvInstalled (W-45) - Defender status, else the antivirus products in Security Center
function AvInstalled {
    $d = DefenderStatus
    if ($d) { ev "Microsoft Defender: service=$($d.AMServiceEnabled) antivirus=$($d.AntivirusEnabled) real-time=$($d.RealTimeProtectionEnabled)" }
    if ($d -and $d.AMServiceEnabled -and $d.AntivirusEnabled) { res 'PASS' 'Microsoft Defender Antivirus is active'; return }
    $p = AvProducts
    foreach ($x in $p) { $s = AvState $x; ev "antivirus product: $($x.displayName) real-time=$($s.On)" }
    if ($p.Count -gt 0) { res 'PASS' "Antivirus installed: $(($p | ForEach-Object { $_.displayName }) -join ', ')"; return }
    res 'MANUAL' 'No antivirus product could be identified; confirm one is installed'
}
