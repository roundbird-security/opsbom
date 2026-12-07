# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-14: real-time protection of the products in Security Center, else of Defender
function c_PC_14 {
    $p = AvProducts
    foreach ($x in $p) { $s = AvState $x; ev "antivirus: $($x.displayName) real-time=$($s.On)"; if ($s.On) { res 'PASS' "$($x.displayName) real-time protection is on"; return } }
    $d = DefenderStatus
    if ($d) { ev "Microsoft Defender real-time protection: $($d.RealTimeProtectionEnabled)"; if ($d.RealTimeProtectionEnabled) { res 'PASS' 'Microsoft Defender real-time protection is on'; return } }
    if ($p.Count -eq 0 -and $null -eq $d) { res 'MANUAL' 'Antivirus status is not readable'; return }
    res 'FAIL' 'Antivirus real-time protection is off'
}
