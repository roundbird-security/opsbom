# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# LsaFlag NAME GOOD DEFAULT PASSTEXT FAILTEXT - a value under HKLM\SYSTEM\CurrentControlSet\Control\Lsa (W-07,
# W-13, W-50); DEFAULT is the OS default used when the value is not set, $null to report an unset value as MANUAL
function LsaFlag([string]$Name, [int]$Good, $Default, [string]$PassText, [string]$FailText) {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' $Name
    if ($null -eq $v) {
        if ($null -eq $Default) { res 'MANUAL' "$Name is not set"; return }
        ev "${Name}: not set (OS default $Default)"; $v = $Default
    } else { ev "${Name}: $v" }
    if ((AsInt $v -1) -eq $Good) { res 'PASS' $PassText } else { res 'FAIL' $FailText }
}
