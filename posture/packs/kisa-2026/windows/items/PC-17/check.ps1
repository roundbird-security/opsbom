# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-17: NoDriveTypeAutoRun and NoAutorun (machine), else DisableAutoplay of each loaded user hive
function c_PC_17 {
    $m = PolGet '' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    $na = RegGet 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun'
    ev "NoDriveTypeAutoRun: $(if ($null -eq $m.Value) { 'not set (0x91)' } else { '0x{0:X}' -f (AsInt $m.Value 0) }); NoAutorun: $na"
    if ((((AsInt $m.Value 0) -band 0xFF) -eq 0xFF) -or ((AsInt $na 0) -eq 1)) { res 'PASS' 'AutoRun is turned off for all drives; confirm the removable media procedure'; return }
    $hives = @(UserHives); $off = 0
    foreach ($sid in $hives) {
        $d = RegGet "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers" 'DisableAutoplay'
        ev "$(SidName $sid) DisableAutoplay: $(if ($null -eq $d) { 'not set' } else { $d })"
        if ((AsInt $d 0) -eq 1) { $off++ }
    }
    if ($hives.Count -gt 0 -and $off -eq $hives.Count) { res 'MANUAL' 'AutoPlay is turned off for the signed-in users only and other users are not readable; turn AutoRun off for all drives'; return }
    res 'FAIL' 'AutoRun is not turned off for all drives'
}
