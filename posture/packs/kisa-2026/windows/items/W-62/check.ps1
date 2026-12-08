# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-62: Run and RunOnce keys (machine, 32-bit view, loaded user hives) and the Startup folders of the machine
# and the current user; the program path is recorded, the arguments are not
function c_W_62 {
    $n = 0
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    foreach ($sid in (UserHives)) { $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"; $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce" }
    foreach ($k in $keys) {
        $names = RegNames $k
        if (-not $names) { continue }
        foreach ($v in $names) {
            $cmd = [string](RegGet $k $v)
            $exe = if ($cmd -match '^\s*"([^"]+)"') { $Matches[1] } else { ($cmd.Trim() -split '\s+')[0] }
            ev "$($k -replace '^Registry::HKEY_USERS\\', 'HKU\' -replace '^HKLM:\\', 'HKLM\'): $v -> $exe"; $n++
        }
    }
    foreach ($d in @((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'))) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) { ev "startup folder: $($f.FullName)"; $n++ }
    }
    if ($n -eq 0) { res 'PASS' 'No start-up programs are registered'; return }
    res 'MANUAL' "$n start-up program(s); review them regularly and disable the unneeded ones"
}
