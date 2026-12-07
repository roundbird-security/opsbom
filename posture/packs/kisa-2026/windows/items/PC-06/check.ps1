# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-06: installed programs by display name or publisher (Uninstall keys of the machine, the 32-bit view and the
# loaded user hives), app packages of the current user, the Windows Messenger service and its PreventRun policy
function c_PC_06 {
    $prev = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client' '' 'PreventRun'
    ev "Windows Messenger PreventRun policy: $(if ($null -eq $prev.Value) { 'not set' } else { $prev.Value })"
    $found = @()
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    foreach ($sid in (UserHives)) { $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall" }
    foreach ($k in $keys) {
        foreach ($sk in @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue)) {
            $n = [string](RegGet $sk.PSPath 'DisplayName')
            $pub = [string](RegGet $sk.PSPath 'Publisher')
            if ($n -and ($n -match "^($MESSENGERS)\b" -or ($pub -and $pub -match "^($MESSENGER_PUBLISHERS)\b"))) { $found += $n; ev "installed: $n$(if ($pub) { " (publisher $pub)" })" }
        }
    }
    foreach ($a in @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(Telegram|WhatsApp|Skype|Discord|Messenger|LINE|KakaoTalk)' })) { $found += $a.Name; ev "installed app package: $($a.Name)" }
    if (SvcRunning 'Messenger') { ev 'Windows Messenger service is running'; res 'FAIL' 'The Windows Messenger service is running'; return }
    if ($found.Count -gt 0) { res 'MANUAL' "$($found.Count) commercial messenger(s) installed; confirm they are authorized"; return }
    res 'PASS' 'No commercial messenger was found and Windows Messenger is not running'
}
