# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-09: Persistent of the Internet Settings cache: machine policy, else each loaded user hive (policy key first)
function c_PC_09 {
    $pol = RegGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
    ev "machine policy Persistent: $(if ($null -eq $pol) { 'not set' } else { $pol }) (0 = empty the cache when the browser closes)"
    if ($null -ne $pol) { if ((AsInt $pol 1) -eq 0) { res 'PASS' 'Policy empties temporary internet files when the browser closes' } else { res 'FAIL' 'Policy keeps temporary internet files' }; return }
    $seen = 0; $bad = 0
    foreach ($sid in (UserHives)) {
        $up = RegGet "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache" 'Persistent'
        $ul = RegGet "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache" 'Persistent'
        if (-not (RegKeyExists "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings")) { continue }
        $seen++
        $v = if ($null -ne $up) { $up } else { $ul }
        ev "$(SidName $sid): Persistent=$(if ($null -eq $v) { 'not set (1)' } else { $v })"
        if ((AsInt $v 1) -ne 0) { $bad++ }
    }
    if ($seen -eq 0) { res 'MANUAL' 'No readable signed-in user profile'; return }
    if ($bad -gt 0) { res 'FAIL' "Temporary internet files are kept for $bad signed-in user(s)"; return }
    res 'PASS' 'Temporary internet files are emptied when the browser closes'
}
