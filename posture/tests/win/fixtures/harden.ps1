# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture tests: test fixture for the Windows test VM (Windows PowerShell 5.1, elevated). Hardens the
# host so the checker's items turn PASS where the baseline is technically decidable. The posture (administrator)
# and tester accounts used by the tests keep working.
# WARNING: changes this host (renames and disables Administrator, removes admin shares, stops services). Test VM only.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File harden.ps1
# Prints one line per step; exit 0 when every step succeeded, 1 when a step failed (the other steps still run),
# 3 without the test VM marker (nothing is changed).
# The marker file is written by unattend/posture-setup.ps1 at the end of the test image setup; tests/win/unit.ps1
# checks the refusal text below word for word.
if (-not (Test-Path -LiteralPath 'C:\posture-setup.done')) {
    Write-Output 'This fixture changes system settings and runs only in the opsbom test VM (marker C:\posture-setup.done not found).'
    exit 3
}
$ErrorActionPreference = 'Stop'
$script:failed = 0
# Step NAME BLOCK - run BLOCK and print "fixture ok" or "fixture FAIL" with the error; a failure is counted
function Step([string]$Name, [scriptblock]$Block) {
    try { & $Block | Out-Null; Write-Output "  fixture ok   $Name" } catch { $script:failed++; Write-Output "  fixture FAIL $Name : $($_.Exception.Message)" }
}
# SetReg PATH NAME VALUE [TYPE] - set a registry value of TYPE (default DWord), creating the key when missing
function SetReg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}
$server = (Get-CimInstance Win32_OperatingSystem).ProductType -ne 1
$tmp = Join-Path $env:TEMP 'posture-fixture'; New-Item -ItemType Directory -Force -Path $tmp | Out-Null

# the security template is written as UTF-16 with CRLF line endings, the form that secedit reads
Step 'security policy (password, lockout, anonymous lookup, rights)' {
    $inf = @"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordAge = 1
MaximumPasswordAge = 60
MinimumPasswordLength = 12
PasswordComplexity = 1
PasswordHistorySize = 5
LockoutBadCount = 5
ResetLockoutCount = 60
LockoutDuration = 60
ClearTextPassword = 0
LSAAnonymousNameLookup = 0
[Privilege Rights]
SeInteractiveLogonRight = *S-1-5-32-544
SeRemoteShutdownPrivilege = *S-1-5-32-544
[Version]
signature="`$CHICAGO`$"
Revision=1
"@
    $f = Join-Path $tmp 'harden.inf'; Set-Content -LiteralPath $f -Value (($inf -split "`r?`n") -join "`r`n") -Encoding Unicode
    & secedit.exe /configure /db (Join-Path $tmp 'harden.sdb') /cfg $f /areas SECURITYPOLICY USER_RIGHTS /quiet
    if ($LASTEXITCODE -ne 0) { throw "secedit $LASTEXITCODE" }
}
Step 'built-in Administrator renamed and disabled, Guest disabled' {
    $a = Get-LocalUser | Where-Object { $_.SID.Value -like '*-500' }
    if ($a.Name -ne 'hx-admin0') { Rename-LocalUser -InputObject $a -NewName 'hx-admin0' }
    Disable-LocalUser -SID $a.SID
    Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser
}
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Step 'LSA values' {
    SetReg $lsa 'EveryoneIncludesAnonymous' 0; SetReg $lsa 'RestrictAnonymous' 1; SetReg $lsa 'RestrictAnonymousSAM' 1
    SetReg $lsa 'LimitBlankPasswordUse' 1; SetReg $lsa 'LmCompatibilityLevel' 5; SetReg $lsa 'CrashOnAuditFail' 0
}
$sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Step 'logon screen, banner, inactivity limit' {
    SetReg $sys 'DontDisplayLastUserName' 1; SetReg $sys 'ShutdownWithoutLogon' 0; SetReg $sys 'InactivityTimeoutSecs' 600
    SetReg $sys 'LegalNoticeCaption' 'Authorized use only' 'String'; SetReg $sys 'LegalNoticeText' 'This system is for authorized users. Activity is logged.' 'String'
}
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Step 'no autologon, removable media for administrators' {
    SetReg $wl 'AutoAdminLogon' '0' 'String'; Remove-ItemProperty -LiteralPath $wl -Name 'DefaultPassword' -ErrorAction SilentlyContinue
    SetReg $wl 'AllocateDASD' '0' 'String'
}
Step 'key protection, printer drivers, SMB session, default shares' {
    SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography' 'ForceKeyProtection' 2
    SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 1
    $lm = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    SetReg $lm 'EnableForcedLogOff' 1; SetReg $lm 'AutoDisconnect' 15; SetReg $lm 'RestrictNullSessAccess' 1
    SetReg $lm 'AutoShareServer' 0; SetReg $lm 'AutoShareWks' 0
    foreach ($s in @(Get-CimInstance Win32_Share | Where-Object { $_.Type -eq 2147483648 })) { & net.exe share $s.Name /delete /y | Out-Null; if ($LASTEXITCODE) { throw "net share $($s.Name) $LASTEXITCODE" } }
}
Step 'NetBIOS over TCP/IP off' {
    foreach ($a in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True')) { Invoke-CimMethod -InputObject $a -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } | Out-Null }
}
Step 'Remote Desktop: high encryption, 15 minute idle limit, tester in Remote Desktop Users' {
    SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 0
    $tsp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    SetReg $tsp 'MinEncryptionLevel' 3; SetReg $tsp 'MaxIdleTime' 900000
    SetReg $tsp 'fAllowToGetHelp' 0; SetReg $tsp 'fAllowUnsolicited' 0
    Add-LocalGroupMember -SID 'S-1-5-32-555' -Member 'tester' -ErrorAction SilentlyContinue
}
Step 'audit policy per the guide' {
    foreach ($g in @('{0CCE9235-69AE-11D9-BED3-505054503030}', '{0CCE923F-69AE-11D9-BED3-505054503030}', '{0CCE9228-69AE-11D9-BED3-505054503030}',
            '{0CCE923B-69AE-11D9-BED3-505054503030}', '{0CCE9215-69AE-11D9-BED3-505054503030}', '{0CCE922F-69AE-11D9-BED3-505054503030}')) {
        & auditpol.exe /set "/subcategory:$g" /success:enable /failure:enable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol $g $LASTEXITCODE" }
    }
}
Step 'time sync with NTP' {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    SetReg $p 'Type' 'NTP' 'String'; SetReg $p 'NtpServer' 'time.windows.com,0x9' 'String'
    Set-Service W32Time -StartupType Automatic; Start-Service W32Time
}
Step 'event log sizes' { foreach ($l in @('Application', 'Security', 'System')) { SetReg "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$l" 'MaxSize' 33554432 } }
Step 'unneeded services stopped' {
    foreach ($n in @('RemoteRegistry', 'Spooler', 'TrkWks', 'hidserv', 'upnphost', 'WerSvc', 'Browser', 'simptcp')) {
        $s = Get-CimInstance Win32_Service -Filter "Name='$n'"
        if ($s) { Stop-Service -Name $n -Force -ErrorAction SilentlyContinue; Set-Service -Name $n -StartupType Disabled }
    }
}
Step 'DoS protection values' {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    SetReg $p 'SynAttackProtect' 1; SetReg $p 'EnableDeadGWDetect' 0; SetReg $p 'KeepAliveTime' 300000; SetReg $p 'NoNameReleaseOnDemand' 1
}
Step 'firewall on for all profiles' { Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True }
Step 'autorun off for all drives, browser cache emptied' {
    SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
    SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent' 0
}

if ($server) {
    Step 'SNMP: strong community, permitted manager' {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters'
        if (Test-Path "$p\ValidCommunities") { Remove-Item "$p\ValidCommunities" -Recurse -Force }
        SetReg "$p\ValidCommunities" 'Hx-Str0ng-Comm-7' 4
        if (Test-Path "$p\PermittedManagers") { Remove-Item "$p\PermittedManagers" -Recurse -Force }
        SetReg "$p\PermittedManagers" '1' 'localhost' 'String'
        Restart-Service SNMP -Force
    }
    Step 'FTP site: FTPS required, no anonymous, listed addresses only, banner suppressed, no Everyone' {
        $root = 'C:\inetpub\hardftp'
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        & icacls.exe $root /inheritance:r /grant '*S-1-5-32-544:(OI)(CI)(F)' '*S-1-5-18:(OI)(CI)(F)' | Out-Null
        $ac = "$env:SystemRoot\System32\inetsrv\appcmd.exe"
        & $ac add site /name:hardftp /bindings:ftp/*:21: /physicalPath:$root | Out-Null
        & $ac set site hardftp /ftpServer.security.ssl.controlChannelPolicy:SslRequire /ftpServer.security.ssl.dataChannelPolicy:SslRequire /ftpServer.security.authentication.anonymousAuthentication.enabled:false /ftpServer.messages.suppressDefaultBanner:true | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "appcmd site $LASTEXITCODE" }
        & $ac set config hardftp -section:system.ftpServer/security/ipSecurity /allowUnlisted:false "/+[ipAddress='127.0.0.1',allowed='true']" /commit:apphost | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "appcmd ipSecurity $LASTEXITCODE" }
        & $ac set config -section:system.webServer/security/requestFiltering /removeServerHeader:true /commit:apphost | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "appcmd requestFiltering $LASTEXITCODE" }
        $hp = & $ac list config -section:system.webServer/httpProtocol | Out-String
        if ($hp -match 'X-Powered-By') {
            & $ac set config -section:system.webServer/httpProtocol "/-customHeaders.[name='X-Powered-By']" /commit:apphost | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "appcmd X-Powered-By $LASTEXITCODE" }
        }
    }
    Step 'DNS zone: no transfer, no dynamic update' {
        Add-DnsServerPrimaryZone -Name 'hard.test' -ZoneFile 'hard.test.dns' -DynamicUpdate None
        Set-DnsServerPrimaryZone -Name 'hard.test' -SecureSecondaries NoTransfer
    }
} else {
    Step 'PC values: automatic updates notify, remote assistance off' {
        $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
        SetReg $au 'NoAutoUpdate' 0; SetReg $au 'AUOptions' 2
        SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 0
    }
}
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Output "harden fixture: $script:failed step(s) failed"
exit ([int]($script:failed -gt 0))
