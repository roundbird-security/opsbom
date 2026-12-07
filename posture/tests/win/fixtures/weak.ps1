# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture tests: test fixture for the Windows test VM (Windows PowerShell 5.1, elevated). Makes the host
# insecure so the checker's items turn FAIL.
# Plants values that must never reach the output: SNMP community S3cretCommunity99!, autologon password
# PLANTEDAUTOLOGONPW, scheduled task argument PLANTEDTASKARG, Run key argument PLANTEDRUNTOKEN.
# Plants the address 10.20.30.40 (NTP server; on a PC also in an installed program name) that must be masked
# unless -KeepAddresses.
# WARNING: makes this host insecure (admin account, Guest, autologon, open share, firewall off). Test VM only.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File weak.ps1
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
MinimumPasswordAge = 0
MaximumPasswordAge = -1
MinimumPasswordLength = 0
PasswordComplexity = 0
PasswordHistorySize = 0
LockoutBadCount = 0
ClearTextPassword = 1
LSAAnonymousNameLookup = 1
[Privilege Rights]
SeRemoteShutdownPrivilege = *S-1-5-32-544,*S-1-5-32-545
[Version]
signature="`$CHICAGO`$"
Revision=1
"@
    $f = Join-Path $tmp 'weak.inf'; Set-Content -LiteralPath $f -Value (($inf -split "`r?`n") -join "`r`n") -Encoding Unicode
    & secedit.exe /configure /db (Join-Path $tmp 'weak.sdb') /cfg $f /areas SECURITYPOLICY USER_RIGHTS /quiet
    if ($LASTEXITCODE -ne 0) { throw "secedit $LASTEXITCODE" }
}
Step 'Guest enabled' { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Enable-LocalUser }
Step 'extra administrator' {
    # random password per run (never used to log on); the prefix has every character class of the default complexity rule
    $rb = New-Object byte[] 20; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rb)
    $pw = ConvertTo-SecureString ('Wf7!' + (-join ($rb | ForEach-Object { 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'[$_ % 57] }))) -AsPlainText -Force
    New-LocalUser -Name 'weakadmin' -Password $pw -PasswordNeverExpires | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'weakadmin'
}
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Step 'LSA values' {
    SetReg $lsa 'EveryoneIncludesAnonymous' 1; SetReg $lsa 'RestrictAnonymous' 0; SetReg $lsa 'RestrictAnonymousSAM' 0
    SetReg $lsa 'LimitBlankPasswordUse' 0; SetReg $lsa 'LmCompatibilityLevel' 1; SetReg $lsa 'CrashOnAuditFail' 1
}
$sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Step 'logon screen values' {
    SetReg $sys 'DontDisplayLastUserName' 0; SetReg $sys 'ShutdownWithoutLogon' 1
    SetReg $sys 'LegalNoticeCaption' '' 'String'; SetReg $sys 'LegalNoticeText' '' 'String'
    Remove-ItemProperty -LiteralPath $sys -Name 'InactivityTimeoutSecs' -ErrorAction SilentlyContinue
}
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Step 'autologon with stored password, removable media for interactive users' {
    SetReg $wl 'AutoAdminLogon' '1' 'String'; SetReg $wl 'DefaultUserName' 'weakadmin' 'String'; SetReg $wl 'DefaultPassword' 'PLANTEDAUTOLOGONPW' 'String'
    SetReg $wl 'AllocateDASD' '2' 'String'
}
Step 'printer drivers, SMB session' {
    SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers' 0
    $lm = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    SetReg $lm 'EnableForcedLogOff' 0; SetReg $lm 'AutoDisconnect' 60; SetReg $lm 'RestrictNullSessAccess' 0
}
Step 'share open to Everyone' {
    New-Item -ItemType Directory -Force -Path 'C:\weakshare' | Out-Null
    $everyone = (New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')).Translate([System.Security.Principal.NTAccount]).Value
    New-SmbShare -Name 'weakshare' -Path 'C:\weakshare' -FullAccess $everyone | Out-Null
}
Step 'Remote Desktop on, low encryption, no idle limit' {
    SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 0
    SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel' 1
    SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'SecurityLayer' 0
}
Step 'audit policy off for the recommended categories' {
    foreach ($g in @('{0CCE9235-69AE-11D9-BED3-505054503030}', '{0CCE923F-69AE-11D9-BED3-505054503030}', '{0CCE9228-69AE-11D9-BED3-505054503030}',
            '{0CCE923B-69AE-11D9-BED3-505054503030}', '{0CCE9215-69AE-11D9-BED3-505054503030}', '{0CCE922F-69AE-11D9-BED3-505054503030}')) {
        & auditpol.exe /set "/subcategory:$g" /success:disable /failure:disable | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol $g $LASTEXITCODE" }
    }
}
Step 'NTP planted address, sync off' {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    SetReg $p 'NtpServer' '10.20.30.40,0x9' 'String'; SetReg $p 'Type' 'NoSync' 'String'
}
Step 'small Application log' { SetReg 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application' 'MaxSize' 1048576 }
Step 'Everyone on LogFiles' { & icacls.exe "$env:SystemRoot\System32\LogFiles" /grant '*S-1-1-0:(R)' | Out-Null; if ($LASTEXITCODE) { throw "icacls $LASTEXITCODE" } }
Step 'Users on the SAM file' { & icacls.exe "$env:SystemRoot\System32\config\SAM" /grant '*S-1-5-32-545:(R)' | Out-Null; if ($LASTEXITCODE) { throw "icacls $LASTEXITCODE" } }
Step 'Everyone on a home directory' { & icacls.exe "$env:USERPROFILE" /grant '*S-1-1-0:(R)' | Out-Null; if ($LASTEXITCODE) { throw "icacls $LASTEXITCODE" } }
Step 'Remote Registry running' { Set-Service RemoteRegistry -StartupType Automatic; Start-Service RemoteRegistry }
Step 'screen saver without password, 20 minutes (current user)' {
    $d = 'HKCU:\Control Panel\Desktop'
    SetReg $d 'ScreenSaveActive' '1' 'String'; SetReg $d 'SCRNSAVE.EXE' "$env:SystemRoot\System32\scrnsave.scr" 'String'
    SetReg $d 'ScreenSaverIsSecure' '0' 'String'; SetReg $d 'ScreenSaveTimeOut' '1200' 'String'
}
Step 'Public firewall profile off' { Set-NetFirewallProfile -Profile Public -Enabled False }
Step 'scheduled task with a secret argument' {
    $a = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument '/c echo PLANTEDTASKARG'
    Register-ScheduledTask -TaskName 'PostureWeakTask' -Action $a -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) -User 'SYSTEM' | Out-Null
}
Step 'Run key with a secret argument' { SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' 'PostureWeak' 'C:\weak\agent.exe --token PLANTEDRUNTOKEN' 'String' }
Step 'system DSN' { SetReg 'HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources' 'WeakDSN' 'SQL Server' 'String' }

if ($server) {
    Step 'SNMP default and secret communities, any host' {
        $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters'
        SetReg "$p\ValidCommunities" 'public' 4; SetReg "$p\ValidCommunities" 'S3cretCommunity99!' 4
        if (Test-Path "$p\PermittedManagers") { Remove-Item "$p\PermittedManagers" -Recurse -Force }
        Restart-Service SNMP -Force
    }
    Step 'FTP site: anonymous, no SSL, Everyone, any address, default banner' {
        New-Item -ItemType Directory -Force -Path 'C:\inetpub\weakftp' | Out-Null
        & icacls.exe 'C:\inetpub\weakftp' /grant '*S-1-1-0:(OI)(CI)(M)' | Out-Null
        $ac = "$env:SystemRoot\System32\inetsrv\appcmd.exe"
        & $ac add site /name:weakftp /bindings:ftp/*:21: /physicalPath:C:\inetpub\weakftp | Out-Null
        & $ac set site weakftp /ftpServer.security.ssl.controlChannelPolicy:SslAllow /ftpServer.security.ssl.dataChannelPolicy:SslAllow /ftpServer.security.authentication.anonymousAuthentication.enabled:true | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "appcmd $LASTEXITCODE" }
        Restart-Service FTPSVC -Force
    }
    Step 'DNS zone: transfer to any server, nonsecure updates' {
        Add-DnsServerPrimaryZone -Name 'weak.test' -ZoneFile 'weak.test.dns' -DynamicUpdate NonsecureAndSecure
        Set-DnsServerPrimaryZone -Name 'weak.test' -SecureSecondaries TransferAnyServer
    }
} else {
    Step 'PC values: recovery console autologon, browser cache kept, automatic updates off, autorun on, remote assistance on' {
        SetReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel' 1
        SetReg 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent' 1
        SetReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' 'NoAutoUpdate' 1
        Remove-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -ErrorAction SilentlyContinue
        SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp' 1
        SetReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowUnsolicited' 1
    }
    Step 'commercial messenger entry' {
        SetReg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PostureKakao' 'DisplayName' 'KakaoTalk (relay 10.20.30.40)' 'String'
    }
}
Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
Write-Output "weak fixture: $script:failed step(s) failed"
exit ([int]($script:failed -gt 0))
