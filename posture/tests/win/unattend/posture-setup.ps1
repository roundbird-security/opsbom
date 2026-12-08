# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture tests: test-only first-logon setup of a posture Windows base image (run by autounattend
# FirstLogonCommands as the local administrator "posture"; Windows PowerShell 5.1).
# Makes the image reachable for the test harness and nothing else: user "tester", OpenSSH Server with key
# login, server roles the checker inspects (IIS, FTP, DNS, SNMP), optional Korean language, automatic
# updates off. Security settings are left at the OS defaults; fixtures change them per test run.
# posture logs in with ProgramData\ssh\administrators_authorized_keys; tester logs in with
# the standard per-user file %USERPROFILE%\.ssh\authorized_keys (the profile is created first, so
# C:\Users\tester is the real profile directory).
# Seed CD layout: posture-setup.ps1, posture-config.txt (key=value: role=server|client, lang=ko-KR|en,
# tester_password), id_ed25519.pub
# Writes the transcript C:\posture-setup.log; on success the marker C:\posture-setup.done (the fixtures refuse
# to run without it) and a shutdown in 20 seconds; on failure C:\posture-setup.failed with the error.
param([string]$Seed = 'D:\')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
Start-Transcript -Path 'C:\posture-setup.log' -Append | Out-Null
$cfg = @{}
Get-Content (Join-Path $Seed 'posture-config.txt') | ForEach-Object { if ($_ -match '^\s*([A-Za-z_]+)=(.*)$') { $cfg[$Matches[1]] = $Matches[2] } }
$pub = (Get-Content (Join-Path $Seed 'id_ed25519.pub') -Raw).Trim()

# Step NAME BODY - run BODY up to 3 times, 30 seconds apart; the third failure is thrown to the outer catch
function Step([string]$Name, [scriptblock]$Body) {
    Write-Output ("=== {0} {1}" -f (Get-Date -Format s), $Name)
    for ($i = 1; $i -le 3; $i++) {
        try { & $Body; return } catch {
            Write-Output ("attempt {0} failed: {1}" -f $i, $_.Exception.Message)
            if ($i -eq 3) { throw } ; Start-Sleep -Seconds 30
        }
    }
}
# Clear-AutoLogon - turn off the automatic logon that autounattend set up for this first logon and remove its
# stored password and count
function Clear-AutoLogon {
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty $wl -Name AutoAdminLogon -Value '0'
    foreach ($n in 'DefaultPassword', 'AutoLogonCount') { Remove-ItemProperty $wl -Name $n -ErrorAction SilentlyContinue }
}
# Set-OwnerOnlyAcl PATH READERS - replace the ACL of PATH, inheritance off: full control for SYSTEM and
# Administrators, read for READERS (OpenSSH ignores administrators_authorized_keys when anyone else has access)
function Set-OwnerOnlyAcl([string]$Path, [string[]]$Readers) {
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'Allow')))
    }
    foreach ($r in $Readers) { $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($r, 'Read', 'Allow'))) }
    Set-Acl -Path $Path -AclObject $acl
}

try {
    Clear-AutoLogon
    # Korean first: its settings are copied to the default profile, from which tester's profile is created
    if ($cfg['lang'] -eq 'ko-KR') {
        Step 'Korean language' {
            $lof = Get-PSDrive -PSProvider FileSystem | ForEach-Object { Join-Path $_.Root 'LanguagesAndOptionalFeatures' } | Where-Object { Test-Path $_ } | Select-Object -First 1
            if ($lof) {
                $cab = Get-ChildItem $lof -Filter '*Language-Pack_x64_ko-kr.cab' | Select-Object -First 1
                if (-not $cab) { throw "no ko-kr language pack in $lof" }
                & dism.exe /online /Add-Package "/PackagePath:$($cab.FullName)" /NoRestart /Quiet
                if ($LASTEXITCODE -notin 0, 3010) { throw "dism exit $LASTEXITCODE" }
            } elseif (Get-Command Install-Language -ErrorAction SilentlyContinue) {
                Install-Language -Language ko-KR | Out-Null
            } else { throw 'no source for the Korean language pack' }
            $xml = @'
<gs:GlobalizationServices xmlns:gs="urn:longhornGlobalizationUnattend">
  <gs:UserList><gs:User UserID="Current" CopySettingsToDefaultUserAcct="true" CopySettingsToSystemAcct="true"/></gs:UserList>
  <gs:MUILanguagePreferences><gs:MUILanguage Value="ko-KR"/><gs:MUIFallback Value="en-US"/></gs:MUILanguagePreferences>
  <gs:SystemLocale Name="ko-KR"/>
  <gs:UserLocale><gs:Locale Name="ko-KR" SetAsCurrent="true"/></gs:UserLocale>
</gs:GlobalizationServices>
'@
            Set-Content -Path 'C:\Windows\Temp\posture-intl.xml' -Value $xml -Encoding UTF8
            # rundll32 applies the file synchronously (control.exe returns at once and would race the cleanup)
            $p = Start-Process -FilePath rundll32.exe -ArgumentList 'shell32.dll,Control_RunDLL intl.cpl,,/f:"C:\Windows\Temp\posture-intl.xml"' -Wait -PassThru
            if ($p.ExitCode -ne 0) { throw "intl.cpl exit $($p.ExitCode)" }
            Set-WinSystemLocale -SystemLocale ko-KR
            # The language pack is only pending until the next boot, and intl.cpl then ignores it as a UI
            # language. Write the preferred UI language directly for this user, the system and new profiles.
            $ui = 'PreferredUILanguages'
            Set-ItemProperty 'HKCU:\Control Panel\Desktop' -Name $ui -Value @('ko-KR') -Type MultiString
            Set-ItemProperty 'Registry::HKEY_USERS\.DEFAULT\Control Panel\Desktop' -Name $ui -Value @('ko-KR') -Type MultiString
            if (-not (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Control\MUI\Settings')) { New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\MUI\Settings' | Out-Null }
            Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\MUI\Settings' -Name $ui -Value @('ko-KR') -Type MultiString
            & reg.exe load 'HKU\PostureDefault' 'C:\Users\Default\NTUSER.DAT' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'cannot load the default user hive' }
            try {
                Set-ItemProperty 'Registry::HKEY_USERS\PostureDefault\Control Panel\Desktop' -Name $ui -Value @('ko-KR') -Type MultiString
            } finally {
                # registry handles that PowerShell still holds on the hive keep reg unload from succeeding
                [GC]::Collect(); [GC]::WaitForPendingFinalizers()
                & reg.exe unload 'HKU\PostureDefault' | Out-Null
            }
            Remove-Item 'C:\Windows\Temp\posture-intl.xml' -ErrorAction SilentlyContinue
        }
    }
    Step 'tester user' {
        $pw = ConvertTo-SecureString $cfg['tester_password'] -AsPlainText -Force
        if (-not (Get-LocalUser -Name tester -ErrorAction SilentlyContinue)) {
            New-LocalUser -Name tester -Password $pw -FullName tester -Description 'posture test user' | Out-Null
            Add-LocalGroupMember -SID 'S-1-5-32-545' -Member tester
        }
        # create the profile now so that C:\Users\tester is the real profile directory
        $cred = New-Object System.Management.Automation.PSCredential('tester', $pw)
        Start-Process -FilePath cmd.exe -ArgumentList '/c', 'exit' -Credential $cred -LoadUserProfile -Wait -WorkingDirectory 'C:\'
    }
    Step 'OpenSSH Server' {
        if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
            $cap = Get-WindowsCapability -Online | Where-Object { $_.Name -like 'OpenSSH.Server*' } | Select-Object -First 1
            Add-WindowsCapability -Online -Name $cap.Name | Out-Null
        }
        # the first start creates the host keys and the default sshd_config edited below
        Start-Service sshd; Stop-Service sshd
        Set-Service sshd -StartupType Automatic
        $d = 'C:\ProgramData\ssh'
        Set-Content -Path "$d\administrators_authorized_keys" -Value $pub -Encoding Ascii
        Set-OwnerOnlyAcl "$d\administrators_authorized_keys" @()
        # newer builds (Server 2025, Windows 11 24H2) ship "AllowGroups administrators "openssh users""
        $og = Get-LocalGroup -Name 'OpenSSH Users' -ErrorAction SilentlyContinue
        if ($og -and -not (Get-LocalGroupMember -Group $og -Member tester -ErrorAction SilentlyContinue)) { Add-LocalGroupMember -Group $og -Member tester }
        $sid = (Get-LocalUser tester).SID.Value
        $prof = (Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $sid }).LocalPath
        New-Item -ItemType Directory -Force -Path "$prof\.ssh" | Out-Null
        Set-Content -Path "$prof\.ssh\authorized_keys" -Value $pub -Encoding Ascii
        & icacls.exe "$prof\.ssh\authorized_keys" /inheritance:r /grant 'tester:F' '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
        & icacls.exe "$prof\.ssh\authorized_keys" /setowner tester | Out-Null
        $conf = Get-Content "$d\sshd_config"
        $conf = $conf | ForEach-Object { if ($_ -match '^#?PasswordAuthentication\s') { 'PasswordAuthentication no' } else { $_ } }
        Set-Content -Path "$d\sshd_config" -Value $conf -Encoding Ascii
        # Server 2025 ships the rule disabled; make sure it exists and is enabled on every profile
        if (Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue) {
            Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -Enabled True -Profile Any -Action Allow
        } else {
            New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled True -Profile Any -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 | Out-Null
        }
        Start-Service sshd
    }
    if ($cfg['role'] -eq 'server') {
        Step 'server roles' {
            Install-WindowsFeature -Name Web-Server, Web-Ftp-Server, DNS, SNMP-Service -IncludeManagementTools | Out-Null
            Set-Service FTPSVC -StartupType Automatic; Start-Service FTPSVC
        }
    }
    Step 'automatic updates off' {
        $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
        New-Item -Path $au -Force | Out-Null
        Set-ItemProperty $au -Name NoAutoUpdate -Value 1 -Type DWord
    }
    Clear-AutoLogon
    Set-Content -Path 'C:\posture-setup.done' -Value (Get-Date -Format s) -Encoding Ascii
    Stop-Transcript | Out-Null
    & shutdown.exe /s /t 20 /f /d p:4:1
} catch {
    Write-Output ("SETUP FAILED: {0}" -f $_.Exception.Message)
    Set-Content -Path 'C:\posture-setup.failed' -Value $_.Exception.Message -Encoding Ascii
    Stop-Transcript | Out-Null
}
