# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture tests: test helper for the Windows test VM (Windows PowerShell 5.1, elevated). Writes a sorted
# text digest of the security state the checker reads, so that a digest taken before and one taken after a run
# show whether the run changed any of it.
# Covers: security policy (all areas), audit policy, registry values of the settings checked, Group Policy
# registry trees, service start modes, shares and share permissions, local users and the members of the
# privileged groups, firewall profiles, ACLs (SDDL) of the directories and files the checker reads,
# scheduled tasks, IIS configuration hash, DNS zone settings.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File state-digest.ps1 -Out C:\path\digest.txt
# Writes OUT (UTF-8 without BOM) and uses a temporary directory under TEMP for the policy exports, removed at
# the end. Prints the number of digest lines. Errors are reported and do not stop the remaining sections
# (ErrorActionPreference Continue).
param([Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Continue'
$lines = New-Object System.Collections.Generic.List[string]
function Add([string]$s) { $lines.Add($s) }
# Hash TEXT - "sha256:<hex>" of the UTF-8 text. Secrets (stored passwords, SNMP communities, task arguments) are
# recorded this way: still compared, never shown. tests/win/unit.ps1 loads this function by its name.
function Hash([string]$s) { $h = [System.Security.Cryptography.SHA256]::Create(); try { 'sha256:' + [BitConverter]::ToString($h.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($s))).Replace('-', '') } finally { $h.Dispose() } }
$tmp = Join-Path $env:TEMP ("digest-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null

# security policy and audit policy (header lines of the export that carry no setting are left out)
$cfg = Join-Path $tmp 'sec.inf'
& secedit.exe /export /cfg $cfg /log (Join-Path $tmp 'sec.log') /quiet | Out-Null
foreach ($l in (Get-Content -LiteralPath $cfg -Encoding Unicode -ErrorAction SilentlyContinue)) { if ($l -notmatch '^(Unicode|signature|Revision)=') { Add "secpol $l" } }
$csv = Join-Path $tmp 'audit.csv'
& auditpol.exe /backup "/file:$csv" | Out-Null
foreach ($l in (Get-Content -LiteralPath $csv -ErrorAction SilentlyContinue | Select-Object -Skip 1)) { $p = $l -split ','; if ($p.Count -ge 7) { Add "audit $($p[3]) $($p[-1])" } }

# registry values (non-recursive keys) and recursive policy trees
# values that Windows changes by itself while running are left out
$volatile = '^(LastLogOffEndTimePerfCounter|ShutdownFlags|AutoLogonSID|LastUsedUsername|PreCreateKnownFolders|DhcpIPAddress|DhcpServer|Lease.*|T1|T2|DhcpSubnetMask.*|DhcpDefaultGateway|DhcpNameServer|DhcpDomain|NV Hostname|Hostname|AddressType|IsServerNapAware|DhcpConnForceBroadcastFlag|DhcpGatewayHardware.*)$'
$keys = @(
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters',
    'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server', 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp',
    'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance', 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters',
    'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers',
    'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application', 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Security', 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\System',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities', 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile',
    'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile',
    'HKCU:\Control Panel\Desktop', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run')
# HKCU is the profile of the account that runs this script. Values are read without expanding environment
# variables; binary values as hex, multi-string values joined with |.
foreach ($k in $keys) {
    try { $item = Get-Item -LiteralPath $k -ErrorAction Stop } catch { Add "reg $k <absent>"; continue }
    foreach ($n in ($item.GetValueNames() | Sort-Object)) {
        if ($n -match $volatile) { continue }
        $v = $item.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
        if ($v -is [byte[]]) { $v = [BitConverter]::ToString($v) } elseif ($v -is [array]) { $v = $v -join '|' }
        if ($n -match 'Password') { $v = Hash ([string]$v) }
        if ($k -like '*\SNMP\Parameters\ValidCommunities') { $n = Hash $n }
        Add "reg $k [$n]=$v"
    }
}
foreach ($root in @('HKLM:\SOFTWARE\Policies', 'HKCU:\Software\Policies')) {
    foreach ($item in @(Get-ChildItem -LiteralPath $root -Recurse -ErrorAction SilentlyContinue)) {
        foreach ($n in ($item.GetValueNames() | Sort-Object)) { Add "pol $($item.Name) [$n]=$($item.GetValue($n))" }
    }
}

# services, shares, accounts, groups, firewall
foreach ($s in (Get-CimInstance Win32_Service | Sort-Object Name)) { Add "svc $($s.Name) start=$($s.StartMode)" }
foreach ($s in (Get-CimInstance Win32_Share | Sort-Object Name)) {
    Add "share $($s.Name) $($s.Path) $($s.Type)"
    foreach ($a in @(Get-SmbShareAccess -Name $s.Name -ErrorAction SilentlyContinue)) { Add "shareacl $($s.Name) $($a.AccountName) $($a.AccessControlType) $($a.AccessRight)" }
}
foreach ($u in (Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Sort-Object SID)) { Add "user $($u.SID) $($u.Name) disabled=$($u.Disabled) pwreq=$($u.PasswordRequired)" }
foreach ($g in @('S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-545')) {
    $grp = Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='$g'"
    foreach ($m in @(Get-CimAssociatedInstance -InputObject $grp -Association Win32_GroupUser | Sort-Object SID)) { Add "group $g $($m.SID)" }
}
foreach ($p in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) { Add "fw $($p.Name) enabled=$($p.Enabled) in=$($p.DefaultInboundAction)" }

# ACLs of what the checker reads
$paths = @("$env:SystemRoot\System32\config", "$env:SystemRoot\System32\config\SAM", "$env:SystemRoot\System32\LogFiles", "$env:SystemRoot\System32\winevt\Logs",
    "$env:SystemDrive\Users", "$env:SystemDrive\inetpub", "$env:SystemRoot\System32\inetsrv\config\applicationHost.config")
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
    $pp = [Environment]::ExpandEnvironmentVariables([string]$k.GetValue('ProfileImagePath')); if ($pp -and $k.PSChildName -like 'S-1-5-21-*') { $paths += $pp }
}
$ah = "$env:SystemRoot\System32\inetsrv\config\applicationHost.config"
if (Test-Path -LiteralPath $ah) {
    Add "iis sha256 $((Get-FileHash -LiteralPath $ah -Algorithm SHA256).Hash)"
    try { foreach ($v in ([xml](Get-Content -LiteralPath $ah -Raw)).SelectNodes('//virtualDirectory/@physicalPath')) { $paths += [Environment]::ExpandEnvironmentVariables($v.Value) } } catch { Add 'iis unreadable' }
}
foreach ($p in ($paths | Sort-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $p)) { Add "acl $p <absent>"; continue }
    try { Add "acl $p $((Get-Acl -LiteralPath $p -ErrorAction Stop).Sddl)" } catch { Add "acl $p <unreadable>" }
}

# scheduled tasks and DNS zones
foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Sort-Object TaskPath, TaskName)) { Add "task $($t.TaskPath)$($t.TaskName) $(($t.Actions | ForEach-Object { $_.Execute + ' ' + $(if ($_.Arguments) { Hash ([string]$_.Arguments) }) }) -join ';')" }
foreach ($z in @(Get-CimInstance -Namespace root/MicrosoftDNS -ClassName MicrosoftDNS_Zone -ErrorAction SilentlyContinue | Sort-Object Name)) { Add "dns $($z.Name) type=$($z.ZoneType) xfr=$($z.SecureSecondaries) upd=$($z.AllowUpdate)" }

Remove-Item -LiteralPath $tmp -Recurse -Force
[System.IO.File]::WriteAllLines($Out, [string[]]($lines | Sort-Object), (New-Object System.Text.UTF8Encoding($false)))
Write-Output "digest lines: $($lines.Count)"
