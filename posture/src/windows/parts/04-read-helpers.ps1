# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
# ---------------------------------------------------------------- read helpers
# RegGet PATH NAME - the value, $null when it cannot be read; in an item, access denied stops the item as MANUAL.
# Denied is kept apart from absent because callers read $null as "not set" and use the OS default; outside an
# item ($global:R not set, as in Get-Facts) denied also returns $null.
function RegGet([string]$Path, [string]$Name) {
    try {
        $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return $p.$Name
    } catch {
        $denied = $_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception -is [System.Security.SecurityException] -or $_.Exception -is [System.UnauthorizedAccessException]
        if ($denied -and $null -ne $global:R) { Unreadable "access to the registry value $Name under $Path was denied (run elevated)" }
        return $null
    }
}
# RegNames PATH - value names of a key (the unnamed default value left out), $null when the key cannot be read.
# The leading comma in "return , @(...)" (here and below) returns the array as one object: without it the
# pipeline unrolls an empty array to $null and a one-element array to its element.
function RegNames([string]$Path) {
    try {
        $k = Get-Item -LiteralPath $Path -ErrorAction Stop
        return , @($k.GetValueNames() | Where-Object { $_ -ne '' })
    } catch { return $null }
}
# RegKeyExists PATH - $false also when the key cannot be read
function RegKeyExists([string]$Path) { try { return [bool](Test-Path -LiteralPath $Path -ErrorAction Stop) } catch { return $false } }

# PolGet POLICYPATH PATH NAME - a Group Policy value wins over the local value; returns @{Value; Source} with
# Source 'policy', 'local' or 'not set'; an empty path is skipped
function PolGet([string]$PolPath, [string]$Path, [string]$Name) {
    if ($PolPath) {
        $v = RegGet $PolPath $Name
        if ($null -ne $v) { return @{ Value = $v; Source = 'policy' } }
    }
    if ($Path) {
        $v = RegGet $Path $Name
        if ($null -ne $v) { return @{ Value = $v; Source = 'local' } }
    }
    return @{ Value = $null; Source = 'not set' }
}
# SrcNote SOURCE - evidence suffix for a value read from a policy key (Group Policy on a domain member)
function SrcNote([string]$Source) {
    if ($Source -eq 'policy') { if ($FACTS.DomainJoined) { return ' (Group Policy)' } else { return ' (policy key)' } }
    return ''
}

# AsInt VALUE [DEFAULT] - VALUE as a 64-bit integer; DEFAULT when it is $null or not an integer
function AsInt($v, $Default = -999999) {
    if ($null -eq $v) { return $Default }
    $n = 0L
    if ([long]::TryParse(([string]$v).Trim(), [ref]$n)) { return $n }
    return $Default
}

# SecPol SECTION KEY - a value of the security policy export; $null when the export failed or has no such key
function SecPol([string]$Section, [string]$Key) {
    if (-not $FACTS.SecPolOk) { return $null }
    $k = "$Section|$Key"
    if ($FACTS.SecPol.ContainsKey($k)) { return $FACTS.SecPol[$k] }
    return $null
}

# SidName SID - account name of a SID (the SID itself when it cannot be translated); "name:X" from NameSid
# gives X back. On a domain member the translation may query a domain controller.
function SidName([string]$Sid) {
    if ($Sid -like 'name:*') { return $Sid.Substring(5) }
    try { return (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { return $Sid }
}
# NameSid NAME - SID of an account name; "name:NAME" when it cannot be translated (never equal to a real SID)
function NameSid([string]$Name) {
    try { return (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { return "name:$Name" }
}

# RightSids PRIVILEGE - SIDs holding a user right, from the security policy export (an entry there is
# either *SID or an account name, which is translated with NameSid)
function RightSids([string]$Priv) {
    # an absent right means "held by nobody" only when the export had the user rights section
    if (-not $FACTS.SecPolRights) { Unreadable 'The security policy export has no user rights section; check the user rights manually' }
    $v = SecPol 'Privilege Rights' $Priv
    if (-not $v) { return @() }
    foreach ($t in ($v -split ',')) {
        $t = $t.Trim()
        if (-not $t) { continue }
        if ($t.StartsWith('*')) { $t.Substring(1) } else { NameSid $t }
    }
}

# NeedElevated / NeedSecPol - $true after res MANUAL when the item cannot run without elevation / without
# the security policy export; usage: if (NeedSecPol) { return }
function NeedElevated {
    if ($FACTS.Elevated) { return $false }
    res 'MANUAL' 'Needs an elevated administrator (run from an elevated prompt)'
    return $true
}
function NeedSecPol {
    if ($FACTS.SecPolOk) { return $false }
    if (-not $FACTS.Elevated) { res 'MANUAL' 'Needs an elevated administrator to read the security policy' }
    else { res 'MANUAL' ('The security policy could not be exported: ' + $FACTS.SecPolError) }
    return $true
}

# Unreadable WHAT - stop the item as MANUAL (a value that could not be read is never PASS): throws a
# "posture-manual: " message that Invoke-PostureItem turns into the MANUAL summary
function Unreadable([string]$What) { throw "posture-manual: $What" }
# Svc NAME - the service record (Name, State, StartMode, DisplayName) from the list read once in Get-Facts,
# $null when not installed; stops the item as MANUAL when the list could not be read
function Svc([string]$Name) {
    if (-not $FACTS.ServicesOk) { Unreadable 'the service list could not be read (standard users signed in over the network cannot open the service manager; run elevated)' }
    $k = $Name.ToLowerInvariant()
    if ($FACTS.Services.ContainsKey($k)) { return $FACTS.Services[$k] }
    return $null
}
function SvcRunning([string]$Name) { $s = Svc $Name; return ($null -ne $s -and $s.State -eq 'Running') }
# SvcText NAME - evidence line with the state and start mode of a service
function SvcText([string]$Name) {
    $s = Svc $Name
    if ($null -eq $s) { return "service ${Name}: not installed" }
    return "service ${Name}: $($s.State), start $($s.StartMode)"
}

# PwPolicy - password and lockout policy: the security policy export when elevated, else the SAM account policy
# (readable without elevation; complexity and reversible encryption are not available there, so they stay $null).
# Ages in days, lockout times in minutes, -1 = never; Source is '' when neither could be read.
# The SAM values are seconds; a negative value or one of 2^32-1 or more stands for "never".
function PwPolicy {
    $p = @{ Source = ''; MinAge = $null; MaxAge = $null; MinLen = $null; History = $null; Complexity = $null; ClearText = $null
            LockCount = $null; LockDuration = $null; LockReset = $null }
    if ($FACTS.SecPolOk) {
        $p.Source = 'security policy'
        $p.MinAge = AsInt (SecPol 'System Access' 'MinimumPasswordAge') $null
        $p.MaxAge = AsInt (SecPol 'System Access' 'MaximumPasswordAge') $null
        $p.MinLen = AsInt (SecPol 'System Access' 'MinimumPasswordLength') $null
        $p.History = AsInt (SecPol 'System Access' 'PasswordHistorySize') $null
        $p.Complexity = AsInt (SecPol 'System Access' 'PasswordComplexity') $null
        $p.ClearText = AsInt (SecPol 'System Access' 'ClearTextPassword') $null
        $p.LockCount = AsInt (SecPol 'System Access' 'LockoutBadCount') $null
        $p.LockDuration = AsInt (SecPol 'System Access' 'LockoutDuration') $null
        $p.LockReset = AsInt (SecPol 'System Access' 'ResetLockoutCount') $null
        return $p
    }
    try {
        $c = [ADSI]("WinNT://" + $env:COMPUTERNAME + ",computer")
        $sec = { param($v) if ($null -eq $v) { return $null }; $n = [double]$v; if ($n -lt 0 -or $n -ge 4294967295) { return -1 }; return $n }
        $p.Source = 'SAM account policy'
        $p.MinLen = [int]$c.MinPasswordLength.Value
        $p.History = [int]$c.PasswordHistoryLength.Value
        $v = & $sec $c.MaxPasswordAge.Value; if ($null -ne $v) { if ($v -lt 0) { $p.MaxAge = -1 } else { $p.MaxAge = [long][math]::Floor($v / 86400) } }
        $v = & $sec $c.MinPasswordAge.Value; if ($null -ne $v) { if ($v -lt 0) { $p.MinAge = -1 } else { $p.MinAge = [long][math]::Floor($v / 86400) } }
        $p.LockCount = [int]$c.MaxBadPasswordsAllowed.Value
        $v = & $sec $c.AutoUnlockInterval.Value; if ($null -ne $v) { if ($v -lt 0) { $p.LockDuration = -1 } else { $p.LockDuration = [long][math]::Floor($v / 60) } }
        $v = & $sec $c.LockoutObservationInterval.Value; if ($null -ne $v) { if ($v -lt 0) { $p.LockReset = -1 } else { $p.LockReset = [long][math]::Floor($v / 60) } }
    } catch { $p.Source = '' }
    return $p
}

# AclRules PATH - explicit and inherited access rules as objects with Sid, Allow, Rights; $null when the ACL cannot
# be read. Identities are requested as SIDs, so no account name is looked up.
function AclRules([string]$Path) {
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $out = @()
        foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            $out += [pscustomobject]@{ Sid = $r.IdentityReference.Value; Allow = ($r.AccessControlType -eq 'Allow'); Rights = [string]$r.FileSystemRights }
        }
        return , $out
    } catch { return $null }
}
# EveryoneAces PATH - "path: Everyone <rights>" lines for allow entries of Everyone; $null when unreadable
function EveryoneAces([string]$Path) {
    $rules = AclRules $Path
    if ($null -eq $rules) { return $null }
    $hits = @()
    foreach ($r in $rules) { if ($r.Allow -and $r.Sid -eq $SID_EVERYONE) { $hits += "${Path}: Everyone $($r.Rights)" } }
    return , $hits
}
# ScanEveryone PATHS - Everyone allow entries on the paths (with -Full also on the first 5,000 entries below
# each path; directories below that cannot be listed are skipped); returns @{Hits; Unreadable; Checked}
function ScanEveryone([string[]]$Paths) {
    $res = @{ Hits = @(); Unreadable = @(); Checked = 0 }
    foreach ($p in $Paths) {
        $targets = @($p)
        if ($FULL) {
            try { $targets += @(Get-ChildItem -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -First 5000 | ForEach-Object { $_.FullName }) } catch { $null = $_ }
        }
        foreach ($t in $targets) {
            $h = EveryoneAces $t
            $res.Checked++
            if ($null -eq $h) { $res.Unreadable += $t } else { $res.Hits += $h }
        }
    }
    return $res
}

# GroupMembers SID - members of a local group given by SID, as objects with Sid, Name, Local, Disabled;
# $null when the group cannot be read
function GroupMembers([string]$GroupSid) {
    $g = Get-CimInstance -ClassName Win32_Group -Filter "LocalAccount=True AND SID='$GroupSid'" -ErrorAction SilentlyContinue
    $out = @()
    if ($null -eq $g) {
        # WMI is not available to standard users signed in over the network; the SAM API is
        try { $lm = @(Get-LocalGroupMember -SID $GroupSid -ErrorAction Stop) } catch { return $null }
        foreach ($m in $lm) {
            $dis = $false
            if ([string]$m.PrincipalSource -eq 'Local' -and [string]$m.ObjectClass -match 'User') { try { $dis = -not (Get-LocalUser -SID $m.SID -ErrorAction Stop).Enabled } catch { $dis = $false } }
            $out += [pscustomobject]@{ Sid = [string]$m.SID.Value; Name = [string]$m.Name; Local = ([string]$m.PrincipalSource -eq 'Local'); Disabled = $dis }
        }
        return , $out
    }
    foreach ($m in @(Get-CimAssociatedInstance -InputObject $g -Association Win32_GroupUser -ErrorAction SilentlyContinue)) {
        $sid = $m.SID
        $out += [pscustomobject]@{ Sid = $sid; Name = ($m.Domain + '\' + $m.Name); Local = [bool]$m.LocalAccount; Disabled = [bool]$m.Disabled }
    }
    return , $out
}

# LocalUsers - local accounts from WMI, else from the SAM API with the same property names (Name, SID,
# Disabled); empty when neither can be read
function LocalUsers {
    $u = @(Get-CimInstance -ClassName Win32_UserAccount -Filter "LocalAccount=True" -ErrorAction SilentlyContinue)
    if ($u.Count -gt 0) { return $u }
    try { return @(Get-LocalUser -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.Name; SID = $_.SID.Value; Disabled = -not $_.Enabled } }) } catch { return @() }
}
function Rid([string]$Sid) { return ($Sid -split '-')[-1] }

# UserHives - SIDs of the loaded user registry hives (profiles of signed-in users; S-1-5-21 local and domain
# accounts, S-1-12-1 Microsoft Entra accounts; the _Classes hives are left out); the caller may lack access to some
function UserHives {
    try {
        return @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop | ForEach-Object { $_.PSChildName } |
            Where-Object { $_ -match '^S-1-(5-21|12-1)-[0-9-]+$' })
    } catch { return @() }
}

# IIS configuration (applicationHost.config) as XML; $null when IIS is not installed, 'unreadable' when access fails
function IisConfig {
    $p = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $p)) { return $null }
    try { return [xml](Get-Content -LiteralPath $p -Raw -ErrorAction Stop) } catch { return 'unreadable' }
}
# XAttr NODE XPATH - value of the attribute or node at XPATH below NODE; $null when NODE or the match is absent
function XAttr($Node, [string]$XPath) {
    if ($null -eq $Node) { return $null }
    $n = $Node.SelectSingleNode($XPath)
    if ($null -eq $n) { return $null }
    return $n.Value
}
# FtpSites XML - IIS sites with an ftp binding
function FtpSites($x) { return @($x.SelectNodes("/configuration/system.applicationHost/sites/site[bindings/binding/@protocol='ftp']")) }
# FtpSetting XML SITE XPATH DEFAULT - site value, else siteDefaults value, else the schema default
function FtpSetting($x, $site, [string]$XPath, [string]$Default) {
    $v = XAttr $site $XPath
    if ($null -ne $v) { return $v }
    $v = XAttr ($x.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults')) $XPath
    if ($null -ne $v) { return $v }
    return $Default
}
# FtpRoot SITE - physical path of the site's root virtual directory, environment variables expanded ('' when not set)
function FtpRoot($site) { return [Environment]::ExpandEnvironmentVariables([string](XAttr $site "application[@path='/']/virtualDirectory[@path='/']/@physicalPath")) }

# FtpState - @{InUse; Why; X; Sites}: in use when the FTP service runs and an FTP site is configured; Why is the
# NA reason, or 'unreadable' when the IIS configuration cannot be read; X is the parsed configuration
function FtpState {
    $st = @{ InUse = $false; Why = ''; X = $null; Sites = @() }
    if (-not (SvcRunning 'FTPSVC')) { $st.Why = (SvcText 'FTPSVC'); return $st }
    $x = IisConfig
    if ($null -eq $x) { $st.Why = 'FTP service runs but IIS configuration is missing'; return $st }
    if ($x -is [string]) { $st.Why = 'unreadable'; return $st }
    $st.X = $x
    $st.Sites = FtpSites $x
    if ($st.Sites.Count -eq 0) { $st.Why = 'FTP service runs but no FTP site is configured'; return $st }
    $st.InUse = $true
    return $st
}

function SnmpParams { return 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters' }
# DnsZones - primary zones of the DNS Server service (ZoneType 1) without auto-created zones and TrustAnchors;
# throws when the DNS WMI namespace cannot be read, so callers catch it
function DnsZones {
    return @(Get-CimInstance -Namespace 'root/MicrosoftDNS' -ClassName MicrosoftDNS_Zone -ErrorAction Stop |
        Where-Object { $_.ZoneType -eq 1 -and -not $_.AutoCreated -and $_.Name -ne 'TrustAnchors' })
}

# RdpEnabled - $true when fDenyTSConnections is 0 (policy key first, local value next; unset counts as 1)
function RdpEnabled {
    $v = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
    return ((AsInt $v.Value 1) -eq 0)
}

function DaysSince($Date) { return [int][math]::Floor(((Get-Date) - $Date).TotalDays) }

# Screen lock state per loaded user hive: list of @{Sid; Ok; Text}
function ScreenSaverUsers {
    $out = @()
    foreach ($sid in (UserHives)) {
        $pol = "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
        $loc = "Registry::HKEY_USERS\$sid\Control Panel\Desktop"
        if (-not (RegKeyExists $loc) -and -not (RegKeyExists $pol)) { continue }
        $act = PolGet $pol $loc 'ScreenSaveActive'
        $exe = PolGet $pol $loc 'SCRNSAVE.EXE'
        $sec = PolGet $pol $loc 'ScreenSaverIsSecure'
        $tmo = PolGet $pol $loc 'ScreenSaveTimeOut'
        $t = AsInt $tmo.Value -1
        $ok = ((AsInt $act.Value 0) -eq 1) -and ([string]$exe.Value) -and ((AsInt $sec.Value 0) -eq 1) -and $t -gt 0 -and $t -le 600
        $out += @{ Sid = $sid; Ok = $ok; Text = "$(SidName $sid): active=$($act.Value) screensaver=$(if ($exe.Value) { 'set' } else { 'none' }) secure=$($sec.Value) timeout=$($tmo.Value)s$(SrcNote $tmo.Source)" }
    }
    return , $out
}

# CheckScreenLock (W-47, PC-16) - machine InactivityTimeoutSecs, else the screen saver values of each loaded user hive
function CheckScreenLock {
    $it = PolGet '' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs'
    $n = AsInt $it.Value 0
    ev "machine inactivity limit (InactivityTimeoutSecs): $(if ($null -eq $it.Value) { 'not set' } else { $it.Value })"
    if ($n -gt 0 -and $n -le 600) { res 'PASS' "The machine inactivity limit locks the session after ${n}s"; return }
    $users = ScreenSaverUsers
    foreach ($u in $users) { ev $u.Text }
    if ($users.Count -eq 0) { res 'MANUAL' 'No readable signed-in user profile; check the screen saver policy (Group Policy) manually'; return }
    $bad = @($users | Where-Object { -not $_.Ok })
    if ($bad.Count -gt 0) { res 'FAIL' "Screen saver lock missing or longer than 10 minutes for $($bad.Count) signed-in user(s)"; return }
    ev 'only profiles of signed-in users can be read; others follow Group Policy or their own setting'
    res 'PASS' 'Screen saver with password and at most 10 minutes for the signed-in users'
}

# AutoLogonCheck (W-52, PC-12) - AutoAdminLogon and the presence of DefaultPassword under Winlogon (its value is
# never recorded)
function AutoLogonCheck {
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $v = RegGet $wl 'AutoAdminLogon'
    ev "AutoAdminLogon: $(if ($null -eq $v) { 'not set' } else { $v })"
    $dp = $null -ne (RegGet $wl 'DefaultPassword')
    if ($dp) { ev 'a stored DefaultPassword value is present (value not recorded)' }
    if ((AsInt $v 0) -eq 1) { res 'FAIL' 'Automatic logon is enabled'; return }
    if ($dp) { res 'MANUAL' 'Automatic logon is not enabled, but a stored DefaultPassword value remains in Winlogon; remove it'; return }
    res 'PASS' 'Automatic logon is not enabled'
}

# FirewallCheck (W-64, PC-15) - EnableFirewall of the three profiles (policy key first) and the MpsSvc service;
# with -AllowThirdParty also the firewall products registered in Security Center (productState bits 12-15 = 1: on)
function FirewallCheck([switch]$AllowThirdParty) {
    $names = @(@('Domain', 'DomainProfile'), @('Private', 'StandardProfile'), @('Public', 'PublicProfile'))
    $off = @()
    foreach ($n in $names) {
        $v = PolGet "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$($n[1])" "HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\$($n[1])" 'EnableFirewall'
        ev "$($n[0]) profile: EnableFirewall=$($v.Value)$(SrcNote $v.Source)"
        if ((AsInt $v.Value 0) -ne 1) { $off += $n[0] }
    }
    ev (SvcText 'MpsSvc')
    $svcOn = SvcRunning 'MpsSvc'
    if ($off.Count -eq 0 -and $svcOn) { res 'PASS' 'Windows Firewall is on for all profiles'; return }
    if ($AllowThirdParty) {
        $fw = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction SilentlyContinue)
        foreach ($p in $fw) {
            $on = ((([int]$p.productState) -shr 12) -band 0xF) -eq 1
            ev "firewall product: $($p.displayName) enabled=$on"
            if ($on) { res 'PASS' "Firewall product $($p.displayName) is enabled"; return }
        }
    }
    if (-not $svcOn) { res 'FAIL' 'The Windows Firewall service is not running'; return }
    res 'FAIL' ("Windows Firewall is off for: " + ($off -join ', '))
}

# Shares (Win32_Share type 0 disk, 1 printer, 2147483648 administrative disk); $null when they cannot be read
function AllShares { try { return , @(Get-CimInstance -ClassName Win32_Share -ErrorAction Stop) } catch { return $null } }
function OrdinaryShares { $a = AllShares; if ($null -eq $a) { return $null }; return , @($a | Where-Object { $_.Type -eq 0 -or $_.Type -eq 1 }) }
function AdminShares { $a = AllShares; if ($null -eq $a) { return $null }; return , @($a | Where-Object { $_.Type -eq 2147483648 }) }
# ShareEveryone NAME - $true when Everyone has an allow share permission, $null when unreadable; the account
# name is compared as a SID because the name of Everyone is localized
function ShareEveryone([string]$Name) {
    try {
        $acc = @(Get-SmbShareAccess -Name $Name -ErrorAction Stop)
    } catch { return $null }
    foreach ($a in $acc) {
        if ($a.AccessControlType -ne 'Allow' -and [string]$a.AccessControlType -ne '0') { continue }
        $sid = NameSid ([string]$a.AccountName)
        if ($sid -eq $SID_EVERYONE) { return $true }
    }
    return $false
}

# SharesCheck - evidence per ordinary share and @{Bad; Unknown; Count}: shares with an Everyone permission,
# shares whose permissions cannot be read, shares in all (share list unreadable: Unknown 1, Count 1)
function SharesCheck([string]$Kind) {
    $shares = OrdinaryShares
    if ($null -eq $shares) { ev 'shares could not be read (needs WMI access)'; return @{ Bad = 0; Unknown = 1; Count = 1 } }
    if ($shares.Count -eq 0) { ev 'no shares other than the administrative ones'; return @{ Bad = 0; Unknown = 0; Count = 0 } }
    $bad = 0; $unknown = 0
    foreach ($s in $shares) {
        $e = ShareEveryone $s.Name
        if ($null -eq $e) { $unknown++; ev "share $($s.Name) ($($s.Path)): permissions unreadable" }
        elseif ($e) { $bad++; ev "share $($s.Name) ($($s.Path)): Everyone has access" }
        else { ev "share $($s.Name) ($($s.Path)): no Everyone permission" }
    }
    return @{ Bad = $bad; Unknown = $unknown; Count = $shares.Count }
}

# AuditValue GUID - audit setting of a subcategory (0 none, 1 success, 2 failure, 3 both); $null when the audit
# policy could not be read, 0 when the backup has no line for the GUID
function AuditValue([string]$Guid) {
    if (-not $FACTS.AuditOk) { return $null }
    $k = $Guid.ToUpperInvariant()
    if ($FACTS.Audit.ContainsKey($k)) { return $FACTS.Audit[$k] }
    return 0
}

# LifecycleOf - the LIFECYCLE row for this build and edition class: @{End; Label; Class}, End $null when not listed
function LifecycleOf {
    $build = [string]$FACTS.Build
    if ($FACTS.Baseline -eq 'server') { $cls = 'server' }
    else {
        $ed = [string]$FACTS.EditionID
        if ($ed -match '^IoTEnterpriseS') { $cls = 'iot' }
        elseif ($ed -match '^EnterpriseS') { $cls = 'ltsc' }
        elseif ($ed -match '^(Enterprise|Education|IoTEnterprise)') { $cls = 'ent' }
        else { $cls = 'gen' }
    }
    foreach ($l in ($LIFECYCLE -split "`n")) {
        $p = $l.TrimEnd("`r") -split '\|'
        if ($p.Count -eq 4 -and $p[0] -eq $build -and $p[1] -eq $cls) { return @{ End = $p[2]; Label = $p[3]; Class = $cls } }
    }
    return @{ End = $null; Label = ''; Class = $cls }
}
# RebootPending - reboot-pending markers of Windows Update and component servicing in the registry
function RebootPending {
    $r = @()
    if (RegKeyExists 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $r += 'Windows Update reboot required' }
    if (RegKeyExists 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $r += 'component servicing reboot pending' }
    return , $r
}
# BuildCheck (W-27, PC-11) - OS build and edition against LIFECYCLE, and pending reboots. Dates are parsed with
# the invariant culture and compared as dates, so the host's regional settings do not change the result.
function BuildCheck([switch]$NeedLatest) {
    $lc = LifecycleOf
    ev "OS: $($FACTS.OsName) build $($FACTS.Kernel) edition $($FACTS.EditionID) $($FACTS.DisplayVersion)"
    $fails = @()
    if ($lc.End) {
        ev "support ends: $($lc.End) ($($lc.Label), lifecycle class $($lc.Class))"
        if ([datetime]::ParseExact($lc.End, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) -lt (Get-Date).ToUniversalTime().Date) { $fails += "OS build past end of support ($($lc.End)) unless covered by Extended Security Updates" }
    } else { ev "end of support date not in the built-in table for build $($FACTS.Build) (class $($lc.Class))" }
    foreach ($p in (RebootPending)) { ev $p; $fails += 'reboot pending to complete installed updates' }
    if ($fails.Count -gt 0) { res 'FAIL' (($fails | Select-Object -Unique) -join '; '); return }
    if (-not $lc.End) { res 'MANUAL' 'Support status of this build is not known; check the Microsoft lifecycle'; return }
    if ($NeedLatest) { res 'MANUAL' 'Supported OS build; confirm the latest cumulative update and the update procedure'; return }
    res 'PASS' 'Supported OS build; confirm the update procedure'
}

# HotfixEvidence - evidence of the installed updates (QFE) and the automatic update policy. InstalledOn is a
# string whose format varies with the OS and locale; the known formats are tried with the invariant culture.
function HotfixEvidence {
    $q = @(Get-CimInstance -ClassName Win32_QuickFixEngineering -ErrorAction SilentlyContinue)
    $dated = @()
    foreach ($h in $q) {
        $d = $null
        $s = [string]$h.InstalledOn
        foreach ($fmt in @('M/d/yyyy', 'yyyy-MM-dd', 'yyyyMMdd', 'd.M.yyyy', 'yyyy. M. d.')) {
            $tmp = [datetime]::MinValue
            if ([datetime]::TryParseExact($s, $fmt, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$tmp)) { $d = $tmp; break }
        }
        $dated += [pscustomobject]@{ Id = $h.HotFixID; Date = $d }
    }
    ev "installed updates (QFE): $($q.Count)"
    $last = $dated | Where-Object { $_.Date } | Sort-Object Date -Descending | Select-Object -First 3
    foreach ($l in $last) { ev "  $($l.Id) installed $($l.Date.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)) ($(DaysSince $l.Date) days ago)" }
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    ev "automatic update policy: NoAutoUpdate=$(RegGet $au 'NoAutoUpdate') AUOptions=$(RegGet $au 'AUOptions') WSUS=$(if (RegGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer') { 'configured' } else { 'not configured' })"
}

# DefenderStatus - Microsoft Defender status from WMI, $null when Defender or its namespace is absent
function DefenderStatus { return (Get-CimInstance -Namespace 'root/Microsoft/Windows/Defender' -ClassName MSFT_MpComputerStatus -ErrorAction SilentlyContinue | Select-Object -First 1) }
# AvProducts - antivirus products registered in Security Center (a client Windows namespace; empty on Windows Server)
function AvProducts { return @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction SilentlyContinue) }
# AvState PRODUCT - @{On; Current} from productState: bit 0x10 of bits 8-15 set = real-time protection on;
# bits 0-7 = 0x00 = signatures up to date
function AvState($p) {
    $s = [int]$p.productState
    return @{ On = ((($s -shr 8) -band 0xFF) -band 0x10) -ne 0; Current = ((($s) -band 0xFF) -eq 0) }
}

