# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- host facts (parent)
# ProductType from the registry: 1 workstation, 2 domain controller, 3 server, 0 unknown
function ProductTypeReg {
    switch ([string](RegGet 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' 'ProductType')) { 'WinNT' { 1 } 'LanmanNT' { 2 } 'ServerNT' { 3 } default { 0 } }
}
# Get-Facts WORK - host facts read once in the parent and passed to every item as $FACTS: OS and build, edition,
# platform, architecture, elevation, the service list, and the security policy and audit policy exports
# (written to the work directory WORK and deleted there after reading). Throws when the OS build cannot be read.
function Get-Facts([string]$Work) {
    $f = @{}
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $ubr = RegGet $cv 'UBR'
    if ($os) {
        $f.ProductType = [int]$os.ProductType; $f.Build = [int]$os.BuildNumber; $ver = [string]$os.Version; $f.OsName = [string]$os.Caption
    } else {
        # WMI is not available to standard users signed in over the network: read the same facts from the registry
        $f.ProductType = ProductTypeReg
        $f.Build = [int](RegGet $cv 'CurrentBuildNumber')
        $ver = "$(RegGet $cv 'CurrentMajorVersionNumber').$(RegGet $cv 'CurrentMinorVersionNumber').$($f.Build)"
        $f.OsName = [string](RegGet $cv 'ProductName')
        if ($f.ProductType -eq 1 -and $f.Build -ge 22000) { $f.OsName = $f.OsName -replace 'Windows 10', 'Windows 11' }
    }
    if ($f.Build -le 0) { throw 'the OS version could not be read' }
    $f.Kernel = "$ver$(if ($null -ne $ubr) { ".$ubr" })"
    $f.EditionID = [string](RegGet $cv 'EditionID')
    $f.DisplayVersion = [string](RegGet $cv 'DisplayVersion')
    if ($f.ProductType -eq 1) {
        $f.OsId = 'windows'
        $f.OsVersion = if ($f.Build -ge 22000) { '11' } elseif ($f.Build -ge 10240) { '10' } else { $ver }
    } else {
        $f.OsId = 'windows-server'
        $map = @{ 7601 = '2008 R2'; 9200 = '2012'; 9600 = '2012 R2'; 14393 = '2016'; 17763 = '2019'; 20348 = '2022'; 26100 = '2025' }
        $f.OsVersion = if ($map.ContainsKey($f.Build)) { $map[$f.Build] } elseif ($f.OsName -match '(20[0-9]{2})') { $Matches[1] } else { $ver }
    }
    $f.IsDC = ($f.ProductType -eq 2)
    if ($cs) { $f.DomainJoined = [bool]$cs.PartOfDomain; $man = [string]$cs.Manufacturer; $mod = [string]$cs.Model; $hv = [bool]$cs.HypervisorPresent }
    else {
        # without WMI: a domain member has a DNS domain from its domain; BIOS strings from the registry
        try { $f.DomainJoined = [bool][System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName } catch { $f.DomainJoined = $false }
        $man = [string](RegGet 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' 'SystemManufacturer'); $mod = [string](RegGet 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' 'SystemProductName'); $hv = $false
    }
    $f.Platform = if ("$man $mod" -match 'Amazon EC2') { 'ec2' } elseif ($hv -or "$man $mod" -match 'Virtual|VMware|KVM|QEMU|Xen|innotek|Standard PC|OpenStack|Google|Hyper-V') { 'vm' } elseif ($man) { 'physical' } else { 'unknown' }
    # PROCESSOR_ARCHITEW6432 is set only in a 32-bit process on 64-bit Windows and names the OS architecture
    $arch = [string]$env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = [string]$env:PROCESSOR_ARCHITEW6432 }
    $f.Arch = switch ($arch) { 'AMD64' { 'x86_64' } 'ARM64' { 'aarch64' } 'x86' { 'i686' } default { $arch } }
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    $f.Elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)

    $f.Services = @{}
    $svcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue)
    foreach ($s in $svcs) {
        $f.Services[([string]$s.Name).ToLowerInvariant()] = [pscustomobject]@{ Name = $s.Name; State = [string]$s.State; StartMode = [string]$s.StartMode; DisplayName = [string]$s.DisplayName }
    }
    $f.ServicesOk = ($svcs.Count -gt 0)
    # without WMI: Get-Service, with its start types mapped to the Win32_Service StartMode names
    if ($svcs.Count -eq 0) {
        $gs = @()
        try { $gs = @(Get-Service -ErrorAction Stop) } catch { $gs = @() }
        $f.ServicesOk = ($gs.Count -gt 0)
        foreach ($s in $gs) {
            $mode = switch ([string]$s.StartType) { 'Automatic' { 'Auto' } 'Manual' { 'Manual' } 'Disabled' { 'Disabled' } 'Boot' { 'Boot' } 'System' { 'System' } default { [string]$s.StartType } }
            $f.Services[([string]$s.Name).ToLowerInvariant()] = [pscustomobject]@{ Name = $s.Name; State = [string]$s.Status; StartMode = $mode; DisplayName = [string]$s.DisplayName }
        }
    }

    # security policy export (elevated only); the file and its log stay in the work directory. The file is
    # parsed only when secedit exits 0, so a failed export is reported instead of being read as complete.
    # secedit writes it as UTF-16 (-Encoding Unicode); keys are "section|name".
    $f.SecPol = @{}; $f.SecPolOk = $false; $f.SecPolError = ''; $f.SecPolRights = $false
    if ($f.Elevated) {
        $cfg = Join-Path $Work 'secpol.inf'; $log = Join-Path $Work 'secedit.log'
        try {
            $null = & "$env:SystemRoot\System32\secedit.exe" /export /cfg $cfg /areas SECURITYPOLICY USER_RIGHTS /log $log /quiet 2>&1
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $cfg)) {
                $sec = ''
                foreach ($line in (Get-Content -LiteralPath $cfg -Encoding Unicode)) {
                    if ($line -match '^\[(.+)\]\s*$') { $sec = $Matches[1]; if ($sec -eq 'Privilege Rights') { $f.SecPolRights = $true }; continue }
                    if ($line -match '^\s*([^=]+?)\s*=\s*(.*)$') { $f.SecPol["$sec|$($Matches[1])"] = $Matches[2].Trim().Trim('"') }
                }
                $f.SecPolOk = $true
            } else { $f.SecPolError = "secedit exit code $LASTEXITCODE" }
        } catch { $f.SecPolError = $_.Exception.Message }
        Remove-OutFile $cfg; Remove-OutFile $log
    } else { $f.SecPolError = 'not elevated' }

    # audit policy (elevated only): auditpol backup file in the work directory, numeric setting per subcategory GUID
    # (the last CSV column; the subcategory names in the file are localized). Parsed only when auditpol exits 0.
    $f.Audit = @{}; $f.AuditOk = $false; $f.AuditError = ''
    if ($f.Elevated) {
        $csv = Join-Path $Work 'audit.csv'
        try {
            $null = & "$env:SystemRoot\System32\auditpol.exe" "/backup" "/file:$csv" 2>&1
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $csv)) {
                foreach ($line in (Get-Content -LiteralPath $csv)) {
                    $m = [regex]::Match($line, '(\{[0-9A-Fa-f-]{36}\})')
                    if (-not $m.Success) { continue }
                    $last = ($line.TrimEnd() -split ',')[-1]
                    $n = 0
                    if ([int]::TryParse($last, [ref]$n)) { $f.Audit[$m.Groups[1].Value.ToUpperInvariant()] = $n }
                }
                $f.AuditOk = $true
            } else { $f.AuditError = "auditpol exit code $LASTEXITCODE" }
        } catch { $f.AuditError = $_.Exception.Message }
        Remove-OutFile $csv
    } else { $f.AuditError = 'not elevated' }
    return $f
}

