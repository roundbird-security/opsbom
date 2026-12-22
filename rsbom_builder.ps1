# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# opsbom collector for Windows. Writes one CycloneDX 1.7 OBOM (lifecycle: operations) describing
# this host: OS, installed software, hardware, listening ports with bind scope and inbound
# allowance, and firewall and security agent state. Runs once and exits.
#
# Requires Windows PowerShell 5.1 or PowerShell 7.0 or later; the upload also needs .NET Framework 4.7.2 or later.
# The lines from "# Usage:" up to the first line that is not a comment are the -Help text;
# README.md and docs/reference.md list the same options.
#
# Usage: .\rsbom_builder.ps1 [options]        (run from an elevated console for complete results)
#   -OutputFile PATH   output path (default: opsbom.cdx.json)
#   -EnvName NAME      name recorded for this host (default: the computer name) env ENV_NAME
#   -AssetId ID        asset ID: [A-Za-z0-9._-], up to 64 chars              env ASSET_ID
#   -NoHostname        do not record the computer name                       env HX_NO_HOSTNAME=1
#   -NoFingerprint     do not record the machine fingerprint                 env HX_NO_FINGERPRINT=1
#   -NoHardware        do not record CPU and firmware details                env HX_NO_HARDWARE=1
#   -NoProcessNames    do not record the process name behind each port       env HX_NO_PROCESS_NAMES=1
#   -CollectServices   also record running non-Microsoft services            env HX_COLLECT_SERVICES=1
#   -CollectPublicIp   also record whether the host has a public address (yes/no only) env HX_COLLECT_PUBLIC_IP=1
#   -AssetImportance N asset importance 1-4 (low, medium, high, critical)    env HX_ASSET_IMPORTANCE
#   -SkipSend          never upload
#   -Help              print this text and exit
#   -Version           print the version and exit
#
# Nothing is uploaded unless HX_ENDPOINT and a collection key (HX_API_KEY or HX_API_KEY_FILE) are both set.
# After a successful upload the local file is removed.
# More: upload settings and exit codes: https://github.com/roundbird-security/opsbom/blob/main/docs/reference.md

# Not printed by -Help. Environment variables: ENV_NAME, ASSET_ID, HX_NO_HOSTNAME=1, HX_NO_FINGERPRINT=1,
# HX_NO_HARDWARE=1, HX_NO_PROCESS_NAMES=1, HX_COLLECT_SERVICES=1, HX_COLLECT_PUBLIC_IP=1, HX_ASSET_IMPORTANCE.
# An option overrides its variable. The six on/off variables accept only 1 or 0. A value without an
# option name stops the run.
# -NoHostname records -EnvName, else the asset ID, else "unnamed-host". -CollectPublicIp ignores
# host-only and NAT virtual adapters and may query the cloud metadata service.
#
# Upload:
#   HX_API_KEY and HX_ENDPOINT (or -ApiKey / -Endpoint) upload the result; without both, output stays local.
#   HX_API_KEY_FILE names a file to read the key from when no key is given (scheduled runs). The script
#   does not check the file's access control: keep it readable by Administrators only.
#   The endpoint must be https:// (HX_ALLOW_HTTP=1 permits http:// for test servers; loopback hosts are always allowed).
#   Pass the key as $env:HX_API_KEY: -ApiKey puts it on the command line, where process auditing
#   (event 4688, Sysmon) records it.
#
# Output: one UTF-8 JSON file without BOM; an existing file is replaced (on a network path, overwritten). On a local drive the new file is
# created with access for the current user, Administrators and SYSTEM only (a warning is printed on a
# file system without access rules); on a network path the share's access control applies. Without an upload target the only network request
# is the opt-in cloud metadata query of -CollectPublicIp.
#
# Always recorded: OS name and version, installed software, listening ports with a bind scope
# (loopback / any / interface, never the bound address), firewall state, last patch date.
# With no computer name, no fingerprint and no asset ID, the result is not uploaded (exit 1): the
# receiver could not tell two hosts apart.
#
# Exit codes of a run from a file (a run pasted into a console or piped in returns without one):
#   0  OBOM written and, when any upload setting is present, uploaded; also -SkipSend, -Help and -Version
#   1  PowerShell older than 5.1; output file not written; an upload setting is present but nothing was
#      sent (address or key missing, key file not readable or empty, address not allowed, .NET too old,
#      upload failed, or nothing that identifies the host); or an error that stopped the run
#   2  invalid on/off variable, asset ID or asset importance (checked before anything is collected)
#
# Keep this file ASCII: Windows PowerShell 5.1 reads a script without a BOM in the system ANSI code page.
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$ApiKey     = $env:HX_API_KEY,
    [string]$Endpoint   = '',
    [string]$OutputFile = 'opsbom.cdx.json',
    [string]$AssetId    = $env:ASSET_ID,
    [string]$EnvName    = $env:ENV_NAME,
    [string]$AssetImportance = $env:HX_ASSET_IMPORTANCE,
    [switch]$CollectPublicIp,
    [switch]$CollectServices,
    [switch]$SkipSend,
    [switch]$NoHostname,
    [switch]$NoFingerprint,
    [switch]$NoHardware,
    [switch]$NoProcessNames,
    [switch]$Help,
    [switch]$Version
)
$RSBOM_BUILDER_VERSION = '1.2.0'

# ---------------------------------------------------------------- options and early checks
# -Version and -Help: print and leave before anything is checked or collected. The help text is read
# from this file's header, so a pasted run (no $PSCommandPath) prints a short note instead.
if ($Version) { Write-Output "rsbom_builder.ps1 $RSBOM_BUILDER_VERSION"; return }
if ($Help) {
    if ($PSCommandPath) {
        $inUsage = $false
        foreach ($line in [System.IO.File]::ReadAllLines($PSCommandPath)) {
            if ($line -like '# Usage:*') { $inUsage = $true }
            if ($line -notlike '#*') { if ($inUsage) { break } else { continue } }
            if ($inUsage) { Write-Output ($line -replace '^# ?', '') }
        }
    } else {
        Write-Output 'Usage: .\rsbom_builder.ps1 [options]  (save the script to a file and run it with -Help for the option list)'
    }
    return
}

# A switch given on the command line, including -Switch:$false, wins over its environment variable
if (-not $PSBoundParameters.ContainsKey('CollectPublicIp') -and $env:HX_COLLECT_PUBLIC_IP -eq '1') { $CollectPublicIp = $true }
if (-not $PSBoundParameters.ContainsKey('CollectServices') -and $env:HX_COLLECT_SERVICES -eq '1') { $CollectServices = $true }

if (-not $Endpoint -and $env:HX_ENDPOINT) { $Endpoint = $env:HX_ENDPOINT }
if ($Endpoint) { $Endpoint = $Endpoint.TrimEnd('/') }

# On/off variables accept only 1 or 0. Until Stop-Collector is defined, each early stop exits when the
# script runs from a file and returns otherwise, so that a pasted run does not close the console.
foreach ($n in @('HX_NO_HOSTNAME', 'HX_NO_FINGERPRINT', 'HX_NO_HARDWARE', 'HX_NO_PROCESS_NAMES', 'HX_COLLECT_PUBLIC_IP', 'HX_COLLECT_SERVICES')) {
    $v = [Environment]::GetEnvironmentVariable($n)
    if ($v -and $v -ne '0' -and $v -ne '1') {
        Write-Host "[-] ${n}: use 1 or 0" -ForegroundColor Red
        if ($PSCommandPath) { exit 2 }
        return
    }
}
if (-not $PSBoundParameters.ContainsKey('NoHostname') -and $env:HX_NO_HOSTNAME -eq '1') { $NoHostname = $true }
if (-not $PSBoundParameters.ContainsKey('NoFingerprint') -and $env:HX_NO_FINGERPRINT -eq '1') { $NoFingerprint = $true }
if (-not $PSBoundParameters.ContainsKey('NoHardware') -and $env:HX_NO_HARDWARE -eq '1') { $NoHardware = $true }
if (-not $PSBoundParameters.ContainsKey('NoProcessNames') -and $env:HX_NO_PROCESS_NAMES -eq '1') { $NoProcessNames = $true }
# Asset ID and importance (option or variable) are checked before anything is collected
$aidCheck = if ($AssetId) { $AssetId.Trim() } else { '' }
if ($aidCheck -and $aidCheck -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
    Write-Host "[-] AssetId: start with a letter or digit, then use [A-Za-z0-9._-], up to 64 characters" -ForegroundColor Red
    if ($PSCommandPath) { exit 2 }
    return
}
$impCheck = if ($AssetImportance) { $AssetImportance.Trim() } else { '' }
if ($impCheck -and $impCheck -notin @('0', '1', '2', '3', '4')) {
    Write-Host "[-] AssetImportance: use 1-4 (1=low 2=medium 3=high 4=critical) or 0 for not set" -ForegroundColor Red
    if ($PSCommandPath) { exit 2 }
    return
}

if ($PSVersionTable.PSVersion.Major -lt 5 -or
    ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -lt 1)) {
    Write-Host "[-] PowerShell 5.1 or later is required; this is PowerShell $($PSVersionTable.PSVersion)" -ForegroundColor Red
    if ($PSCommandPath) { exit 1 }
    return
}

# A pasted or piped run shares the caller's scope: restore its error preference and turn strict mode off
# at each exit. Every top-level return below comes directly after a '. $hxRestoreCaller' statement, and
# the script ends with one (tests/ps1 checks this).
$hxCallerEap = $ErrorActionPreference
$hxRestoreCaller = { if (-not $PSCommandPath) { $ErrorActionPreference = $hxCallerEap; Set-StrictMode -Off } }
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- console and run helpers
# Progress and warnings go to the host, not the output stream
function Write-Log  { param([string]$Msg) Write-Host "[*] $Msg" -ForegroundColor Cyan }
function Write-Warn { param([string]$Msg) Write-Host "[!] $Msg" -ForegroundColor Yellow }
function Write-Err  { param([string]$Msg) Write-Host "[-] $Msg" -ForegroundColor Red }
# Text from the server, made safe for the console: C0 and C1 control characters removed, so that no
# terminal escape sequence can act, and cut to 300 characters
function Format-ServerText { param($Text) $t = ([string]$Text) -replace '[\x00-\x1f\x7f-\x9f]', ''; if ($t.Length -gt 300) { $t = $t.Substring(0, 300) }; $t }
function Get-IsoTimestamp { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) }
function New-Uuid { [System.Guid]::NewGuid().ToString() }
# Exit code for a run started from a file; a pasted or piped run only returns
function Stop-Collector { param([int]$Code) if ($PSCommandPath) { exit $Code } }
# Removes the key and the values derived from it from the caller's scope and clears $env:HX_API_KEY,
# so that a pasted run leaves no key in the console session; a key the caller set in $env:HX_API_KEY is
# cleared too when the script runs in the caller's process. Keep the names in step with the upload code.
function Clear-UploadSecret {
    foreach ($n in @('ApiKey', 'headers', 'apiKeyBytes', 'aesKey', 'aesIV')) { Remove-Variable -Name $n -Scope 1 -ErrorAction SilentlyContinue }
    $env:HX_API_KEY = $null
}

# Process bitness and elevation of this run. 32-bit PowerShell on 64-bit Windows cannot read the image
# path of 64-bit processes, so program conditions of firewall rules stay unresolved there.
$isWow64 = [System.Environment]::Is64BitOperatingSystem -and -not [System.Environment]::Is64BitProcess
$isElevated = $false
try {
    $isElevated = (New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $isElevated = $false }
if ($isWow64) { Write-Warn "32-bit PowerShell on 64-bit Windows: the 64-bit registry view is read, and firewall rule matching by program is limited" }
if (-not $isElevated) { Write-Warn "not elevated: Store apps are listed for the current user only; software of other users and firewall data may be incomplete" }

# Key from HX_API_KEY_FILE when no key is given. The file's access control is not checked here. With an
# unreadable or empty file the OBOM is still written; the run then ends with exit code 1.
if (-not $ApiKey -and $env:HX_API_KEY_FILE) {
    try { if (Test-Path -LiteralPath $env:HX_API_KEY_FILE -PathType Leaf) { $ApiKey = ([System.IO.File]::ReadAllText($env:HX_API_KEY_FILE)).Trim() } } catch { $ApiKey = '' }
    if (-not $ApiKey) { Write-Warn "HX_API_KEY_FILE is not readable or is empty; not uploaded" }
}

# ---------------------------------------------------------------- registry and fingerprint helpers
# One property of any object (registry item, CIM or firewall object, REST response) as text; '' when the
# object or the property is missing. Reads through PSObject.Properties because StrictMode throws on a
# direct reference to a property that does not exist.
function Get-RegProp {
    param($Item, [string]$Name)
    if ($null -eq $Item) { return '' }
    $prop = $Item.PSObject.Properties[$Name]
    if ($null -ne $prop -and $null -ne $prop.Value) { return [string]$prop.Value }
    return ''
}
# One HKLM value as text from the 64-bit registry view, also in 32-bit PowerShell (which would otherwise
# be redirected to WOW6432Node); '' when absent or unreadable
function Get-HklmText {
    param([string]$SubKey, [string]$Name)
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        try {
            $key = $base.OpenSubKey($SubKey)
            if ($null -eq $key) { return '' }
            try {
                $value = $key.GetValue($Name)
                if ($null -eq $value) { return '' }
                return [string]$value
            } finally { $key.Close() }
        } finally { $base.Close() }
    } catch { return '' }
}

# Fixed, public prefix of the machine fingerprint hashes; changing it changes every host's fingerprint
$script:FpSalt = 'hx-asset-fp-v1'
# Lowercase hex SHA-256 of the UTF-8 bytes of $Text
function Get-Sha256Hex {
    param([string]$Text)
    $sha = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider
    try {
        $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
        return (($bytes | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally { $sha.Dispose() }
}
# Machine fingerprint: Fp = SHA-256 of the prefix and MachineGuid; Full = the same with the SMBIOS system
# UUID added, '' when that is unreadable. Both are '' when MachineGuid is missing or malformed. The raw
# identifiers are not returned or written.
function Get-MachineFingerprint {
    $result = @{ Fp = ''; Full = '' }
    try {
        $guid = Get-HklmText 'SOFTWARE\Microsoft\Cryptography' 'MachineGuid'
        $guid = $guid.Trim().Trim('{', '}').ToLowerInvariant()
        if ($guid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return $result }
        $result.Fp = Get-Sha256Hex "$($script:FpSalt)|$guid|"
        $sec = ''
        try {
            $csp = Get-CimInstance -ClassName Win32_ComputerSystemProduct -ErrorAction SilentlyContinue
            if ($null -ne $csp -and $csp.UUID) { $sec = ([string]$csp.UUID).Trim().ToLowerInvariant() }
        } catch { $sec = '' }
        if ($sec) { $result.Full = Get-Sha256Hex "$($script:FpSalt)|$guid|$sec" }
    } catch { }
    return $result
}

# ---------------------------------------------------------------- OS identity
# Product name, release and build from HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion. The release
# is DisplayVersion, else ReleaseId (older builds), else the version string.
Write-Log "collecting OS information"

$osVersion = [System.Environment]::OSVersion.Version
$osBuildString = "$($osVersion.Major).$($osVersion.Minor).$($osVersion.Build)"

$osRegKey = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$regProductName    = (Get-HklmText $osRegKey 'ProductName').Trim()
$regDisplayVersion = (Get-HklmText $osRegKey 'DisplayVersion').Trim()
$regReleaseId      = (Get-HklmText $osRegKey 'ReleaseId').Trim()
$regBuildNumber    = (Get-HklmText $osRegKey 'CurrentBuildNumber').Trim()

$osProductName = if ($regProductName) { $regProductName } else { 'Windows' }

$osDisplayVersion = if ($regDisplayVersion) { $regDisplayVersion } elseif ($regReleaseId) { $regReleaseId } else { $osBuildString }

$osBuildNumber = if ($regBuildNumber) { $regBuildNumber } else { $osVersion.Build.ToString() }

$osNameLower = $osProductName.ToLower()
# Windows 11 keeps "Windows 10" in ProductName; builds 22000 and later are Windows 11
$osBuildInt = $osBuildNumber -as [int]
if ($osNameLower -notmatch 'server' -and $osNameLower -match 'windows 10' -and $osBuildInt -ge 22000) {
    $osProductName = $osProductName -replace 'Windows 10', 'Windows 11'
    $osNameLower = $osProductName.ToLower()
}
# Release-level OS CPE from product name, release (DisplayVersion or ReleaseId), build, UBR and CPU
# architecture. A release that is not a release code is looked up by build number. Returns '' for a
# product it does not recognise.
function Get-WinOsCpe([string]$NameLower, [string]$Release, [int]$Build, [string]$Ubr, [string]$Arch) {
    $rel = ([string]$Release).ToLower()
    if ($rel -notmatch '^(\d\dh\d|1[5-9](0[1-9]|1[0-2])|2004)$') {
        $byBuild = @{ 10240 = '1507'; 10586 = '1511'; 14393 = '1607'; 15063 = '1703'; 16299 = '1709'; 17134 = '1803';
            17763 = '1809'; 18362 = '1903'; 18363 = '1909'; 19041 = '2004'; 19042 = '20h2'; 19043 = '21h1'; 19044 = '21h2';
            19045 = '22h2'; 22000 = '21h2'; 22621 = '22h2'; 22631 = '23h2'; 26100 = '24h2'; 26200 = '25h2'; 28000 = '26h1' }
        $rel = if ($byBuild.ContainsKey($Build)) { $byBuild[$Build] } else { '' }
    }
    $product = ''
    if ($NameLower -match 'server 20(16|19|22|25)') {
        $product = "windows_server_20$($Matches[1])"
    } elseif ($NameLower -match 'server') {
        if ($rel -eq '23h2') { $product = 'windows_server_2022_23h2' } elseif ($rel) { $product = "windows_server_$rel" }
    } elseif ($NameLower -match 'windows 1[01]') {
        $family = if ($Build -ge 22000) { '11' } else { '10' }
        $product = if ($rel) { "windows_$($family)_$rel" } else { "windows_$family" }
    }
    if (-not $product) { return '' }
    $ver = if ($Ubr) { "10.0.$Build.$Ubr" } else { "10.0.$Build" }
    $hw = switch ([string]$Arch) { 'AMD64' { 'x64' } 'ARM64' { 'arm64' } 'x86' { 'x86' } default { '*' } }
    return "cpe:2.3:o:microsoft:${product}:${ver}:*:*:*:*:*:${hw}:*"
}

# Product-level package URL and CPE; the CPE is replaced by the release-level one below when that is built
$osPurl = ''
$osCpe  = ''

if ($osNameLower -match 'server 2025') {
    $osPurl = 'pkg:windows/microsoft/windows-server@2025'
    $osCpe  = 'cpe:2.3:o:microsoft:windows_server_2025:-:*:*:*:*:*:*:*'
} elseif ($osNameLower -match 'server 2022') {
    $osPurl = 'pkg:windows/microsoft/windows-server@2022'
    $osCpe  = 'cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*'
} elseif ($osNameLower -match 'server 2019') {
    $osPurl = 'pkg:windows/microsoft/windows-server@2019'
    $osCpe  = 'cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*'
} elseif ($osNameLower -match 'server 2016') {
    $osPurl = 'pkg:windows/microsoft/windows-server@2016'
    $osCpe  = 'cpe:2.3:o:microsoft:windows_server_2016:-:*:*:*:*:*:*:*'
} elseif ($osNameLower -match 'windows 11') {
    $osPurl = 'pkg:windows/microsoft/windows@11'
    $osCpe  = 'cpe:2.3:o:microsoft:windows_11:-:*:*:*:*:*:*:*'
} elseif ($osNameLower -match 'windows 10') {
    $osPurl = 'pkg:windows/microsoft/windows@10'
    $osCpe  = 'cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*'
} else {
    $osPurl = "pkg:windows/microsoft/windows@${osBuildString}"
    $osCpe  = "cpe:2.3:o:microsoft:windows:${osBuildString}:*:*:*:*:*:*:*"
}
# Release-level OS CPE: UBR from HKLM CurrentVersion. The architecture comes from PROCESSOR_ARCHITEW6432
# when set, because PROCESSOR_ARCHITECTURE is x86 in 32-bit PowerShell on 64-bit Windows.
$osUbr = (Get-HklmText $osRegKey 'UBR').Trim()
$osArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
$osCpeRelease = Get-WinOsCpe -NameLower $osNameLower -Release ([string]$osDisplayVersion) -Build ([int]$osBuildInt) -Ubr $osUbr -Arch $osArch
if ($osCpeRelease) { $osCpe = $osCpeRelease }

# Last patch date: install date of the newest hotfix; not recorded when none is readable
$lastPatchDate = ''
try {
    $latestHotfix = Get-HotFix -ErrorAction SilentlyContinue |
        Sort-Object InstalledOn -Descending |
        Select-Object -First 1
    if ($latestHotfix -and $latestHotfix.InstalledOn) {
        $lastPatchDate = $latestHotfix.InstalledOn.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
    }
} catch { Write-Warn "installed hotfixes not read: $($_.Exception.Message)" }

Write-Log "OS: $osProductName $osDisplayVersion (Build $osBuildNumber)"

# ---------------------------------------------------------------- listening ports
# One entry per protocol and port from Get-NetTCPConnection and Get-NetUDPEndpoint. $openPorts stays
# $null (ports not measured) when the TCP table cannot be read.
Write-Log "collecting listening ports"

# Rank of a bind address when one port has several sockets: any (3) over one interface (2) over loopback (1)
function Get-BindRank {
    param([string]$Addr)
    if ($Addr -eq '0.0.0.0' -or $Addr -eq '::') { return 3 }
    if ($Addr -like '127.*' -or $Addr -eq '::1') { return 1 }
    return 2
}
# Process name of a PID, or 'unknown' when the process is gone or cannot be read
function Get-ListenerName {
    param($OwningPid)
    $procName = ''
    try {
        $proc = Get-Process -Id $OwningPid -ErrorAction SilentlyContinue
        if ($proc) { $procName = $proc.ProcessName }
    } catch { }
    if ($procName) { return $procName } else { return 'unknown' }
}

$openPorts = @()
$portsProbed = $false
try {
    $tcpErrors = $null
    $tcpConns = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue -ErrorVariable tcpErrors |
        Select-Object -Property LocalAddress, LocalPort, OwningProcess
    # With no listening socket the cmdlet reports an ObjectNotFound error: that is zero ports, any other
    # error means the ports were not measured
    foreach ($tcpError in @($tcpErrors)) {
        if ($null -ne $tcpError -and [string]$tcpError.CategoryInfo.Category -ne 'ObjectNotFound') { throw $tcpError }
    }
    $portsProbed = $true

    # Per port: the widest bind address with its process, and every owning process
    $tcpByPort = @{}
    foreach ($conn in $tcpConns) {
        if ($null -eq $conn) { continue }
        $portNum = [int]$conn.LocalPort
        if ($portNum -lt 1 -or $portNum -gt 65535) { continue }
        $bind = [string]$conn.LocalAddress
        if (-not $tcpByPort.ContainsKey($portNum)) {
            $tcpByPort[$portNum] = @{ bind = $bind; owner = $conn.OwningProcess; owners = @() }
        } elseif ((Get-BindRank $bind) -gt (Get-BindRank $tcpByPort[$portNum].bind)) {
            $tcpByPort[$portNum].bind = $bind
            $tcpByPort[$portNum].owner = $conn.OwningProcess
        }
        if ($tcpByPort[$portNum].owners -notcontains [int]$conn.OwningProcess) { $tcpByPort[$portNum].owners += [int]$conn.OwningProcess }
    }
    foreach ($portNum in @($tcpByPort.Keys | Sort-Object)) {
        $entry = $tcpByPort[$portNum]
        $openPorts += [ordered]@{
            port        = $portNum
            protocol    = 'tcp'
            service     = Get-ListenerName $entry.owner
            owners      = @($entry.owners)
            bindAddress = $entry.bind
        }
    }
} catch { Write-Warn "listening ports not read: $($_.Exception.Message)" }

# UDP has no listening state: Get-NetUDPEndpoint lists every bound socket, client sockets included.
# Endpoints in the dynamic port range (49152 and up) are not recorded. A UDP failure keeps the TCP result.
try {
    $udpEndpoints = Get-NetUDPEndpoint -ErrorAction Stop |
        Select-Object -Property LocalAddress, LocalPort, OwningProcess

    $udpByPort = @{}
    foreach ($ep in $udpEndpoints) {
        if ($null -eq $ep) { continue }
        $portNum = [int]$ep.LocalPort
        if ($portNum -lt 1 -or $portNum -gt 65535) { continue }
        if ($portNum -ge 49152) { continue }
        $bind = [string]$ep.LocalAddress
        if (-not $udpByPort.ContainsKey($portNum) -or
            (Get-BindRank $bind) -gt (Get-BindRank $udpByPort[$portNum].bind)) {
            $udpByPort[$portNum] = @{ bind = $bind; owner = $ep.OwningProcess }
        }
    }
    foreach ($portNum in @($udpByPort.Keys | Sort-Object)) {
        $entry = $udpByPort[$portNum]
        $openPorts += [ordered]@{
            port        = $portNum
            protocol    = 'udp'
            service     = Get-ListenerName $entry.owner
            owners      = @([int]$entry.owner)
            bindAddress = $entry.bind
        }
    }
} catch { Write-Warn "UDP ports not read (TCP ports only): $($_.Exception.Message)" }

if (-not $portsProbed) { $openPorts = $null }
Write-Log ("listening ports: " + $(if ($null -eq $openPorts) { "not measured" } else { $openPorts.Count }))

# ---------------------------------------------------------------- inbound allowance per listening port
# State filled once per run by Initialize-PortAllowance (tests/ps1 re-runs these assignments per case).
# Get-PortAllowance checks the three flags in this order:
#   AlwPriv      rules readable and no other firewall product; $false makes every TCP verdict no-privilege
#   AlwDenyDef   default inbound deny on the profiles in use; $false makes every TCP verdict no-deny-policy
#   AlwParsable  profile settings let rules be evaluated; $false makes every TCP verdict unparsable-rule
#   AlwRules     classified inbound rules; AlwSvcOk / AlwSvcByPid: service names per PID; AlwProc: listener cache
#   Fw*          firewall profiles, connected-network profiles and the policy found by Get-FwPolicy
$script:AlwReady    = $false
$script:AlwPriv     = $true
$script:AlwDenyDef  = $false
$script:AlwParsable = $true
$script:AlwRules    = @()
$script:AlwSvcOk    = $false
$script:AlwSvcByPid = @{}
$script:AlwProc     = @{}
$script:FwProfiles  = $null
$script:FwPolicy    = ''
$script:FwActive    = @()
$script:FwCandidates = @()
$script:FwForeign   = $false

# Firewall profiles of the active policy store, read once; throws when they cannot be read
function Get-FwProfileSet {
    if ($null -ne $script:FwProfiles) { return }
    $script:FwProfiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
}
# Default inbound state of one firewall profile: open (disabled, or inbound Allow), deny or unknown
# (a value that is not resolved, such as NotConfigured)
function Get-FwProfileState {
    param([object]$FwProfile)
    $enabled = Get-RegProp $FwProfile 'Enabled'
    $action = Get-RegProp $FwProfile 'DefaultInboundAction'
    if ($enabled -eq 'False') { return 'open' }
    if ($enabled -ne 'True') { return 'unknown' }
    if ($action -eq 'Allow') { return 'open' }
    if ($action -eq 'Block') { return 'deny' }
    return 'unknown'
}
# Third-party firewall products: HNetCfg.FwProducts, root/SecurityCenter2 FirewallProduct. A probe that
# fails counts as no product found.
function Test-FwForeignProduct {
    try { if ([int](New-Object -ComObject HNetCfg.FwProducts).Count -gt 0) { return $true } } catch { }
    try { if (@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -ErrorAction Stop).Count -gt 0) { return $true } } catch { }
    return $false
}
# Default inbound policy over the firewall profiles of the connected networks: deny, open, mixed or
# unknown. When the connected networks cannot be read or do not all map to a profile, every profile is
# used. Cached; also sets FwActive, FwCandidates and FwForeign. Throws when the profiles cannot be read.
function Get-FwPolicy {
    if ($script:FwPolicy) { return $script:FwPolicy }
    Get-FwProfileSet
    $active = @()
    try {
        foreach ($conn in @(Get-NetConnectionProfile -ErrorAction Stop)) {
            $category = [string]$conn.NetworkCategory
            if ($category -eq 'DomainAuthenticated') { $category = 'Domain' }
            if ($active -notcontains $category) { $active += $category }
        }
    } catch { $active = @() }
    $candidates = @($script:FwProfiles | Where-Object { $active -contains [string]$_.Name })
    if ($candidates.Count -eq 0 -or $candidates.Count -ne $active.Count) { $active = @(); $candidates = @($script:FwProfiles) }
    $states = @($candidates | ForEach-Object { Get-FwProfileState $_ })
    $policy = 'mixed'
    if ($states.Count -eq 0 -or $states -contains 'unknown') { $policy = 'unknown' }
    elseif ($states -notcontains 'open') { $policy = 'deny' }
    elseif ($states -notcontains 'deny') { $policy = 'open' }
    if (Test-FwForeignProduct) { $script:FwForeign = $true }
    $script:FwActive = $active
    $script:FwCandidates = $candidates
    $script:FwPolicy = $policy
    return $policy
}

# Rule matching below answers yes, no or maybe; maybe means the collector cannot decide.
# Kind of one remote address token: any (any source), scoped (a limited set of sources) or maybe
function Get-AlwAddressKind {
    param([string]$Token)
    $t = $Token.Trim()
    if ($t -eq 'Any' -or $t -eq 'Internet') { return 'any' }
    if (@('LocalSubnet', 'LocalSubnet4', 'LocalSubnet6', 'DNS', 'DHCP', 'WINS', 'DefaultGateway', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice') -contains $t) { return 'scoped' }
    $ip = $null
    if ($t -match '^([0-9.]+)-([0-9.]+)$') {
        $lo = $null; $hi = $null
        if ([System.Net.IPAddress]::TryParse($Matches[1], [ref]$lo) -and [System.Net.IPAddress]::TryParse($Matches[2], [ref]$hi)) {
            if ($lo.GetAddressBytes().Length -eq 4 -and $hi.GetAddressBytes().Length -eq 4 -and $lo.GetAddressBytes()[0] -eq $hi.GetAddressBytes()[0]) { return 'scoped' }
        }
        return 'maybe'
    }
    if ($t -match '^([^/]+)/(.+)$') {
        $addrText = $Matches[1]; $suffix = $Matches[2]
        if (-not [System.Net.IPAddress]::TryParse($addrText, [ref]$ip)) { return 'maybe' }
        $bits = -1
        if ($suffix -match '^[0-9]+$') {
            $bits = [int]$suffix
        } else {
            $mask = $null
            if ([System.Net.IPAddress]::TryParse($suffix, [ref]$mask)) {
                $bits = 0
                foreach ($maskByte in $mask.GetAddressBytes()) { for ($i = 0; $i -lt 8; $i++) { if (([int]$maskByte -shr $i) -band 1) { $bits++ } } }
            }
        }
        if ($ip.GetAddressBytes().Length -eq 4) { if ($bits -gt 8) { return 'scoped' } else { return 'maybe' } }
        if ($bits -ge 32) { return 'scoped' }
        return 'maybe'
    }
    if ($t -match '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' -or $t.Contains(':')) {
        if ([System.Net.IPAddress]::TryParse($t, [ref]$ip)) { return 'scoped' }
    }
    return 'maybe'
}
# Remote address scope of one address filter: any if one token is any, else maybe if one token is maybe
# or the list is empty, else scoped
function Get-AlwRemoteScope {
    param([object]$Filter)
    $tokens = @($Filter.RemoteAddress)
    if ($tokens.Count -eq 0) { return 'maybe' }
    $scope = 'scoped'
    foreach ($token in $tokens) {
        $kind = Get-AlwAddressKind ([string]$token)
        if ($kind -eq 'any') { return 'any' }
        if ($kind -eq 'maybe') { $scope = 'maybe' }
    }
    return $scope
}
# Local ports of one port filter: fixed ranges, the any-port flag, and maybeAll for an empty list or a
# keyword whose ports are assigned at run time (RPC, IPHTTPSIn and others; RPCEPMap is port 135)
function Get-AlwPortSpec {
    param([object]$Filter)
    $spec = @{ anyPort = $false; ranges = @(); maybeAll = $false }
    $items = @($Filter.LocalPort)
    if ($items.Count -eq 0) { $spec.maybeAll = $true; return $spec }
    foreach ($item in $items) {
        $value = ([string]$item).Trim()
        if ($value -eq 'Any') {
            $spec.anyPort = $true
        } elseif ($value -match '^[0-9]+$') {
            $spec.ranges += @{ lo = [int]$value; hi = [int]$value }
        } elseif ($value -match '^([0-9]+)-([0-9]+)$') {
            $spec.ranges += @{ lo = [int]$Matches[1]; hi = [int]$Matches[2] }
        } elseif ($value -eq 'RPCEPMap') {
            $spec.ranges += @{ lo = 135; hi = 135 }
        } else {
            $spec.maybeAll = $true
        }
    }
    return $spec
}
# Filters of one kind keyed by rule instance ID; an ID seen twice maps to $null, so that rule is not evaluated
function ConvertTo-AlwMap {
    param([object[]]$Items)
    $map = @{}
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $id = [string]$it.InstanceID
        if ($map.ContainsKey($id)) { $map[$id] = $null } else { $map[$id] = $it }
    }
    return $map
}
# Listener process of a port, cached per PID: image path ('' when unreadable, and in 32-bit PowerShell on
# 64-bit Windows), session ID (-1 when unknown) and the services it hosts. PID 4 is the System process.
function Get-AlwListener {
    param([int]$OwningPid)
    if ($script:AlwProc.ContainsKey($OwningPid)) { return $script:AlwProc[$OwningPid] }
    $info = @{ path = ''; session = -1; services = @() }
    if ($OwningPid -eq 4) {
        $info.path = 'System'; $info.session = 0
    } else {
        try {
            $proc = Get-Process -Id $OwningPid -ErrorAction Stop
            $info.session = [int]$proc.SessionId
            if (-not $isWow64) { $info.path = Get-RegProp $proc 'Path' }
        } catch { }
    }
    if ($script:AlwSvcByPid.ContainsKey($OwningPid)) { $info.services = @($script:AlwSvcByPid[$OwningPid]) }
    $script:AlwProc[$OwningPid] = $info
    return $info
}
# Program condition of a rule against the listener image path: yes, no or maybe. Paths are compared after
# removing \\?\ and \??\ prefixes and normalising drive paths; 8.3 short names give maybe.
function Test-AlwProgram {
    param([string]$RuleProgram, [string]$ListenerPath)
    if (-not $ListenerPath) { return 'maybe' }
    if ($RuleProgram -eq $ListenerPath) { return 'yes' }
    $pair = @($RuleProgram, $ListenerPath)
    for ($i = 0; $i -lt 2; $i++) {
        $text = $pair[$i] -replace '^\\\\\?\\', '' -replace '^\\\?\?\\', ''
        if ($text -match '^[A-Za-z]:[\\/]') { try { $text = [System.IO.Path]::GetFullPath($text) } catch { $text = $pair[$i] } }
        $pair[$i] = $text
    }
    if ($pair[0] -eq $pair[1]) { return 'yes' }
    if ($pair[0].Contains('~') -or $pair[1].Contains('~')) { return 'maybe' }
    $ruleLeaf = @($pair[0] -split '[\\/]')[-1]
    $listenerLeaf = @($pair[1] -split '[\\/]')[-1]
    if ($ruleLeaf -and $listenerLeaf -and $ruleLeaf -ne $listenerLeaf) { return 'no' }
    return 'maybe'
}
# One rule against one port and its listener: yes, no or maybe (a condition that cannot be checked)
function Test-AlwRule {
    param([hashtable]$Rule, [int]$Port, [hashtable]$Listener)
    $m = 'no'
    if ($Rule.anyPort) { $m = 'yes' }
    else { foreach ($range in @($Rule.ranges)) { if ($Port -ge [int]$range.lo -and $Port -le [int]$range.hi) { $m = 'yes' } } }
    if ($m -eq 'no' -and $Rule.maybeAll) { $m = 'maybe' }
    if ($m -eq 'no') { return 'no' }
    if ($Rule.cond) { $m = 'maybe' }
    if ($Rule.pkg) {
        if ($Listener.session -eq 0) { return 'no' }
        $m = 'maybe'
    }
    if ($Rule.program) {
        $programMatch = Test-AlwProgram $Rule.program $Listener.path
        if ($programMatch -eq 'no') { return 'no' }
        if ($programMatch -eq 'maybe') { $m = 'maybe' }
    }
    if ($Rule.service) {
        $hosted = @($Listener.services)
        if (-not $script:AlwSvcOk -or $hosted.Count -eq 0) { $m = 'maybe' }
        elseif ($Rule.service -ne '*' -and $hosted -notcontains $Rule.service) { return 'no' }
    }
    return $m
}

# Reads the firewall once per run. An error leaves every TCP verdict unknown (no-privilege) instead of
# stopping the collector.
function Initialize-PortAllowance {
    if ($script:AlwReady) { return }
    $script:AlwReady = $true
    try { Initialize-PortAllowanceRules }
    catch {
        $script:AlwPriv = $false
        Write-Warn "firewall rules not evaluated (inbound allowance recorded as unknown): $($_.Exception.Message)"
    }
}
# Sets the allowance state from the policy, then classifies the enabled inbound rules into AlwRules.
# Returns early, with the state flags set, whenever the rules cannot give a verdict.
function Initialize-PortAllowanceRules {
    $policy = Get-FwPolicy
    if ($script:FwForeign -or $policy -eq 'unknown') { $script:AlwPriv = $false; return }
    if ($policy -eq 'open') { return }
    $script:AlwDenyDef = $true
    if ($policy -eq 'mixed') { $script:AlwParsable = $false; return }
    $active = @($script:FwActive)
    # A profile in use with AllowInboundRules False ignores the local inbound rules
    foreach ($candidate in @($script:FwCandidates)) {
        if ((Get-RegProp $candidate 'AllowInboundRules') -eq 'False') { $script:AlwParsable = $false; return }
    }

    # Enabled inbound rules and their filters from the active policy store, one query per kind
    $rules = @()
    try {
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -ErrorAction Stop)
    } catch {
        # ObjectNotFound: no enabled inbound rule
        if ([string]$_.CategoryInfo.Category -ne 'ObjectNotFound') { $script:AlwPriv = $false; return }
        $rules = @()
    }
    if ($rules.Count -eq 0) { return }
    if ($rules.Count -gt 5000) {
        Write-Warn "firewall rules not evaluated: $($rules.Count) enabled inbound rules (inbound allowance recorded as unknown)"
        $script:AlwParsable = $false
        return
    }
    # CategoryOff: Windows Firewall does not enforce the rule because another product owns the firewall category
    foreach ($rule in $rules) {
        if ((Get-RegProp $rule 'EnforcementStatus') -match 'CategoryOff') { $script:FwForeign = $true; $script:AlwPriv = $false; return }
    }
    # Filters are read for all rules at once and joined by instance ID; one unreadable kind stops the evaluation
    try {
        $portMap = ConvertTo-AlwMap @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -ErrorAction Stop)
        $addrMap = ConvertTo-AlwMap @(Get-NetFirewallAddressFilter -PolicyStore ActiveStore -ErrorAction Stop)
        $appMap  = ConvertTo-AlwMap @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction Stop)
        $svcMap  = ConvertTo-AlwMap @(Get-NetFirewallServiceFilter -PolicyStore ActiveStore -ErrorAction Stop)
        $ifMap   = ConvertTo-AlwMap @(Get-NetFirewallInterfaceFilter -PolicyStore ActiveStore -ErrorAction Stop)
        $iftMap  = ConvertTo-AlwMap @(Get-NetFirewallInterfaceTypeFilter -PolicyStore ActiveStore -ErrorAction Stop)
        $secMap  = ConvertTo-AlwMap @(Get-NetFirewallSecurityFilter -PolicyStore ActiveStore -ErrorAction Stop)
    } catch { $script:AlwPriv = $false; return }

    # Services per process: Win32_Service
    try {
        foreach ($svcRow in @(Get-CimInstance -ClassName Win32_Service -Property Name, ProcessId -ErrorAction Stop)) {
            $svcPid = [int]$svcRow.ProcessId
            if ($svcPid -le 0) { continue }
            if (-not $script:AlwSvcByPid.ContainsKey($svcPid)) { $script:AlwSvcByPid[$svcPid] = @() }
            $script:AlwSvcByPid[$svcPid] += [string]$svcRow.Name
        }
        $script:AlwSvcOk = $true
    } catch { $script:AlwSvcOk = $false }

    foreach ($rule in $rules) {
        $action = [string]$rule.Action
        if ($action -ne 'Allow' -and $action -ne 'Block') { continue }
        $id = [string]$rule.InstanceID
        $rec = @{ block = ($action -eq 'Block'); anyPort = $false; ranges = @(); maybeAll = $false
                  cond = $false; pkg = $false; program = ''; service = ''; scoped = $false }

        # A rule limited to profiles: skipped when it covers none of the profiles in use, scoped when it
        # covers only some, unresolved when the profiles in use are not known
        $ruleProfile = [string]$rule.Profile
        if ($ruleProfile -ne 'Any') {
            $profileNames = @($ruleProfile -split ',\s*')
            if ($active.Count -eq 0) {
                $rec.cond = $true
            } else {
                $applies = @($active | Where-Object { $profileNames -contains $_ }).Count
                if ($applies -eq 0) { continue }
                if ($applies -lt $active.Count) { $rec.scoped = $true }
            }
        }

        # A rule without exactly one filter of each kind is kept as unresolved for every port
        $portFilter = $portMap[$id]; $addrFilter = $addrMap[$id]; $appFilter = $appMap[$id]; $svcFilter = $svcMap[$id]
        $ifFilter = $ifMap[$id]; $ifTypeFilter = $iftMap[$id]; $secFilter = $secMap[$id]
        if ($null -eq $portFilter -or $null -eq $addrFilter -or $null -eq $appFilter -or $null -eq $svcFilter -or
            $null -eq $ifFilter -or $null -eq $ifTypeFilter -or $null -eq $secFilter) {
            $rec.cond = $true; $rec.maybeAll = $true
            $script:AlwRules += $rec
            continue
        }

        # Only TCP ports get a verdict, so rules for other protocols are skipped
        $proto = [string]$portFilter.Protocol
        if ($proto -ne 'TCP' -and $proto -ne '6' -and $proto -ne 'Any') { continue }

        $portSpec = Get-AlwPortSpec $portFilter
        $rec.anyPort = $portSpec.anyPort; $rec.ranges = @($portSpec.ranges); $rec.maybeAll = $portSpec.maybeAll

        # Conditions that cannot be checked against a listener: users, machines, remote port, dynamic
        # target, authentication. Package and owner SIDs (app container rules) are matched by session only.
        foreach ($value in @((Get-RegProp $secFilter 'RemoteUser'), (Get-RegProp $secFilter 'RemoteMachine'), (Get-RegProp $secFilter 'LocalUser'),
                             (Get-RegProp $portFilter 'RemotePort'), (Get-RegProp $portFilter 'DynamicTarget'))) {
            if ($value -ne 'Any') { $rec.cond = $true }
        }
        $authentication = Get-RegProp $secFilter 'Authentication'
        if ($authentication -and $authentication -ne 'NotRequired') { $rec.cond = $true }
        $package = Get-RegProp $appFilter 'Package'
        $owner = Get-RegProp $rule 'Owner'
        if (($package -and $package -ne 'Any') -or ($owner -and $owner -ne 'Any')) { $rec.pkg = $true }
        # Rule programs may hold environment variables such as %SystemRoot%
        $program = Get-RegProp $appFilter 'Program'
        if ($program -and $program -ne 'Any') { $rec.program = [System.Environment]::ExpandEnvironmentVariables($program) }
        $service = Get-RegProp $svcFilter 'Service'
        if ($service -and $service -ne 'Any') { $rec.service = $service }

        # Scoped: limited by remote address, local address, interface or interface type
        $remoteScope = Get-AlwRemoteScope $addrFilter
        if ($remoteScope -eq 'scoped') { $rec.scoped = $true } elseif ($remoteScope -eq 'maybe') { $rec.cond = $true }
        $localAddress = Get-RegProp $addrFilter 'LocalAddress'
        if ($localAddress -and $localAddress -ne 'Any') { $rec.scoped = $true }
        foreach ($alias in @($ifFilter.InterfaceAlias)) {
            if (([string]$alias) -ne 'Any') { $rec.scoped = $true }
        }
        foreach ($ifType in @($ifTypeFilter.InterfaceType)) {
            if (([string]$ifType) -ne 'Any') { $rec.scoped = $true }
        }

        $script:AlwRules += $rec
    }
}

# Verdict of one port for one owning process, as @{ allowance; reason }. A matching block rule next to any
# matching allow rule gives unknown; otherwise an open match wins over maybe, and maybe over scoped.
function Get-AlwOwnerVerdict {
    param([int]$Port, [int]$OwningPid)
    $listener = Get-AlwListener $OwningPid
    $matchedOpen = $false; $matchedScoped = $false; $matchedMaybe = $false; $matchedBlock = $false
    foreach ($rule in $script:AlwRules) {
        $m = Test-AlwRule $rule $Port $listener
        if ($m -eq 'no') { continue }
        if ($rule.block) { $matchedBlock = $true }
        elseif ($m -eq 'maybe') { $matchedMaybe = $true }
        elseif ($rule.scoped) { $matchedScoped = $true }
        else { $matchedOpen = $true }
    }
    if ($matchedBlock -and ($matchedOpen -or $matchedScoped -or $matchedMaybe)) { return @{ allowance = 'unknown'; reason = 'unparsable-rule' } }
    if ($matchedOpen)   { return @{ allowance = 'open-any'; reason = 'rule-accept-any' } }
    if ($matchedMaybe)  { return @{ allowance = 'unknown'; reason = 'unparsable-rule' } }
    if ($matchedScoped) { return @{ allowance = 'restricted'; reason = 'rule-accept-scoped' } }
    return @{ allowance = 'blocked'; reason = 'policy-block-no-rule' }
}

# Inbound allowance and reason code of one listening port. UDP is not evaluated; owning processes that get
# different verdicts, or no recorded owner, give unknown.
function Get-PortAllowance {
    param([int]$Port, [string]$Protocol, [int[]]$Owners)
    Initialize-PortAllowance
    if ($Protocol -ne 'tcp') { return @{ allowance = 'unknown'; reason = 'udp-not-evaluated' } }
    if (-not $script:AlwPriv)    { return @{ allowance = 'unknown'; reason = 'no-privilege' } }
    if (-not $script:AlwDenyDef) { return @{ allowance = 'open-any'; reason = 'no-deny-policy' } }
    if (-not $script:AlwParsable){ return @{ allowance = 'unknown'; reason = 'unparsable-rule' } }

    $first = $null
    foreach ($ownerPid in @($Owners)) {
        $verdict = Get-AlwOwnerVerdict $Port $ownerPid
        if ($null -eq $first) { $first = $verdict }
        elseif ($verdict.allowance -ne $first.allowance) { return @{ allowance = 'unknown'; reason = 'unparsable-rule' } }
    }
    if ($null -eq $first) { return @{ allowance = 'unknown'; reason = 'unparsable-rule' } }
    return $first
}

# Adds allowance and allowanceReason to each port. After an error no port keeps a verdict: every TCP port
# becomes no-privilege, so the result never mixes evaluated and unevaluated ports.
if ($null -ne $openPorts) {
    $annotated = @()
    $alwFailed = $false
    foreach ($op in @($openPorts)) {
        $verdict = $null
        if (-not $alwFailed) {
            try { $verdict = Get-PortAllowance ([int]$op.port) ([string]$op.protocol) ([int[]]@($op.owners)) }
            catch {
                $alwFailed = $true
                $script:AlwPriv = $false
                Write-Warn "inbound allowance of a port not evaluated (recorded as unknown): $($_.Exception.Message)"
            }
        }
        if ($null -ne $verdict) { $op.allowance = $verdict.allowance; $op.allowanceReason = $verdict.reason }
        $annotated += $op
    }
    if ($alwFailed) {
        foreach ($op in $annotated) {
            $op.allowance = 'unknown'
            $op.allowanceReason = $(if ([string]$op.protocol -eq 'tcp') { 'no-privilege' } else { 'udp-not-evaluated' })
        }
    }
    $openPorts = $annotated
    Write-Log ("inbound allowance: " + $(if ($script:AlwPriv) { "evaluated" } else { "not readable (unknown)" }))
}

# ---------------------------------------------------------------- firewall and security agent state
Write-Log "collecting firewall and security agent state"

# $null is recorded as unknown. $defenderEnabled becomes network.edrXdrEnabled: Microsoft Defender
# Antivirus, another antivirus with real-time protection, or a listed endpoint agent service.
# IPS/IDS state is not read on Windows, so network.ipsIdsEnabled is always unknown.
$firewallEnabled = $null
$defenderEnabled = $null
$ipsIdsEnabled = $null

# Firewall: true when every profile in use denies inbound by default, false when none does, unknown for a
# mix, an unresolved value or another firewall product
try {
    $fwPolicy = Get-FwPolicy
    if ($script:FwForeign) { Write-Warn "found another firewall product or rules that are not enforced (firewall state recorded as unknown)" }
    elseif ($fwPolicy -eq 'deny') { $firewallEnabled = $true }
    elseif ($fwPolicy -eq 'open') { $firewallEnabled = $false }
    else { Write-Warn "firewall state not resolved (recorded as unknown)" }
} catch { Write-Warn "firewall state not readable (recorded as unknown)" }

try {
    $defender = Get-MpComputerStatus -ErrorAction Stop
    if ($null -ne $defender -and $defender.AntivirusEnabled -eq $true) {
        $defenderEnabled = $true
    }
} catch { Write-Warn "Defender state not readable; Security Center is read instead" }

# Security Center (client Windows only; on Windows Server the query fails and the value stays unknown).
# Bit 0x1000 of productState is set while real-time protection is on.
if ($defenderEnabled -ne $true) {
    try {
        $avProducts = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)
        $activeAv = @($avProducts | Where-Object { ($_.productState -band 0x1000) -ne 0 })
        $defenderEnabled = ($activeAv.Count -gt 0)
    } catch { Write-Warn "antivirus list not readable (recorded as unknown)" }
}

# Endpoint agent services: Defender for Endpoint, CrowdStrike Falcon, SentinelOne, Carbon Black, Cylance,
# Cortex XDR, Wazuh, ESET (in the order of the list)
if ($defenderEnabled -ne $true) {
    try {
        $edrServiceNames = @('Sense','CSFalconService','SentinelAgent','CbDefense','CylanceSvc','cyserver','WazuhSvc','ekrn')
        $edrRunning = @(Get-Service -Name $edrServiceNames -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' })
        if ($edrRunning.Count -gt 0) { $defenderEnabled = $true }
    } catch { Write-Warn "endpoint protection service list not readable" }
}

Write-Log ("Firewall: " + $(if ($null -eq $firewallEnabled) { "unknown" } else { $firewallEnabled }) + " / Defender: " + $(if ($null -eq $defenderEnabled) { "unknown" } else { $defenderEnabled }))

# ---------------------------------------------------------------- public address (-CollectPublicIp)
# Interface addresses first, then the cloud instance metadata service. Only yes, no or unknown is
# recorded; no address is written.

# True for a global unicast address: IPv6 in 2000::/3 except 2001:db8::/32; IPv4 except the private,
# shared, loopback, link-local, documentation, benchmarking, multicast and reserved ranges
function Test-PublicAddress {
    param([string]$Text)
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse(($Text -split '%')[0], [ref]$ip)) { return $false }
    $b = $ip.GetAddressBytes()
    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        if (([int]$b[0] -band 0xE0) -ne 0x20) { return $false }
        if ([int]$b[0] -eq 0x20 -and [int]$b[1] -eq 0x01 -and [int]$b[2] -eq 0x0D -and [int]$b[3] -eq 0xB8) { return $false }
        return $true
    }
    if ($b.Length -ne 4) { return $false }
    $a = [int]$b[0]; $c = [int]$b[1]; $d = [int]$b[2]
    if ($a -eq 0 -or $a -eq 10 -or $a -eq 127) { return $false }
    if ($a -eq 100 -and $c -ge 64 -and $c -le 127) { return $false }
    if ($a -eq 169 -and $c -eq 254) { return $false }
    if ($a -eq 172 -and $c -ge 16 -and $c -le 31) { return $false }
    if ($a -eq 192 -and $c -eq 0 -and ($d -eq 0 -or $d -eq 2)) { return $false }
    if ($a -eq 192 -and $c -eq 168) { return $false }
    if ($a -eq 198 -and ($c -eq 18 -or $c -eq 19)) { return $false }
    if ($a -eq 198 -and $c -eq 51 -and $d -eq 100) { return $false }
    if ($a -eq 203 -and $c -eq 0 -and $d -eq 113) { return $false }
    if ($a -ge 224) { return $false }
    return $true
}

# Link-local address of the cloud instance metadata service
$script:ImdsBase = 'http://169.254.169.254'

# Cloud vendor from SMBIOS data: 'aws', 'gcp', 'azure' (the asset tag Azure sets on its VMs) or ''.
# The metadata service is queried only when a vendor is found.
function Get-CloudVendorHint {
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $manufacturer = [string]$cs.Manufacturer
        $model = [string]$cs.Model
        if ($manufacturer -like '*Amazon*' -or $model -like '*Amazon*') { return 'aws' }
        if ($manufacturer -like '*Google*' -or $model -like '*Google Compute Engine*') { return 'gcp' }
    } catch { }
    try {
        foreach ($enc in @(Get-CimInstance -ClassName Win32_SystemEnclosure -ErrorAction Stop)) {
            if ([string]$enc.SMBIOSAssetTag -eq '7783-7084-3265-9085-8269-3286-77') { return 'azure' }
        }
    } catch { }
    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        if ([string]$bios.SMBIOSBIOSVersion -like '*amazon*' -or [string]$bios.Version -like '*amazon*') { return 'aws' }
    } catch { }
    return ''
}

# Body text of one metadata service request; throws on any failure. The proxy is disabled so that the
# request never leaves the host through a configured proxy; both timeouts are 2 seconds.
function Invoke-ImdsText {
    param([string]$Method, [string]$Url, [hashtable]$Headers)
    $req = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Url)
    $req.Method = $Method
    $req.Proxy = $null
    $req.Timeout = 2000
    $req.ReadWriteTimeout = 2000
    if ($Headers) { foreach ($k in $Headers.Keys) { $req.Headers[$k] = [string]$Headers[$k] } }
    if ($Method -eq 'PUT') { $req.ContentLength = 0 }
    $resp = $req.GetResponse()
    try {
        $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
        try { return $reader.ReadToEnd() } finally { $reader.Close() }
    } finally { $resp.Close() }
}

# True when the metadata service reports a public IPv4 address for the instance. AWS asks for an
# IMDSv2 session token first and falls back to a plain request. Throws when the service does not answer.
function Test-CloudPublicAddress {
    $vendor = Get-CloudVendorHint
    if ($vendor -ne 'aws' -and $vendor -ne 'gcp' -and $vendor -ne 'azure') { return $false }
    $body = ''
    if ($vendor -eq 'aws') {
        $token = ''
        try { $token = Invoke-ImdsText 'PUT' "$script:ImdsBase/latest/api/token" @{ 'X-aws-ec2-metadata-token-ttl-seconds' = '60' } } catch { $token = '' }
        $token = ([string]$token).Trim()
        if ($token) { $body = Invoke-ImdsText 'GET' "$script:ImdsBase/latest/meta-data/public-ipv4" @{ 'X-aws-ec2-metadata-token' = $token } }
        else { $body = Invoke-ImdsText 'GET' "$script:ImdsBase/latest/meta-data/public-ipv4" $null }
    } elseif ($vendor -eq 'gcp') {
        $body = Invoke-ImdsText 'GET' "$script:ImdsBase/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip" @{ 'Metadata-Flavor' = 'Google' }
    } else {
        $body = Invoke-ImdsText 'GET' "$script:ImdsBase/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text" @{ 'Metadata' = 'true' }
    }
    $first = (([string]$body) -split "`n")[0].Trim()
    if (-not $first) { return $false }
    return (Test-PublicAddress $first)
}

# Adapters skipped by the public address check: host-only and NAT virtual adapters
# (WSL, Hyper-V Default Switch, Docker, VMware, VirtualBox)
function Test-VirtualAdapter {
    param([string]$Alias)
    if (-not $Alias) { return $false }
    foreach ($pat in @('Loopback Pseudo-Interface*', 'vEthernet (WSL*', 'vEthernet (Default Switch)', '*DockerNAT*', 'VMware Network Adapter VMnet*', 'VirtualBox Host-Only*')) {
        if ($Alias -like $pat) { return $true }
    }
    return $false
}

$publicIpPresent = $null
if ($CollectPublicIp) {
    try {
        $ipAddrs = @(Get-NetIPAddress -ErrorAction Stop | Where-Object { $null -ne $_ -and -not (Test-VirtualAdapter ([string]$_.InterfaceAlias)) })
        if ($ipAddrs.Count -gt 0) {
            $publicIpPresent = $false
            # Addresses still being set up (Tentative) or no longer valid (Invalid) are skipped
            foreach ($ipEntry in $ipAddrs) {
                if ($ipEntry.AddressState -eq 'Tentative' -or $ipEntry.AddressState -eq 'Invalid') { continue }
                if (Test-PublicAddress ([string]$ipEntry.IPAddress)) { $publicIpPresent = $true; break }
            }
        }
    } catch { $publicIpPresent = $null; Write-Warn "IP address inventory unavailable (recorded as unknown)" }
    if ($publicIpPresent -ne $true) {
        try { if (Test-CloudPublicAddress) { $publicIpPresent = $true } }
        catch { Write-Warn "cloud metadata query not available (public address result unchanged)" }
    }
    Write-Log ("Public address present: " + $(if ($null -eq $publicIpPresent) { "unknown" } else { $publicIpPresent }))
} else {
    Write-Log "public address presence not recorded (-CollectPublicIp records it)"
}

# Asset importance as recorded: 1-4 become low, medium, high, critical; 0 or empty records nothing
$assetImportance = ''
$impRaw = if ($AssetImportance) { $AssetImportance.Trim() } else { '' }
switch ($impRaw) {
    ''  { }
    '0' { }
    '1' { $assetImportance = 'low' }
    '2' { $assetImportance = 'medium' }
    '3' { $assetImportance = 'high' }
    '4' { $assetImportance = 'critical' }
    default { Write-Warn "AssetImportance ignored: use 1-4 (1=low 2=medium 3=high 4=critical) or 0 for not set" }
}

# ---------------------------------------------------------------- installed software
Write-Log "collecting installed software"

# Registry Uninstall keys (machine 64-bit and 32-bit views, current user, loaded user profiles under
# HKEY_USERS), then Store apps. One entry per name and version; $systemComponents stays $null (not
# measured) when the machine keys cannot be read.
$systemComponents = @()
$componentsProbed = $true
$seenComponents = @{}
$script:UninstallSkipped = 0
$uninstallKey = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'

# Uninstall entries of one registry hive and view: emits one table of value texts per subkey. A subkey
# that cannot be read is counted in UninstallSkipped; a hive that cannot be opened throws.
function Get-UninstallEntry {
    param([Microsoft.Win32.RegistryHive]$Hive, [Microsoft.Win32.RegistryView]$View, [string]$SubKey)
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($Hive, $View)
    try {
        $root = $base.OpenSubKey($SubKey)
        if ($null -eq $root) { return }
        try {
            foreach ($subName in $root.GetSubKeyNames()) {
                try {
                    $sub = $root.OpenSubKey($subName)
                    if ($null -eq $sub) { continue }
                    try {
                        $entry = @{}
                        foreach ($valueName in @('DisplayName', 'DisplayVersion', 'Publisher', 'SystemComponent', 'ParentKeyName', 'ReleaseType')) {
                            $value = $sub.GetValue($valueName)
                            $entry[$valueName] = if ($null -eq $value) { '' } else { [string]$value }
                        }
                        $entry
                    } finally { $sub.Close() }
                } catch { $script:UninstallSkipped++ }
            }
        } finally { $root.Close() }
    } finally { $base.Close() }
}

try {
    $uninstallEntries = @(Get-UninstallEntry 'LocalMachine' 'Registry64' $uninstallKey)
    $uninstallEntries += @(Get-UninstallEntry 'LocalMachine' 'Registry32' $uninstallKey)
    $userHivesUnread = 0
    try { $uninstallEntries += @(Get-UninstallEntry 'CurrentUser' 'Registry64' $uninstallKey) } catch { $userHivesUnread++ }
    # Loaded hives of local, domain (S-1-5-21) and Microsoft Entra (S-1-12-1) user accounts; the *_Classes
    # hives and service accounts do not match
    $userSids = @()
    try {
        $userSids = @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName } | Where-Object { $_ -match '^S-1-(5-21|12-1)-[0-9-]+$' })
    } catch { $userSids = @() }
    foreach ($sid in $userSids) {
        try { $uninstallEntries += @(Get-UninstallEntry 'Users' 'Registry64' "$sid\$uninstallKey") } catch { $userHivesUnread++ }
    }
    if ($userHivesUnread -gt 0) { Write-Warn "user profiles whose software list was not read: $userHivesUnread (not included)" }

    foreach ($item in $uninstallEntries) {
        $displayName = ([string]$item['DisplayName']).Trim()
        if (-not $displayName) { continue }

        # Skipped: entries hidden from the installed programs list (SystemComponent), parts of another
        # entry (ParentKeyName), and updates
        if ($item['SystemComponent'] -eq '1') { continue }
        if ($item['ParentKeyName']) { continue }
        if ($item['ReleaseType'] -in @('Security Update', 'Update Rollup', 'Hotfix')) { continue }
        if ($displayName -match 'KB\d{6,}') { continue }

        $displayVersion = ([string]$item['DisplayVersion']).Trim()
        $publisherName  = ([string]$item['Publisher']).Trim()

        $dedupKey = "$displayName|$displayVersion"
        if ($seenComponents.ContainsKey($dedupKey)) { continue }
        $seenComponents[$dedupKey] = $true

        $systemComponents += [ordered]@{
            type       = 'application'
            name       = $displayName
            version    = $displayVersion
            publisher  = $publisherName
            manager    = 'windows'
        }
    }
    if ($script:UninstallSkipped -gt 0) { Write-Warn "uninstall entries not readable: $($script:UninstallSkipped) (not included)" }
} catch {
    Write-Warn "installed software not read: $($_.Exception.Message)"
    $componentsProbed = $false
}

# Store and MSIX apps: Get-AppxPackage (all users when elevated), without frameworks, resource packages and system-signed apps
if ($componentsProbed) {
    try {
        $appxPackages = @()
        try { $appxPackages = @(Get-AppxPackage -AllUsers -ErrorAction Stop) }
        catch { $appxPackages = @(Get-AppxPackage -ErrorAction Stop) }
        foreach ($ap in $appxPackages) {
            if ((Get-RegProp $ap 'IsFramework') -eq 'True' -or (Get-RegProp $ap 'IsResourcePackage') -eq 'True' -or (Get-RegProp $ap 'SignatureKind') -eq 'System') { continue }
            $apName = Get-RegProp $ap 'Name'
            $apVersion = Get-RegProp $ap 'Version'
            if (-not $apName) { continue }
            $dedupKey = "$apName|$apVersion"
            if ($seenComponents.ContainsKey($dedupKey)) { continue }
            $seenComponents[$dedupKey] = $true
            $apPublisher = if ((Get-RegProp $ap 'Publisher') -match 'CN=([^,]+)') { $Matches[1].Trim().Trim('"') } else { '' }
            $systemComponents += [ordered]@{
                type      = 'application'
                name      = $apName
                version   = $apVersion
                publisher = $apPublisher
                manager   = 'appx'
            }
        }
    } catch { Write-Warn "Store apps not listed (not included): $($_.Exception.Message)" }
}

if (-not $componentsProbed) { $systemComponents = $null }
Write-Log ("installed software: " + $(if ($null -eq $systemComponents) { "not measured" } else { $systemComponents.Count }))

# ---------------------------------------------------------------- hardware
# CPU from HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0, firmware from HKLM\HARDWARE\DESCRIPTION\System\BIOS
$hardwareComponents = @()
$hwProbed = $false
try {
    $cpuReg = Get-ItemProperty -Path 'HKLM:\HARDWARE\DESCRIPTION\System\CentralProcessor\0' -ErrorAction Stop
    $cpuName = (Get-RegProp $cpuReg 'ProcessorNameString').Trim()
    $cpuVendor = (Get-RegProp $cpuReg 'VendorIdentifier').Trim()
    if ($cpuName -or $cpuVendor) {
        $hwProbed = $true
        $cpuProps = @([ordered]@{ name = 'hexamind:obom:hw.class'; value = 'cpu' })
        if ((Get-RegProp $cpuReg 'Identifier') -match 'Family (\d+) Model (\d+) Stepping (\d+)') {
            $cpuProps += [ordered]@{ name = 'hexamind:obom:cpu.family'; value = $Matches[1] }
            $cpuProps += [ordered]@{ name = 'hexamind:obom:cpu.model'; value = $Matches[2] }
            $cpuProps += [ordered]@{ name = 'hexamind:obom:cpu.stepping'; value = $Matches[3] }
        }
        # 'Update Revision' is a binary value; it is written as hex without decoding
        $ucode = $cpuReg.PSObject.Properties['Update Revision']
        if ($null -ne $ucode -and $ucode.Value -is [byte[]] -and $ucode.Value.Length -gt 0) {
            $cpuProps += [ordered]@{ name = 'hexamind:obom:cpu.microcodeRaw'; value = (($ucode.Value | ForEach-Object { $_.ToString('x2') }) -join '') }
        }
        $cpu = [ordered]@{ type = 'device'; 'bom-ref' = 'hw:cpu'; name = $(if ($cpuName) { $cpuName } else { $cpuVendor }) }
        if ($cpuVendor) { $cpu.publisher = $cpuVendor }
        $cpu.properties = $cpuProps
        $hardwareComponents += $cpu
    }
} catch { if (-not $NoHardware) { Write-Warn "CPU details not readable: $($_.Exception.Message)" } }
try {
    $biosReg = Get-ItemProperty -Path 'HKLM:\HARDWARE\DESCRIPTION\System\BIOS' -ErrorAction Stop
    $biosVersion = (Get-RegProp $biosReg 'BIOSVersion').Trim()
    if ($biosVersion) {
        $hwProbed = $true
        $sysProduct = (Get-RegProp $biosReg 'SystemProductName').Trim()
        $sysVendor = (Get-RegProp $biosReg 'SystemManufacturer').Trim()
        $fw = [ordered]@{ type = 'firmware'; 'bom-ref' = 'hw:firmware'; name = $(if ($sysProduct) { $sysProduct } else { 'system firmware' }); version = $biosVersion }
        if ($sysVendor) { $fw.publisher = $sysVendor }
        $fwProps = @([ordered]@{ name = 'hexamind:obom:hw.class'; value = 'firmware' })
        $biosVendor = (Get-RegProp $biosReg 'BIOSVendor').Trim()
        $biosDate = (Get-RegProp $biosReg 'BIOSReleaseDate').Trim()
        if ($biosVendor) { $fwProps += [ordered]@{ name = 'hexamind:obom:firmware.vendor'; value = $biosVendor } }
        if ($biosDate) { $fwProps += [ordered]@{ name = 'hexamind:obom:firmware.date'; value = $biosDate } }
        $fw.properties = $fwProps
        $hardwareComponents += $fw
    }
} catch { if (-not $NoHardware) { Write-Warn "firmware details not readable: $($_.Exception.Message)" } }
# -NoHardware: the probes above still run, but nothing from them is written and hardware.measured is false
if ($NoHardware) {
    $hardwareComponents = @(); $hwProbed = $false
    Write-Log "hardware details not recorded (-NoHardware)"
}

# ---------------------------------------------------------------- running services (-CollectServices)
# Get-Service, binary from HKLM\SYSTEM\CurrentControlSet\Services\<name>\ImagePath, product name and
# version from the binary's version info. A service whose product is already listed marks that entry as
# running; other non-Microsoft products are added. Services that cannot be tied to one binary or product
# (shared hosts such as svchost.exe, missing files) are counted as unmapped.
$servicesProbed = $false
$svcRunning = 0
$svcUnmapped = 0
if ($CollectServices) {
    try {
        $runningServices = @(Get-Service -ErrorAction Stop | Where-Object { [string]$_.Status -eq 'Running' })
        $servicesProbed = $true
        foreach ($svc in $runningServices) {
            $svcRunning++
            try {
                $img = (Get-RegProp (Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $svc.Name) -ErrorAction Stop) 'ImagePath').Trim()
                # ImagePath forms: quoted path with arguments, unquoted path with arguments, \??\ prefix,
                # \SystemRoot\ prefix, or a path relative to the Windows directory (drivers)
                $img = [Environment]::ExpandEnvironmentVariables($img)
                $exe = if ($img.StartsWith('"')) { $img.Substring(1).Split('"')[0] } elseif ($img -match '^(.+?\.exe)') { $Matches[1] } else { $img }
                $exe = $exe -replace '^\\\?\?\\', ''
                if ($exe -like '\SystemRoot\*') { $exe = ([string]$env:SystemRoot).TrimEnd('\') + $exe.Substring(11) }
                if ($exe -and $exe -notmatch '^([A-Za-z]:\\|\\\\)') { $exe = ([string]$env:SystemRoot).TrimEnd('\') + '\' + $exe.TrimStart('\') }
                if (-not $exe -or $exe -match '\\(svchost|lsass|services)\.exe$' -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { $svcUnmapped++; continue }
                $vi = (Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo
                # Company name from the version info, not a signature check
                $vPub = ([string]$vi.CompanyName).Trim()
                if ($vPub -eq 'Microsoft Corporation') { continue }
                $vName = ([string]$vi.ProductName).Trim()
                if (-not $vName) { $vName = ([string]$vi.FileDescription).Trim() }
                $vVer = ([string]$vi.ProductVersion).Trim()
                if (-not $vName) { $svcUnmapped++; continue }
                if ($null -eq $systemComponents) { continue }
                $match = @($systemComponents | Where-Object { $_.name -eq $vName -and $_.version -eq $vVer }) | Select-Object -First 1
                if ($match) { $match.running = $true; continue }
                $dedupKey = "$vName|$vVer"
                if ($seenComponents.ContainsKey($dedupKey)) { continue }
                $seenComponents[$dedupKey] = $true
                $systemComponents += [ordered]@{ type = 'application'; name = $vName; version = $vVer; publisher = $vPub; manager = 'service'; running = $true }
            } catch { $svcUnmapped++ }
        }
    } catch { Write-Warn "running services not read: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------- OBOM document
Write-Log "building the CycloneDX OBOM"

$timestamp    = Get-IsoTimestamp
$serialNumber = "urn:uuid:$(New-Uuid)"

# 'true', 'false', or 'unknown' for a value that was not read ($null); never false by default
function ConvertTo-TriState {
    param($Value)
    if ($Value -eq $true) { return 'true' }
    if ($Value -eq $false) { return 'false' }
    return 'unknown'
}
# Bind address without brackets or zone index; '*' means any address
function Get-NormalizedBind {
    param([string]$Addr)
    $a = if ($null -eq $Addr) { '' } else { $Addr.Trim() }
    if ($a -eq '*') { return '0.0.0.0' }
    if ($a.StartsWith('[') -and $a.EndsWith(']')) { $a = $a.Substring(1, $a.Length - 2) }
    $z = $a.IndexOf('%')
    if ($z -gt 0) { $a = $a.Substring(0, $z) }
    return $a
}
# Bind scope of a listening socket: loopback, any or interface. Only the scope is written, never the address.
function Get-BindScope {
    param([string]$Addr)
    $a = (Get-NormalizedBind $Addr).ToLower()
    if (-not $a -or $a -eq '0.0.0.0' -or $a -eq '::') { return 'any' }
    if ($a -like '127.*' -or $a -eq '::1' -or $a -like '::ffff:127.*') { return 'loopback' }
    return 'interface'
}

$osComponent = [ordered]@{
    type       = 'operating-system'
    'bom-ref'  = ('os:' + (($osProductName -replace '\s+', '-').ToLower()) + '@' + $osDisplayVersion)
    name       = $osProductName
    version    = $osDisplayVersion
}
if ($osPurl) { $osComponent.purl = $osPurl }
if ($osCpe)  { $osComponent.cpe  = $osCpe }
$osComponent.properties = @([ordered]@{ name = 'hexamind:obom:kernelVersion'; value = $osBuildString })

$components = @($osComponent)
if ($null -ne $systemComponents) {
    foreach ($sc in @($systemComponents)) {
        $scManager = if ($sc.manager) { $sc.manager } else { 'windows' }
        $c = [ordered]@{
            type      = 'application'
            'bom-ref' = ($scManager + ':' + $sc.name + '@' + $sc.version)
            name      = $sc.name
        }
        if ($sc.version) { $c.version = $sc.version }
        if ($sc.publisher) { $c.publisher = $sc.publisher }
        $c.properties = @(
            [ordered]@{ name = 'hexamind:obom:manager'; value = $scManager },
            [ordered]@{ name = 'hexamind:obom:bucket';  value = 'system' }
        )
        if ($sc.Contains('running')) { $c.properties += [ordered]@{ name = 'hexamind:obom:runtime.running'; value = 'true' } }
        $components += $c
    }
}
$components += $hardwareComponents

# One CycloneDX service per listening port. endpoints holds only a placeholder for the bind scope
# (0.0.0.0 for any, 127.0.0.1 for loopback, nothing for interface). The services array is left out when
# the ports were not measured, so that it is not read as "no listening ports".
$services = @()
if ($null -ne $openPorts) {
    foreach ($op in @($openPorts)) {
        $svcName = if ($NoProcessNames -or $op.service -eq 'unknown') { '' } else { [string]$op.service }
        $scope = Get-BindScope $op.bindAddress
        $svc = [ordered]@{
            'bom-ref'  = ('svc:' + $op.protocol + ':' + $op.port)
            name       = $svcName
        }
        if ($scope -eq 'loopback') { $svc.endpoints = @(("{0}://127.0.0.1:{1}" -f $op.protocol.ToLower(), $op.port)) }
        elseif ($scope -eq 'any')  { $svc.endpoints = @(("{0}://0.0.0.0:{1}" -f $op.protocol.ToLower(), $op.port)) }
        $svc.properties = @(
            [ordered]@{ name = 'hexamind:obom:port';      value = [string]$op.port },
            [ordered]@{ name = 'hexamind:obom:protocol';  value = $op.protocol },
            [ordered]@{ name = 'hexamind:obom:process';   value = $svcName },
            [ordered]@{ name = 'hexamind:obom:bindScope'; value = $scope },
            [ordered]@{ name = 'hexamind:obom:state';     value = 'open' }
        )
        if ($op.allowance) {
            $svc.properties += [ordered]@{ name = 'hexamind:obom:allowance';           value = [string]$op.allowance }
            $svc.properties += [ordered]@{ name = 'hexamind:obom:allowanceReason';     value = [string]$op.allowanceReason }
            $svc.properties += [ordered]@{ name = 'hexamind:obom:observationSource';   value = 'collector' }
            $svc.properties += [ordered]@{ name = 'hexamind:obom:observationVantage';  value = 'host' }
        }
        $services += $svc
    }
}

# Document checksum: SHA-256 of the JSON serialised with this value empty, filled in after serialisation
$checksumProp = [ordered]@{ name = 'hexamind:obom:checksum'; value = '' }

# Host name: an explicit name wins; otherwise the computer name, or with -NoHostname the asset ID or a fixed placeholder
$assetIdForName = if ($AssetId -and $AssetId.Trim() -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { $AssetId.Trim() } else { '' }
$hostName = if ($EnvName -and $EnvName.Trim()) { $EnvName.Trim() }
    elseif ($NoHostname) { if ($assetIdForName) { $assetIdForName } else { 'unnamed-host' } }
    elseif ($env:COMPUTERNAME) { $env:COMPUTERNAME }
    else { [System.Environment]::MachineName }

$hostComponent = [ordered]@{
    type        = 'platform'
    'bom-ref'   = 'host'
    name        = $hostName
    description = "Runtime environment snapshot generated at $timestamp"
}

$assetIdClean = if ($AssetId) { $AssetId.Trim() } else { '' }
if ($assetIdClean -and $assetIdClean -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
    Write-Warn "AssetId ignored: start with a letter or digit, then use [A-Za-z0-9._-], up to 64 characters"
    $assetIdClean = ''
}
$mfp = if ($NoFingerprint) { @{ Fp = ''; Full = '' } } else { Get-MachineFingerprint }
$hostProps = @()
if ($assetIdClean) { $hostProps += [ordered]@{ name = 'hexamind:obom:asset.id'; value = $assetIdClean } }
if ($mfp.Fp) {
    $hostProps += [ordered]@{ name = 'hexamind:obom:asset.fingerprint'; value = $mfp.Fp }
    if ($mfp.Full) { $hostProps += [ordered]@{ name = 'hexamind:obom:asset.fingerprintFull'; value = $mfp.Full } }
    Write-Log "machine fingerprint recorded"
} elseif ($NoFingerprint) {
    Write-Log "machine fingerprint not recorded (-NoFingerprint)"
} else {
    Write-Log "machine fingerprint not available; matching falls back to the environment name"
}
if ($assetImportance) { $hostProps += [ordered]@{ name = 'hexamind:obom:asset.importance'; value = $assetImportance } }

$hostProps += [ordered]@{ name = 'hexamind:obom:network.firewallEnabled'; value = (ConvertTo-TriState $firewallEnabled) }
$hostProps += [ordered]@{ name = 'hexamind:obom:network.ipsIdsEnabled';   value = (ConvertTo-TriState $ipsIdsEnabled) }
$hostProps += [ordered]@{ name = 'hexamind:obom:network.edrXdrEnabled';   value = (ConvertTo-TriState $defenderEnabled) }
if ($CollectPublicIp) { $hostProps += [ordered]@{ name = 'hexamind:obom:network.publicIpPresent'; value = (ConvertTo-TriState $publicIpPresent) } }
# The automatic update setting is not read on Windows, so it is recorded as unknown rather than false
$hostProps += [ordered]@{ name = 'hexamind:obom:os.autoUpdateEnabled';    value = 'unknown' }
$hostProps += [ordered]@{ name = 'hexamind:obom:packages.measured';       value = (ConvertTo-TriState $componentsProbed) }
$hostProps += [ordered]@{ name = 'hexamind:obom:ports.measured';          value = (ConvertTo-TriState $portsProbed) }
$hostProps += [ordered]@{ name = 'hexamind:obom:hardware.measured';       value = (ConvertTo-TriState $hwProbed) }
if ($servicesProbed) {
    $hostProps += [ordered]@{ name = 'hexamind:obom:services.measured'; value = 'true' }
    $hostProps += [ordered]@{ name = 'hexamind:obom:services.running';  value = [string]$svcRunning }
    $hostProps += [ordered]@{ name = 'hexamind:obom:services.unmapped'; value = [string]$svcUnmapped }
}
if ($lastPatchDate) { $hostProps += [ordered]@{ name = 'hexamind:obom:os.lastPatchDate'; value = $lastPatchDate } }
$hostComponent.properties = @($hostProps)

$metaProps = @(
    [ordered]@{ name = 'hexamind:obom:profile';        value = 'obom' },
    [ordered]@{ name = 'hexamind:obom:profileVersion'; value = '1' },
    [ordered]@{ name = 'hexamind:obom:bomType';        value = 'deployed' },
    $checksumProp
)

$rsbomObject = [ordered]@{
    '$schema'    = 'http://cyclonedx.org/schema/bom-1.7.schema.json'
    bomFormat    = 'CycloneDX'
    specVersion  = '1.7'
    serialNumber = $serialNumber
    version      = 1
    metadata     = [ordered]@{
        timestamp  = $timestamp
        lifecycles = @([ordered]@{ phase = 'operations' })
        tools      = [ordered]@{ components = @([ordered]@{ type = 'application'; name = 'rsbom-builder-ps1'; version = $RSBOM_BUILDER_VERSION; manufacturer = [ordered]@{ name = 'RoundBird' } }) }
        component  = $hostComponent
        properties = @($metaProps)
    }
    components   = @($components)
}
if ($null -ne $openPorts) { $rsbomObject.services = @($services) }

# -Depth 10: at the default depth of 2, ConvertTo-Json in Windows PowerShell 5.1 silently writes deeper
# objects as type names
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$rsbomJson = $rsbomObject | ConvertTo-Json -Depth 10 -Compress:$false

$sha256 = New-Object System.Security.Cryptography.SHA256CryptoServiceProvider
try {
    $digestBytes = $sha256.ComputeHash($utf8NoBom.GetBytes($rsbomJson))
} finally {
    $sha256.Dispose()
}
$checksumProp.value = [System.BitConverter]::ToString($digestBytes).Replace('-', '').ToLowerInvariant()
$rsbomJson = $rsbomObject | ConvertTo-Json -Depth 10 -Compress:$false

# ---------------------------------------------------------------- output file
# A relative path is resolved against the PowerShell location: .NET file methods would use the process
# working directory, which can differ from it.
$absOut = if ([System.IO.Path]::IsPathRooted($OutputFile)) {
    [System.IO.Path]::GetFullPath($OutputFile)
} else {
    [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutputFile))
}
# On a local drive the OBOM is written to a new file beside the output path. That file is created with an
# ACL without inherited entries that gives full control to the current user, Administrators
# (S-1-5-32-544) and SYSTEM (S-1-5-18), and then takes the output path. An existing file or link there is
# removed, never written to: another user could own it or hold it open. A failure stops the run (exit 1).
# On a UNC path or network drive, or when the drive type cannot be read, the output path is written
# directly, no ACL is set and a warning is printed.
$outRemote = $absOut.StartsWith('\\')
if (-not $outRemote) {
    try { $outRemote = ((New-Object System.IO.DriveInfo([System.IO.Path]::GetPathRoot($absOut))).DriveType -eq [System.IO.DriveType]::Network) } catch { $outRemote = $true }
}
$outStage = ''
$outStream = $null
$outError = ''
try {
    if ($outRemote) {
        Write-Warn "output is on a network path: access is not restricted by this script"
        [System.IO.File]::WriteAllText($absOut, $rsbomJson, $utf8NoBom)
    } else {
        $outAcl = New-Object System.Security.AccessControl.FileSecurity
        $outAcl.SetAccessRuleProtection($true, $false)
        foreach ($aclSid in @([System.Security.Principal.WindowsIdentity]::GetCurrent().User,
                              (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')),
                              (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')))) {
            $outAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($aclSid, 'FullControl', 'Allow')))
        }
        $outStage = Join-Path ([System.IO.Path]::GetDirectoryName($absOut)) ('.opsbom-' + [System.Guid]::NewGuid().ToString('N') + '.tmp')
        $outRights = [System.Security.AccessControl.FileSystemRights]::Write
        # .NET Framework takes the ACL in the FileStream constructor, .NET (PowerShell 7) in an extension method
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            $outStream = [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.FileInfo($outStage)), [System.IO.FileMode]::CreateNew, $outRights, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $outAcl)
        } else {
            $outStream = New-Object System.IO.FileStream($outStage, [System.IO.FileMode]::CreateNew, $outRights, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::None, $outAcl)
        }
        $outBytes = $utf8NoBom.GetBytes($rsbomJson)
        $outStream.Write($outBytes, 0, $outBytes.Length)
        $outStream.Dispose()
        # A file system without ACLs (FAT, exFAT) ignores the one given at creation
        $outProtected = $false
        try { $outProtected = (Get-Acl -LiteralPath $outStage).AreAccessRulesProtected } catch { $outProtected = $false }
        if (-not $outProtected) { Write-Warn "access to the output file not restricted: the file system does not keep access rules" }
        [System.IO.File]::Delete($absOut)
        [System.IO.File]::Move($outStage, $absOut)
    }
} catch {
    $outError = $_.Exception.Message
    if ($null -ne $outStream) { $outStream.Dispose() }
    if ($outStage) { Remove-Item -LiteralPath $outStage -Force -ErrorAction SilentlyContinue }
}
if ($outError) {
    Write-Err "cannot write ${OutputFile}: $outError"
    Clear-UploadSecret
    Stop-Collector 1
    . $hxRestoreCaller
    return
}
Write-Log ("open-ports=" + $(if ($null -eq $openPorts) { "not-measured" } else { $openPorts.Count }) + ", system-components=" + $(if ($null -eq $systemComponents) { "not-measured" } else { $systemComponents.Count }))
Write-Host "[+] CycloneDX 1.7 OBOM written to $OutputFile" -ForegroundColor Green

# ---------------------------------------------------------------- upload
# Every exit from here on clears the key first (Clear-UploadSecret).
# No computer name, no fingerprint and no asset ID: the receiver cannot tell hosts apart, so nothing is sent
if (-not $SkipSend -and $ApiKey -and $Endpoint -and $hostName -eq 'unnamed-host' -and -not $mfp.Fp -and -not $assetIdClean) {
    Write-Warn "not uploaded: no computer name, no machine fingerprint and no asset ID (set -AssetId so that the receiving server can tell hosts apart); OBOM saved to $OutputFile"
    Clear-UploadSecret
    Stop-Collector 1
    . $hxRestoreCaller
    return
}
if ($SkipSend -or -not $ApiKey -or -not $Endpoint) {
    # Any upload setting without the other half is an upload that was asked for and not made (exit 1)
    $uploadAsked = (-not $SkipSend) -and ($ApiKey -or $Endpoint -or $env:HX_API_KEY_FILE)
    if ($uploadAsked) {
        $uploadMissing = if (-not $ApiKey) { 'no collection key (HX_API_KEY or HX_API_KEY_FILE)' } else { 'HX_ENDPOINT is not set' }
        Write-Warn "not uploaded: $uploadMissing; OBOM saved to $OutputFile"
    } elseif (-not $ApiKey) {
        Write-Log "HX_API_KEY not set; OBOM saved to the file only"
        Write-Log "to upload: `$env:HX_API_KEY = 'hx_env_xxxx'; `$env:HX_ENDPOINT = 'https://<server>'; .\rsbom_builder.ps1"
    }
    Clear-UploadSecret
    if ($uploadAsked) { Stop-Collector 1 }
    . $hxRestoreCaller
    return
}

# Upload target check: https only, except a loopback host or HX_ALLOW_HTTP=1 (test servers)
$endpointUri = $null
$endpointOk = [System.Uri]::TryCreate($Endpoint, [System.UriKind]::Absolute, [ref]$endpointUri) -and (
    $endpointUri.Scheme -eq 'https' -or ($endpointUri.Scheme -eq 'http' -and ($endpointUri.IsLoopback -or $env:HX_ALLOW_HTTP -eq '1')))
if (-not $endpointOk) {
    Write-Warn "not uploaded: HX_ENDPOINT must start with https:// (HX_ALLOW_HTTP=1 allows http:// for test servers); OBOM saved to $OutputFile"
    Clear-UploadSecret
    Stop-Collector 1
    . $hxRestoreCaller
    return
}

# Upload to $Endpoint/api/environments/ingest. The signature is HMAC-SHA256 of the JSON with the key.
# The body is base64 of "Salted__", an 8-byte random salt and the AES-256-CBC ciphertext, with key and
# IV from PBKDF2-SHA256 (600000 iterations) of the key and salt: the same format as the Linux
# collector's `openssl enc -aes-256-cbc -pbkdf2 -iter 600000` (SHA-256 is the OpenSSL default digest).
Write-Log "uploading to the receiving server ($Endpoint)"

$plainBytes  = [System.Text.Encoding]::UTF8.GetBytes($rsbomJson)
$apiKeyBytes = [System.Text.Encoding]::UTF8.GetBytes($ApiKey)

$hmac           = [System.Security.Cryptography.HMACSHA256]::new($apiKeyBytes)
$signatureBytes = $hmac.ComputeHash($plainBytes)
$hmac.Dispose()
$signatureB64 = [System.Convert]::ToBase64String($signatureBytes)

Write-Log "encrypting the payload"

$salt = [byte[]]::new(8)
$rng  = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($salt)
$rng.Dispose()

# The constructor that takes a hash algorithm exists from .NET Framework 4.7.2; on an older framework the
# upload is skipped (exit 1)
$pbkdf2 = $null
try {
    $pbkdf2 = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
        $ApiKey,
        $salt,
        600000,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256
    )
} catch {
    Write-Err "not uploaded: the upload needs .NET Framework 4.7.2 or later (runtime version $([System.Environment]::Version))"
    Write-Warn "OBOM saved to $OutputFile; to upload it manually, use the web interface of the receiving server"
    Clear-UploadSecret
    Stop-Collector 1
    . $hxRestoreCaller
    return
}

# Key and IV are consecutive bytes of one PBKDF2 output, as in OpenSSL; do not derive them separately
$aesKey = $pbkdf2.GetBytes(32)
$aesIV  = $pbkdf2.GetBytes(16)
$pbkdf2.Dispose()

$aes         = [System.Security.Cryptography.Aes]::Create()
$aes.KeySize = 256
$aes.Key     = $aesKey
$aes.IV      = $aesIV
$aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
$aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7

$encryptor   = $aes.CreateEncryptor()
$cipherBytes = $encryptor.TransformFinalBlock($plainBytes, 0, $plainBytes.Length)
$encryptor.Dispose()
$aes.Dispose()

$magicBytes   = [System.Text.Encoding]::ASCII.GetBytes('Salted__')
$payloadBytes = $magicBytes + $salt + $cipherBytes
$encryptedB64 = [System.Convert]::ToBase64String($payloadBytes)

Write-Log "POST $Endpoint/api/environments/ingest"

$headers = @{
    'Authorization'        = "Bearer $ApiKey"
    'Content-Type'         = 'application/octet-stream'
    'X-Hexamind-Signature' = "sha256=$signatureB64"
    'X-Hexamind-Algo'      = 'AES-256-CBC-PBKDF2-SHA256-600000'
}

# TLS: when the process uses the system default (SystemDefault, 0) it is left as is; an explicit protocol
# list without TLS 1.2 gets TLS 1.2 added for this request and is restored afterwards
$tlsBefore = [System.Net.ServicePointManager]::SecurityProtocol
if ([int]$tlsBefore -ne 0 -and ([int]$tlsBefore -band [int][System.Net.SecurityProtocolType]::Tls12) -eq 0) {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]([int]$tlsBefore -bor [int][System.Net.SecurityProtocolType]::Tls12)
}

try {
    $response = $null
    # Redirects are not followed, so the key in the Authorization header goes only to the given address
    try {
        $response = Invoke-RestMethod `
            -Uri "$Endpoint/api/environments/ingest" `
            -Method Post `
            -Headers $headers `
            -Body $encryptedB64 `
            -TimeoutSec 120 `
            -MaximumRedirection 0 `
            -ErrorAction Stop
    } finally { [System.Net.ServicePointManager]::SecurityProtocol = $tlsBefore }

    Write-Host "[+] Environment registered" -ForegroundColor Green
    # Server text reaches the console only through Format-ServerText
    $respMessage = Format-ServerText (Get-RegProp $response 'message')
    $respEnvId   = Format-ServerText (Get-RegProp $response 'environmentId')
    $kc          = Format-ServerText (Get-RegProp $response 'keyConflict')
    if ($respMessage) { Write-Log "server message: $respMessage" }
    if ($respEnvId)   { Write-Log "Environment ID: $respEnvId" }
    if ($kc) {
        Write-Warn "asset key conflict ($kc); see the warning in the environment list"
        Write-Warn "the same asset ID may be set on another machine, or the hardware was replaced or cloned (VM)"
    }

    # The local file is removed only after a successful upload
    Remove-Item -LiteralPath $absOut -ErrorAction SilentlyContinue

} catch {
    $uploadError = $_
    $statusCode = 0
    try {
        if ($null -ne $uploadError.Exception.Response -and $null -ne $uploadError.Exception.Response.StatusCode) {
            $statusCode = [int]$uploadError.Exception.Response.StatusCode
        }
    } catch { }

    # The body comes from the WebException response stream in Windows PowerShell 5.1 and from ErrorDetails
    # in PowerShell 7, whose response object has no GetResponseStream
    $errBody = ''
    try {
        if ($null -ne $uploadError.Exception.Response) {
            $reader  = [System.IO.StreamReader]::new($uploadError.Exception.Response.GetResponseStream())
            $errBody = $reader.ReadToEnd()
            $reader.Dispose()
        }
    } catch { }
    if (-not $errBody -and $null -ne $uploadError.ErrorDetails -and $uploadError.ErrorDetails.Message) { $errBody = [string]$uploadError.ErrorDetails.Message }
    if (-not $errBody) { $errBody = [string]$uploadError.Exception.Message }

    Write-Err "upload failed (HTTP $statusCode): $(Format-ServerText $errBody)"
    Write-Warn "OBOM saved to $OutputFile; to upload it manually, use the web interface of the receiving server"
    Clear-UploadSecret
    Stop-Collector 1
    . $hxRestoreCaller
    return
}

Clear-UploadSecret
. $hxRestoreCaller
