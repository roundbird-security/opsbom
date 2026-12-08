# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ================================================================ main
$OUT_DIR = ''; $ASSET_ID = ''; $ONLY = ''; $SKIP = ''; $SEVERITY = ''; $RISK = ''; $BASELINE = 'auto'
$FULL = $false; $KEEP_ADDR = $false; $MASK_HOST = $false; $MASK_HOST_RE = ''; $TIMEOUT = '120'; $LIST = $false
$PROFILE_ARG = $null; $LIST_PROFILES = $false; $LIST_PACKS = $false
# Options are parsed from $args (no param() block), so that every usage error goes through Stop-Posture (exit 2).
$argv = @($args)
$i = 0
# NextValue NAME - the argument after option NAME; refuses a missing value or one that looks like an option. A
# comma list arrives as an array when the script is called with & from PowerShell; it is joined back with commas.
function NextValue([string]$Name) {
    $script:i++
    if ($script:i -ge $argv.Count) { Stop-Posture "$Name needs a value (see -Help)" }
    $v = $argv[$script:i]
    if ($v -is [array]) { return (@($v) -join ',') }
    $s = [string]$v
    if ($s -match '^-[A-Za-z]') { Stop-Posture "$Name needs a value (see -Help)" }
    return $s
}
while ($i -lt $argv.Count) {
    $a = [string]$argv[$i]
    $flag = $true
    # -Switch:$false from a PowerShell caller arrives in $args as "-Switch:" followed by the value
    if ($a -match '^(-[A-Za-z]+):$') {
        $a = $Matches[1]
        if ($i + 1 -lt $argv.Count) { $i++; $flag = [bool]$argv[$i] }
    }
    switch -Regex ($a) {
        '^-(o|OutputDir)$' { $OUT_DIR = NextValue $a }
        '^-AssetId$' { $ASSET_ID = NextValue $a }
        '^-Only$' { $ONLY = NextValue $a }
        '^-Skip$' { $SKIP = NextValue $a }
        '^-Severity$' { $SEVERITY = NextValue $a }
        '^-Risk$' { $RISK = NextValue $a }
        '^-Profile$' { $PROFILE_ARG = NextValue $a }
        '^-Baseline$' { $BASELINE = (NextValue $a).ToLowerInvariant() }
        '^-Full$' { $FULL = $flag }
        '^-KeepAddresses$' { $KEEP_ADDR = $flag }
        '^-MaskHostname$' { $MASK_HOST = $flag }
        '^-Timeout$' { $TIMEOUT = NextValue $a }
        '^-List$' { $LIST = $flag }
        '^-ListProfiles$' { $LIST_PROFILES = $flag }
        '^-ListPacks$' { $LIST_PACKS = $flag }
        '^-Version$' { [Console]::Out.WriteLine("opsbom-posture $POSTURE_CHECK_VERSION"); exit 0 }
        '^-(h|Help|\?)$' {
            # prints the header of this file from its second line up to the end-of-help marker
            foreach ($l in (Get-Content -LiteralPath $PSCommandPath | Select-Object -Skip 1)) { if ($l -eq '# ---- end of help') { break }; [Console]::Out.WriteLine(($l -replace '^# ?', '')) }
            exit 0
        }
        default { Stop-Posture "unknown option: $a (see -Help)" }
    }
    $i++
}

if ($TIMEOUT -notmatch '^[0-9]+$') { Stop-Posture '-Timeout needs a number of seconds' }
# more than 9 significant digits would overflow the [int] conversion below
if ($TIMEOUT.TrimStart('0').Length -gt 9) { Stop-Posture '-Timeout must be at most 86400 seconds' }
$TIMEOUT_S = [int]$TIMEOUT
if ($TIMEOUT_S -lt 5) { Stop-Posture '-Timeout must be at least 5 seconds' }
if ($TIMEOUT_S -gt 86400) { Stop-Posture '-Timeout must be at most 86400 seconds' }
if ($ASSET_ID -and $ASSET_ID -notmatch '^[A-Za-z0-9._-]{1,64}$') { Stop-Posture '-AssetId: use [A-Za-z0-9._-], up to 64 characters' }
if ($BASELINE -notin @('auto', 'server', 'pc')) { Stop-Posture '-Baseline: use auto, server or pc' }
# -MaskHostname: the computer name, the DNS host name and the fully qualified name, as one pattern for Mask
# (names shorter than 2 characters are not masked)
if ($MASK_HOST) {
    if (-not $ASSET_ID) { Stop-Posture '-MaskHostname needs -AssetId; without it the result is keyed by the host name' }
    $hostNames = @([string]$env:COMPUTERNAME)
    try {
        $dnsName = [string][System.Net.Dns]::GetHostName()
        $hostNames += $dnsName
        $dnsDomain = [string][System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().DomainName
        if ($dnsName -and $dnsDomain) { $hostNames += "$dnsName.$dnsDomain" }
    } catch { Write-Verbose 'DNS host name not available' }
    # longest first: the alternation then replaces the fully qualified name before its first label
    $hostNames = @($hostNames | Where-Object { $_ -and $_.Length -ge 2 } | Select-Object -Unique | Sort-Object -Property Length -Descending)
    $MASK_HOST_RE = (@($hostNames | ForEach-Object { [regex]::Escape($_) }) -join '|')
    if (-not $MASK_HOST_RE) { Stop-Posture '-MaskHostname: the host name is too short to mask' }
}
# -Profile: known profile ids only (checked before anything runs); PROFILE_LIST is the list without repeats for
# results.json, $profileSet the items of those profiles
$PROFILE_LIST = ''; $profileSet = @()
if ($null -ne $PROFILE_ARG) {
    $seen = @()
    foreach ($p in @($PROFILE_ARG -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $row = Get-BlockRows $PROFILES 3 | Where-Object { $_[0] -ceq $p } | Select-Object -First 1
        if (-not $row) {
            # control characters of the argument (C0, DEL and C1) are printed as \xHH, so that they cannot reach the console
            $shown = -join @($p.ToCharArray() | ForEach-Object { if ([int]$_ -lt 32 -or ([int]$_ -ge 127 -and [int]$_ -le 159)) { '\x{0:x2}' -f [int]$_ } else { [string]$_ } })
            Stop-Posture "unknown profile: $shown (see -ListProfiles)"
        }
        if ($seen -contains $p) { continue }
        $seen += $p; $profileSet += @($row[2] -split ',')
    }
    if ($seen.Count -eq 0) { Stop-Posture '-Profile needs a comma separated list of profile ids' }
    $PROFILE_LIST = $seen -join ','
}
$SEV_SEL = ''; $RISK_SEL = ''
if ($SEVERITY) { $SEV_SEL = NormList 'severity' $SEVERITY; if (-not $SEV_SEL) { Stop-Posture '-Severity: use H,M,L' } }
if ($RISK) { $RISK_SEL = NormList 'risk' $RISK; if (-not $RISK_SEL) { Stop-Posture '-Risk: use low,medium,high or L,M,H' } }

if ($LIST_PACKS) {
    Get-BlockRows $PACKS 6 | ForEach-Object { [Console]::Out.WriteLine(($_ -join "`t")) }
    exit 0
}
if ($LIST_PROFILES) {
    Get-BlockRows $PROFILES 3 | ForEach-Object { [Console]::Out.WriteLine(($_[0], $_[1], @($_[2] -split ',').Count) -join "`t") }
    exit 0
}
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Stop-Posture 'Run this script from 64-bit PowerShell (32-bit PowerShell on 64-bit Windows reads redirected registry and system folders).'
}
if ($BASELINE -eq 'auto') {
    $pt = ProductTypeReg
    if ($pt -eq 0) { Stop-Posture 'cannot read the OS product type; pass -Baseline server or pc' }
    $BASELINE = if ($pt -eq 1) { 'pc' } else { 'server' }
}
# items flagged win-server run only with the server baseline, items flagged win-pc only with the pc baseline
$OTHER_FLAG = if ($BASELINE -eq 'pc') { 'win-server' } else { 'win-pc' }
$ALL = @(Get-CatalogRows | Where-Object { -not (Test-Flag $_ $OTHER_FLAG) })
$ONLY = (($ONLY -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ','
$SKIP = (($SKIP -split ',') | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ','
foreach ($x in @(($ONLY -split ',') + ($SKIP -split ',')) | Where-Object { $_ }) {
    if (-not ($ALL | Where-Object { $_.Id -eq $x })) { Stop-Posture "unknown item id for the $BASELINE baseline: $x" }
}
$onlySet = @($ONLY -split ',' | Where-Object { $_ }); $skipSet = @($SKIP -split ',' | Where-Object { $_ })
$SELECTED = @($ALL | Where-Object {
        ((-not $PROFILE_LIST) -or $profileSet -contains $_.Id) -and
        ((-not $SEV_SEL) -or $SEV_SEL -like "*,$($_.Severity),*") -and ((-not $RISK_SEL) -or $RISK_SEL -like "*,$($_.Risk),*") -and
        ($onlySet.Count -eq 0 -or $onlySet -contains $_.Id) -and ($skipSet -notcontains $_.Id) })
if ($LIST) {
    foreach ($r in $SELECTED) { [Console]::Out.WriteLine(($r.Id, $r.Severity, $r.Category, $r.Policy, $r.Control, $r.Risk, $r.Title) -join "`t") }
    exit 0
}
if ($SELECTED.Count -eq 0) { Stop-Posture 'the selection contains no item' }

