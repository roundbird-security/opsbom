# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Output file and exit code tests of rsbom_builder.ps1 on Windows: runs the real collector.
# Usage, in an elevated console: powershell -NoProfile -ExecutionPolicy Bypass -File tests\ps1\windows.ps1 [-Path FILE]
# The collector runs under the PowerShell that runs this file (5.1 or 7). Files are written only to a new
# directory under TEMP, which is removed at the end. No case makes an upload: each stops before the request.
# Exit codes: 0 all cases passed, 1 a case failed, 2 not on Windows or not elevated.
param([string]$Path = '')
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Write-Output 'windows.ps1 runs on Windows only'; exit 2 }
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object System.Security.Principal.WindowsPrincipal($me)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Output 'windows.ps1 needs an elevated console'; exit 2 }
if (-not $Path) { $Path = Join-Path $PSScriptRoot '..\..\rsbom_builder.ps1' }
$Path = (Resolve-Path -LiteralPath $Path).Path
$PsExe = (Get-Process -Id $PID).Path
$Root = Join-Path ([System.IO.Path]::GetTempPath()) ('opsbom-win-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $Root
$script:Pass = 0; $script:Fail = 0
function Test-Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { $script:Pass++; Write-Output "ok    $Name" } else { $script:Fail++; Write-Output "FAIL  $Name  $Detail" }
}

# Start-Case NAME ARGS ENV: starts the collector in a new directory $Root\NAME with only the given HX_ variables
function Start-Case([string]$Name, [string]$Arguments = '', [hashtable]$Vars = @{}) {
    $dir = Join-Path $Root $Name
    if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Path $dir }
    $si = New-Object System.Diagnostics.ProcessStartInfo
    $si.FileName = $PsExe
    $si.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Path`" $Arguments"
    $si.WorkingDirectory = $dir
    $si.UseShellExecute = $false
    $si.RedirectStandardOutput = $true
    foreach ($k in @($si.EnvironmentVariables.Keys)) { if ($k -like 'HX_*') { $si.EnvironmentVariables.Remove($k) } }
    foreach ($k in $Vars.Keys) { $si.EnvironmentVariables[$k] = $Vars[$k] }
    $p = [System.Diagnostics.Process]::Start($si)
    return @{ Name = $Name; Dir = $dir; P = $p; Text = $p.StandardOutput.ReadToEndAsync() }
}
# Wait-Case CASE: waits for it, at most 240 seconds (then it is ended and its exit code is -1)
function Wait-Case($Case) {
    if ($Case.P.WaitForExit(240000)) { $Case.Code = $Case.P.ExitCode } else { $Case.P.Kill(); $Case.P.WaitForExit(); $Case.Code = -1 }
    $Case.Out = $Case.Text.Result
    return $Case
}
# Restricted FILE: no inherited entries, and only the current user, Administrators and SYSTEM are listed
function Test-Restricted([string]$File) {
    $acl = Get-Acl -LiteralPath $File
    $ids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    $want = @($me.User.Value, 'S-1-5-32-544', 'S-1-5-18') | Sort-Object -Unique
    return ($acl.AreAccessRulesProtected -and (($ids -join ' ') -eq ($want -join ' ')))
}
$OutName = 'opsbom.cdx.json'
$share = [System.IO.FileShare]'ReadWrite, Delete'

# held: a file at the output path that everyone may read and that another program holds open for reading
$held = Join-Path $Root "held\$OutName"
$null = New-Item -ItemType Directory -Path (Split-Path -Parent $held)
[System.IO.File]::WriteAllText($held, 'old')
$null = & icacls.exe $held /grant '*S-1-1-0:(F)'
$reader = New-Object System.IO.FileStream($held, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
# locked: the same without shared deletion, so the file cannot be replaced
$locked = Join-Path $Root "locked\$OutName"
$null = New-Item -ItemType Directory -Path (Split-Path -Parent $locked)
[System.IO.File]::WriteAllText($locked, 'old')
$lock = New-Object System.IO.FileStream($locked, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
# link: a symbolic link at the output path
$target = Join-Path $Root 'target.txt'
[System.IO.File]::WriteAllText($target, 'keep')
$null = New-Item -ItemType Directory -Path (Join-Path $Root 'link')
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $Root "link\$OutName") -Target $target

$fast = '-NoHardware -NoProcessNames'
$cases = @(
    @('plain', '', @{}), @('held', $fast, @{}), @('locked', $fast, @{}), @('link', $fast, @{}),
    @('key-only', $fast, @{ HX_API_KEY = 'hx_env_dummy' }),
    @('endpoint-only', $fast, @{ HX_ENDPOINT = 'https://192.0.2.1' }),
    @('key-file', $fast, @{ HX_API_KEY_FILE = (Join-Path $Root 'missing') }),
    @('skip-send', "$fast -SkipSend", @{ HX_API_KEY = 'hx_env_dummy' }),
    @('http', $fast, @{ HX_API_KEY = 'hx_env_dummy'; HX_ENDPOINT = 'http://192.0.2.1' }))
# Three at a time: more collectors at once wait for each other in WMI
$c = @{}
for ($i = 0; $i -lt $cases.Count; $i += 3) {
    $batch = @($cases[$i..([Math]::Min($i + 2, $cases.Count - 1))] | ForEach-Object { Start-Case $_[0] $_[1] $_[2] })
    foreach ($x in $batch) { $c[$x.Name] = Wait-Case $x }
}

$f = Join-Path $c['plain'].Dir $OutName
Test-Check 'plain run: exit 0, default file name, nothing else left in the directory' ($c['plain'].Code -eq 0 -and ((Get-ChildItem -LiteralPath $c['plain'].Dir -Force).Name -join ' ') -eq $OutName) "$($c['plain'].Code) $((Get-ChildItem -LiteralPath $c['plain'].Dir -Force).Name -join ' ') $($c['plain'].Out)"
$doc = if (Test-Path -LiteralPath $f) { [System.IO.File]::ReadAllText($f) | ConvertFrom-Json } else { $null }
Test-Check 'plain run: CycloneDX 1.7, root component is a platform' ($null -ne $doc -and $doc.specVersion -eq '1.7' -and $doc.metadata.component.type -eq 'platform')
Test-Check 'plain run: access for the current user, Administrators and SYSTEM only' ((Test-Path -LiteralPath $f) -and (Test-Restricted $f))

$buf = New-Object byte[] 65536
$reader.Position = 0; $n = $reader.Read($buf, 0, $buf.Length); $seen = [System.Text.Encoding]::UTF8.GetString($buf, 0, $n); $reader.Dispose()
Test-Check 'file held open by a reader: the reader sees nothing of the new document' ($seen -eq 'old') "read $n bytes, exit $($c['held'].Code)"
Test-Check 'file held open by a reader: replaced by a restricted file, or exit 1' ($c['held'].Code -eq 1 -or ($c['held'].Code -eq 0 -and (Test-Restricted $held))) "$($c['held'].Code) $($c['held'].Out)"
$lock.Dispose()
Test-Check 'file that cannot be replaced: exit 1, content kept, message, no temporary file' ($c['locked'].Code -eq 1 -and [System.IO.File]::ReadAllText($locked) -eq 'old' -and $c['locked'].Out -match 'cannot write' -and @(Get-ChildItem -LiteralPath $c['locked'].Dir -Force).Count -eq 1) "$($c['locked'].Code) $($c['locked'].Out)"
$lf = Join-Path $c['link'].Dir $OutName
Test-Check 'symbolic link at the output path: replaced by a file, its target untouched' ($c['link'].Code -eq 0 -and [System.IO.File]::ReadAllText($target) -eq 'keep' -and ((Get-Item -LiteralPath $lf -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 -and (Test-Restricted $lf)) "$($c['link'].Code) $($c['link'].Out)"

foreach ($x in @(@('key-only', 1, 'HX_ENDPOINT is not set'), @('endpoint-only', 1, 'no collection key'), @('key-file', 1, 'no collection key'), @('http', 1, 'must start with https://'), @('skip-send', 0, 'OBOM written'))) {
    $r = $c[$x[0]]
    Test-Check "upload settings, $($x[0]): exit $($x[1]), file kept" ($r.Code -eq $x[1] -and $r.Out -match [regex]::Escape($x[2]) -and (Test-Path -LiteralPath (Join-Path $r.Dir $OutName))) "$($r.Code) $($r.Out)"
}

Remove-Item -LiteralPath $Root -Recurse -Force -ErrorAction SilentlyContinue
Write-Output "passed $($script:Pass) / $($script:Pass + $script:Fail) (PowerShell $($PSVersionTable.PSVersion))"
if ($script:Fail -gt 0) { exit 1 }
exit 0
