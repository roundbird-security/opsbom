# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Tests of New-OutDir (posture_check.ps1) on Windows, where directory owners and access rules exist; the
# container run of unit.ps1 cannot cover them. The function is taken from the checker and called directly, which
# is the state after another user created the directory between the checker's check and its creation.
# Usage, in an elevated console: powershell -NoProfile -ExecutionPolicy Bypass -File posture\tests\win\outdir.ps1 [-Path FILE]
# Works in a new directory under TEMP, which is removed at the end. No check of the checker is run.
# Exit: 0 all cases passed, 1 a case failed, 2 not on Windows or not elevated.
param([string]$Path = '')
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { Write-Output 'outdir.ps1 runs on Windows only'; exit 2 }
$id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object System.Security.Principal.WindowsPrincipal($id)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Output 'outdir.ps1 needs an elevated console'; exit 2 }
if (-not $Path) { $Path = Join-Path $PSScriptRoot '..\..\posture_check.ps1' }
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $Path).Path, [ref]$null, [ref]$null)
foreach ($n in @('Test-Reparse', 'New-OutDir')) {
    $fn = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
    . ([scriptblock]::Create($fn.Extent.Text))
}
$SID_SYSTEM = 'S-1-5-18'; $SID_ADMINS = 'S-1-5-32-544'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('posture-outdir-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
$script:pass = 0; $script:fail = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { $script:pass++; Write-Output "  ok    $Name" } else { $script:fail++; Write-Output "  FAIL  $Name : $Detail" }
}
# Try-Dir PATH - message of the refusal, '' when New-OutDir accepted PATH
function Try-Dir([string]$P) { try { New-OutDir $P; return '' } catch { return $_.Exception.Message } }
function Sddl([string]$P) { return (Get-Acl -LiteralPath $P).Sddl }
function Restricted([string]$P) {
    $acl = Get-Acl -LiteralPath $P
    $ids = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique) -join ' '
    return ($acl.AreAccessRulesProtected -and $ids -eq ((@($id.User.Value, $SID_ADMINS, $SID_SYSTEM) | Sort-Object -Unique) -join ' '))
}

$p = Join-Path $root 'new'
$m = Try-Dir $p
Check 'new directory: created, access for the current user, Administrators and SYSTEM only' ($m -eq '' -and (Restricted $p)) $m

$p = Join-Path $root 'foreign'
$null = New-Item -ItemType Directory -Path $p
$null = & icacls.exe $p /setowner '*S-1-5-32-546'
$before = Sddl $p
$m = Try-Dir $p
Check 'directory owned by another account: refused, nothing changed' ($m -match 'created by another user' -and (Sddl $p) -eq $before) "[$m]"

$p = Join-Path $root 'filled'
$null = New-Item -ItemType Directory -Path $p
[System.IO.File]::WriteAllText((Join-Path $p 'x.txt'), 'x')
$before = Sddl $p
$m = Try-Dir $p
Check 'directory with content: refused, nothing changed' ($m -match 'not empty' -and (Sddl $p) -eq $before -and (Test-Path -LiteralPath (Join-Path $p 'x.txt'))) "[$m]"

$p = Join-Path $root 'own'
$null = New-Item -ItemType Directory -Path $p
$m = Try-Dir $p
Check 'own empty directory: accepted, access restricted' ($m -eq '' -and (Restricted $p)) "[$m]"

$t = Join-Path $root 'target'; $p = Join-Path $root 'junction'
$null = New-Item -ItemType Directory -Path $t
$null = New-Item -ItemType Junction -Path $p -Target $t
$before = Sddl $t
$m = Try-Dir $p
Check 'junction: refused, its target unchanged' ($m -match 'junction or symbolic link' -and (Sddl $t) -eq $before) "[$m]"

$m = Try-Dir (Join-Path $root 'none\child')
Check 'missing parent directory: refused' ($m -match 'parent directory does not exist') "[$m]"

[System.IO.Directory]::Delete((Join-Path $root 'junction'))
Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
Write-Output "outdir: $($script:pass) passed, $($script:fail) failed (PowerShell $($PSVersionTable.PSVersion))"
if ($script:fail -gt 0) { exit 1 }
exit 0
