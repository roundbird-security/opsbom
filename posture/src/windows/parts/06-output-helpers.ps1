# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- output helpers (the only writers)
# tests/win/unit.ps1 checks statically that every command or method that can write is inside these functions.
# Write-OutFile PATH TEXT - UTF-8 without BOM (in Windows PowerShell 5.1, Out-File writes UTF-16 and
# Set-Content the ANSI code page, and -Encoding UTF8 adds a BOM)
function Write-OutFile([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}
# Test-Reparse PATH - true for a junction or symbolic link (false when the path cannot be read)
function Test-Reparse([string]$Path) {
    try { $it = Get-Item -LiteralPath $Path -Force -ErrorAction Stop } catch { return $false }
    return (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}
# Remove-OutFile PATH - delete PATH only when it is inside the output directory and is not a junction or
# symbolic link, so a link placed there is never followed into a deletion outside it
function Remove-OutFile([string]$Path) {
    if ($Path -and $script:OUT_ROOT -and $Path.StartsWith($script:OUT_ROOT, [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Reparse $Path) { Write-PostureLog "warning: not removed, it is a junction or symbolic link: $Path"; return }
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
}
# New-OutDir PATH - create PATH (its parent must exist) with a protected ACL that grants full control to SYSTEM,
# Administrators and the current user only; refuses a junction or symbolic link. CreateDirectory also succeeds on
# an existing directory, so the caller checks that PATH does not exist. SetAccessControl is a DirectoryInfo
# method in .NET Framework (Windows PowerShell 5.1) and an extension method in .NET (PowerShell 7, unit tests).
function New-OutDir([string]$Path) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { throw "the parent directory does not exist: $parent" }
    $d = [System.IO.Directory]::CreateDirectory($Path)
    if (Test-Reparse $Path) { throw 'it is a junction or symbolic link (nothing was changed or removed)' }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($sid in @((New-Object System.Security.Principal.SecurityIdentifier($SID_SYSTEM)), (New-Object System.Security.Principal.SecurityIdentifier($SID_ADMINS)), $me)) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inh, 'None', 'Allow')))
    }
    if ($d.PSObject.Methods.Name -contains 'SetAccessControl') { $d.SetAccessControl($acl) }
    else { [System.IO.FileSystemAclExtensions]::SetAccessControl($d, $acl) }
}

