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
# Administrators and the current user only; the ACL is given at creation, so there is no moment without it.
# Creation also succeeds on a directory that another user made after the caller's check, so PATH is refused
# when it is a junction or symbolic link, when its owner is neither the current user nor Administrators, or when it
# is not empty; nothing is changed then. The ACL methods belong to DirectoryInfo and Directory in .NET Framework
# (Windows PowerShell 5.1) and to FileSystemAclExtensions in .NET (PowerShell 7.0 or later).
function New-OutDir([string]$Path) {
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { throw "the parent directory does not exist: $parent" }
    if (Test-Reparse $Path) { throw 'it is a junction or symbolic link (nothing was changed or removed)' }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    foreach ($sid in @((New-Object System.Security.Principal.SecurityIdentifier($SID_SYSTEM)), (New-Object System.Security.Principal.SecurityIdentifier($SID_ADMINS)), $me)) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', $inh, 'None', 'Allow')))
    }
    $core = $PSVersionTable.PSVersion.Major -ge 6
    if ($core) { $d = New-Object System.IO.DirectoryInfo($Path); [System.IO.FileSystemAclExtensions]::Create($d, $acl) } else { $d = [System.IO.Directory]::CreateDirectory($Path, $acl) }
    if (Test-Reparse $Path) { throw 'it is a junction or symbolic link (nothing was changed or removed)' }
    if ($core) { $cur = [System.IO.FileSystemAclExtensions]::GetAccessControl($d) } else { $cur = $d.GetAccessControl() }
    $owner = $cur.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne $me.Value -and $owner -ne $SID_ADMINS) { throw "it was created by another user ($owner); nothing was changed or removed" }
    if (@([System.IO.Directory]::GetFileSystemEntries($Path)).Count -gt 0) { throw 'it is not empty (nothing was changed or removed)' }
    if ($core) { [System.IO.FileSystemAclExtensions]::SetAccessControl($d, $acl) } else { $d.SetAccessControl($acl) }
}

