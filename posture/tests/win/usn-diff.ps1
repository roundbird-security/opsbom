# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture tests: test helper for the Windows test VM (Windows PowerShell 5.1, elevated). Lists the file
# system changes on the system volume between two points, from the NTFS change journal (read with fsutil).
#   mark                         print the next USN of the system volume
#   diff -Start N -End M -Exclude DIR[,DIR]   list files changed in [N, M) outside DIR; exit 1 when a change
#                                is not explained by the operating system noise list below
# Windows itself writes all the time (event logs, registry hive logs, prefetch, Defender, WMI, the PowerShell
# host's own caches); those paths are listed in $NOISE and reported as "noise", everything else as "WRITE".
# Output: one line per changed path ("WRITE" or "noise", the OR of the journal reason flags, the path), then a
# count line. Exit: 0 mark, or diff without an unexplained write; 1 diff with one; any error stops the script
# (ErrorActionPreference Stop) with a nonzero exit code.
param([Parameter(Position = 0, Mandatory = $true)][ValidateSet('mark', 'diff')][string]$Mode, [string]$Start, [string]$End, [string]$Exclude = '')
$ErrorActionPreference = 'Stop'
$vol = $env:SystemDrive

# NextUsn - next USN of the system volume: the third hexadecimal number in "fsutil usn queryjournal" output
# (journal ID, first USN, next USN), taken by position rather than by its label
function NextUsn {
    $q = (& fsutil.exe usn queryjournal $vol) -join "`n"
    $hex = [regex]::Matches($q, '0x[0-9a-fA-F]+')
    if ($hex.Count -lt 3) { throw "cannot read the change journal: $q" }
    return [Convert]::ToInt64($hex[2].Value.Substring(2), 16)
}
if ($Mode -eq 'mark') { Write-Output (NextUsn); exit 0 }

$NOISE = @(
    '\$Extend\', '\System Volume Information\', '\pagefile.sys', '\swapfile.sys', '\Windows\bootstat.dat',
    '\Windows\Prefetch\', '\Windows\Logs\', '\Windows\System32\winevt\Logs\', '\Windows\System32\LogFiles\WMI\',
    '\Windows\System32\LogFiles\Sum\', '\Windows\System32\LogFiles\Firewall\', '\Windows\System32\config\', '\Windows\System32\sru\',
    '\Windows\System32\wbem\Repository\', '\Windows\System32\wbem\Logs\', '\Windows\ServiceProfiles\', '\Windows\SoftwareDistribution\',
    '\Windows\appcompat\', '\Windows\System32\spp\', '\Windows\System32\Tasks\Microsoft\', '\Windows\Temp\',
    '\ProgramData\Microsoft\Windows Defender\', '\ProgramData\Microsoft\Windows\WER\', '\ProgramData\Microsoft\Diagnosis\',
    '\ProgramData\Microsoft\Network\Downloader\', '\ProgramData\USOPrivate\', '\ProgramData\USOShared\', '\ProgramData\Microsoft\Windows\Caches\',
    '\ProgramData\ssh\logs\', '\ProgramData\Microsoft\Windows\AppRepository\', '\ProgramData\Microsoft\Windows\DeviceMetadataCache\',
    '\ProgramData\Microsoft\Windows\ClipSVC\', '\Windows\debug\', '\Windows\ServiceState\', '\Windows\System32\MsDtc\',
    '\Windows\INF\setupapi.', '\Windows\System32\WDI\', '\Windows\System32\FNTCACHE.DAT', '\ProgramData\Microsoft\EdgeUpdate\Log\',
    # the .NET Framework runtime records each assembly a process loads for the first time (empty marker files)
    '\ProgramData\Microsoft\NetFramework\BreadcrumbStore\',
    # the WMI service (ADAP) rewrites its performance class files when providers load; WMI queries of any
    # client can set this off, the files are written by the service
    '\Windows\System32\wbem\Performance\', '\Windows\INF\WmiApRpl\'
)
# per-user noise: registry hives and their logs, PowerShell host caches, temp and shell caches
$USERNOISE = '^\\Users\\[^\\]+\\(NTUSER\.DAT|ntuser\.dat\.LOG|ntuser\.dat\{|AppData\\Local\\Microsoft\\Windows\\(UsrClass\.dat|PowerShell(\\|$)|Explorer\\|WebCache\\|INetCache\\|Caches\\)|AppData\\Local\\Temp\\|AppData\\Local\\Microsoft\\CLR_v|AppData\\Local\\Microsoft\\Windows\\SettingSync\\|AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\|AppData\\Roaming\\Microsoft\\Windows\\CloudStore|AppData\\LocalLow\\Microsoft\\CryptnetUrlCache|AppData\\LocalLow\\Microsoft$|AppData\\LocalLow$)'

$s = [long]$Start; $e = [long]$End
$raw = @(& fsutil.exe usn readjournal $vol "startusn=$s" csv)
if ($raw.Count -lt 1) { Write-Output 'journal: no records'; exit 0 }
# the CSV header line is skipped and columns are read by position: c1 USN, c2 file name, c4 reason flags
# (hexadecimal), c9 file ID, c10 parent file ID
$hdr = 1..20 | ForEach-Object { "c$_" }
$rows = $raw | Select-Object -Skip 1 | ConvertFrom-Csv -Header $hdr
$parents = @{}
# directories created and deleted inside the window cannot be looked up afterwards; resolve them from the journal
$byId = @{}
foreach ($r in $rows) { if ($r.c9 -and -not $byId.ContainsKey($r.c9)) { $byId[$r.c9] = @($r.c2, $r.c10) } }
# ParentPath ID - full path of a directory by file ID: from fsutil file queryfilenamebyid, else rebuilt from the
# journal records above (up to 30 levels), else "<id ID>"; results are cached in $parents
function ParentPath([string]$Id, [int]$Depth = 0) {
    if ($parents.ContainsKey($Id)) { return $parents[$Id] }
    $hexId = if ($Id -match '^0x') { $Id } else { '0x' + $Id }
    $t = (& fsutil.exe file queryfilenamebyid "$vol\" $hexId 2>$null) -join ' '
    $m = [regex]::Match($t, '([A-Za-z]:\\[^\r\n]*)$')
    $p = if ($m.Success) { $m.Groups[1].Value.Trim() } elseif ($byId.ContainsKey($Id) -and $Depth -lt 30) { (ParentPath $byId[$Id][1] ($Depth + 1)).TrimEnd('\') + '\' + $byId[$Id][0] } else { "<id $Id>" }
    $parents[$Id] = $p
    return $p
}
$excl = @($Exclude -split ',' | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' })
$seen = @{}
foreach ($r in $rows) {
    $usn = 0L
    if (-not [long]::TryParse($r.c1, [ref]$usn)) { continue }
    if ($usn -lt $s -or $usn -ge $e) { continue }
    $reason = 0L
    try { $reason = [Convert]::ToInt64(($r.c4 -replace '^0x', ''), 16) } catch { continue }
    if (($reason -band 0x7FFFFFFF) -eq 0) { continue }   # close only (0x80000000)
    $path = (ParentPath $r.c10).TrimEnd('\') + '\' + $r.c2
    if ($seen.ContainsKey($path)) { $seen[$path] = $seen[$path] -bor $reason } else { $seen[$path] = $reason }
}
$writes = 0
foreach ($p in ($seen.Keys | Sort-Object)) {
    # path without the drive letter, as in the NOISE list
    $rel = $p.Substring(2)
    if (@($excl | Where-Object { ($p + '\').StartsWith($_, [StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0) { continue }
    $tag = 'WRITE'
    if (@($NOISE | Where-Object { $rel.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 -or $rel -match $USERNOISE) { $tag = 'noise' }
    # ETW real-time session backups live in a folder only SYSTEM can open (System32\LogFiles\WMI\RtBackup)
    if ($p -match '^<id [0-9a-f]+>\\EtwRT[^\\]*\.etl$') { $tag = 'noise' }
    if ($tag -eq 'WRITE') { $writes++ }
    Write-Output ("{0} 0x{1:x8} {2}" -f $tag, $seen[$p], $p)
}
Write-Output "journal: $($seen.Count) changed paths, $writes outside the noise list and the output directory"
exit ([int]($writes -gt 0))
