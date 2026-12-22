# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture check (Windows): read-only Windows configuration check, written with reference to
# the KISA guide. Not issued, reviewed or endorsed by KISA or any authority; a result is not a
# determination under any law, regulation or evaluation scheme.
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File posture_check.ps1 [options]
#   (run from an elevated prompt for complete results)
#   -OutputDir DIR, -o DIR  output directory, must not exist (default .\posture-<host>-<UTC time>)
#   -AssetId ID        record this key instead of the host name ([A-Za-z0-9._-], up to 64)
#   -Only IDS          run only these items, comma separated (e.g. W-01,W-18)
#   -Skip IDS          skip these items
#   -Severity LIST     run only items of these severities: H,M,L
#   -Risk LIST         run only items whose fix has this operational risk: low,medium,high
#   -Profile LIST      run only items of these profiles, comma separated (see -ListProfiles)
#   -Baseline B        auto (default), server (W-xx) or pc (PC-xx)
#   -Full              also check files below the log, FTP and home directories (W-22, W-43, W-58)
#   -KeepAddresses     keep IP addresses in evidence (masked by default)
#   -MaskHostname      replace this host's name with <host> in evidence; needs -AssetId
#   -Timeout SEC       time limit per item (default 120, at most 86400)
#   -List              print the selected items and exit
#   -ListProfiles      print the profiles (id, pack, number of items) and exit
#   -ListPacks         print the built-in packs (id, version, kind, license, items, sha256) and exit
#   -Version           print the version and exit
#
# Changes nothing on the host. Writes results.json, results.csv and summary.txt to the output directory.
# Exit: 0 finished (findings do not change the exit code), 2 usage error, 3 output error
# More: https://github.com/roundbird-security/opsbom/blob/main/posture/README.md
# ---- end of help
#
# Items come from packs built into this file (tools/build_posture.py): -ListPacks prints the packs, -ListProfiles
# their profiles and -List their items.
#
# The selection is the -Baseline items, then -Profile AND -Severity AND -Risk AND -Only, minus -Skip. -Risk also
# accepts L,M,H. An unknown profile is a usage error, found before anything is checked. -Baseline auto uses the OS
# product type; items flagged win-server or win-pc in the catalog belong to that baseline only. Directory walks
# (items flagged fs-scan) get 5x the time limit.
#
# Behaviour: the script writes only inside the output directory, whose parent must exist. The
# security policy and audit policy exports, and the temporary files of this process (TEMP and TMP
# point there during the run), go to its work directory .work, which is removed on every exit. It
# runs no command that installs, starts, stops or changes a setting or service; it never loads
# registry hives; it asks for the lowest CPU priority and restores TEMP, TMP and the priority on
# exit. Windows and the PowerShell host keep their own caches and logs outside it (user profile,
# event logs). It does not record password hashes, SNMP community strings, stored autologon
# passwords or the arguments field of scheduled tasks; account names, share paths, task names and
# task program paths stay in the output (see README, "What reaches the output"). A value that
# could not be read is reported as MANUAL, never as PASS. Settings are read by SID, GUID and
# registry value, never by localized names. On a domain member, name lookups may reach a domain
# controller. An item that passes its time limit is abandoned and may still finish in the
# background.
#
# Output: results.json (schema opsbom-posture/1), results.csv, summary.txt, and stderr.log when an
# item wrote to its error stream. The output directory grants access only to SYSTEM,
# Administrators and the user who runs the script, and its files inherit that. Progress lines and
# the summary go to stderr; stdout carries only the -Help, -List and -Version text.
# Exit: 0 finished (findings do not change the exit code); 2 usage error, also 32-bit PowerShell
# on 64-bit Windows, and -Baseline auto when the OS product type cannot be read; 3 output
# directory or file error, also host facts that cannot be read.
# Requires Windows PowerShell 5.1, 64-bit on 64-bit Windows, started from a file (-File); elevated
# for complete results.
# Encoding: ASCII only, LF line endings, no BOM. Windows PowerShell 5.1 reads a file without a BOM
# in the ANSI code page, so non-ASCII text would be misread; Korean text is kept as \u escapes.

# Functions that exist before the library below; the rest (LibFunctions, after the items) are copied
# into the item runspace by New-ItemRunspace.
$script:PreFunctions = @(Get-ChildItem function: | ForEach-Object { $_.Name })

$POSTURE_CHECK_VERSION = '1.1.2'
$SCHEMA_ID = 'opsbom-posture/1'
# evidence lines kept per item; ev adds one "more lines omitted" line after them
$EV_MAX = 200

# ---------------------------------------------------------------- catalog
# CATALOG: id|severity(H/M/L)|category|policy(1 = needs interview beyond the technical check)|control|risk(L/M/H)|
#          pack|flags|title
# severity: importance grade given by the pack. risk: operational impact of applying the fix
# (catalog/README.md). flags: comma separated; fs-scan = directory walk (5x the time limit), win-server / win-pc = item
# of -Baseline server / pc only (neither: both).
# PACKS: id|version|kind|license|items|sha256   PROFILES: profile|pack|ID,ID,...   MAPPINGS: ID|framework|REF,REF,...
# BUILD_OFFICIAL: $true when built from packs/official.txt in place. PACK_VARIABLES: script-level variables of the
# packs that New-ItemRunspace copies into the item runspace. BASELINE_IDS, NOTICE_EN, NOTICE_KO (\u escapes): the
# baseline ids of results.json and the notice of summary.txt, from src/windows/identity.tsv for the packs of the
# build (empty or the general notice without them). Format details: tools/build_posture.py.
# BEGIN CATALOG (generated by tools/build_posture.py from the selected packs; do not edit)
$CATALOG = @'
W-01|H|account|0|ACCT-LIFECYCLE|M|kisa-2026|win-server|Rename the built-in Administrator account
W-02|H|account|0|ACCT-LIFECYCLE|M|kisa-2026|win-server|Disable the Guest account
W-03|H|account|1|ACCT-LIFECYCLE|M|kisa-2026|win-server|Remove unneeded accounts
W-04|H|account|0|AUTH-LOCKOUT|M|kisa-2026|win-server|Account lockout threshold
W-05|H|account|0|AUTH-PW|L|kisa-2026|win-server|Do not store passwords using reversible encryption
W-06|H|account|1|PRIV-ADMIN|M|kisa-2026|win-server|Keep the Administrators group minimal
W-07|M|account|0|ANON-ACCESS|M|kisa-2026|win-server|Do not let Everyone permissions apply to anonymous users
W-08|M|account|0|AUTH-LOCKOUT|M|kisa-2026|win-server|Account lockout duration
W-09|H|account|0|AUTH-PW|L|kisa-2026|win-server|Password policy
W-10|M|account|0|NOTICE|L|kisa-2026|win-server|Do not display the last user name
W-11|M|account|0|PRIV-ADMIN|M|kisa-2026|win-server|Allow log on locally
W-12|M|account|0|ANON-ACCESS|M|kisa-2026|win-server|Do not allow anonymous SID/name translation
W-13|M|account|0|AUTH-PW|M|kisa-2026|win-server|Limit local use of blank passwords to console logon only
W-14|M|account|1|AUTH-REMOTE-ADMIN|M|kisa-2026|win-server|Restrict the Remote Desktop users group
W-15|H|service|0|CRED-PROTECT|M|kisa-2026|win-server|Prompt for a password when a user private key is used
W-16|H|service|0|SVC-SHARED-INFRA|H|kisa-2026|win-server|Share permissions and user groups
W-17|H|service|0|SVC-SHARED-INFRA|H|kisa-2026|win-server|Remove default administrative shares
W-18|H|service|1|SVC-LEGACY|M|kisa-2026|win-server|Remove unneeded services
W-19|H|service|1|SVC-LEGACY|M|kisa-2026|win-server|Unneeded IIS service
W-20|H|service|0|NET-ACCESS|H|kisa-2026|win-server|NetBIOS over TCP/IP binding
W-21|H|service|0|NET-CRYPTO|H|kisa-2026|win-server|Disable unencrypted FTP
W-22|H|service|0|SVC-CONFIG|M|kisa-2026|fs-scan,win-server|FTP home directory permissions
W-23|H|service|0|ANON-ACCESS|M|kisa-2026|win-server|Restrict anonymous access to sharing services
W-24|H|service|0|SVC-CONFIG|M|kisa-2026|win-server|FTP access control
W-25|H|service|0|SVC-CONFIG|M|kisa-2026|win-server|DNS zone transfer
W-26|H|service|0|SVC-LEGACY|M|kisa-2026|win-server|Remove RDS (Remote Data Services)
W-27|H|service|1|PATCH|H|kisa-2026|win-server|Supported and current OS build
W-28|M|service|0|NET-CRYPTO|M|kisa-2026|win-server|Remote Desktop encryption level
W-29|M|service|0|SVC-SHARED-INFRA|H|kisa-2026|win-server|Unneeded SNMP service
W-30|M|service|0|SVC-SHARED-INFRA|M|kisa-2026|win-server|SNMP community string complexity
W-31|M|service|0|SVC-SHARED-INFRA|M|kisa-2026|win-server|SNMP access control
W-32|M|service|0|SVC-CONFIG|M|kisa-2026|win-server|DNS dynamic update
W-33|L|service|0|SVC-CONFIG|L|kisa-2026|win-server|Hide HTTP/FTP/SMTP banners
W-34|M|service|0|SVC-LEGACY|M|kisa-2026|win-server|Disable Telnet service
W-35|M|service|1|SVC-CONFIG|M|kisa-2026|win-server|Remove unneeded ODBC/OLE-DB data sources
W-36|M|service|0|AUTH-SESSION|L|kisa-2026|win-server|Remote terminal session timeout
W-37|M|service|1|FILE-HYGIENE|M|kisa-2026|win-server|Suspicious scheduled tasks
W-38|H|patch|1|PATCH|H|kisa-2026|win-server|Apply security patches and vendor advisories
W-39|H|patch|1|MALWARE|L|kisa-2026|win-server|Antivirus updates
W-40|M|log|0|LOG-POLICY|L|kisa-2026|win-server|Audit policy
W-41|M|log|0|LOG-TIME|L|kisa-2026|win-server|NTP and time synchronization
W-42|L|log|0|LOG-POLICY|L|kisa-2026|win-server|Event log size and retention
W-43|M|log|0|LOG-PROTECT|L|kisa-2026|fs-scan,win-server|Event log directory permissions
W-44|H|security|0|SVC-SHARED-INFRA|H|kisa-2026|win-server|Remote Registry service
W-45|H|security|1|MALWARE|M|kisa-2026|win-server|Antivirus installed
W-46|H|security|0|CRED-PROTECT|L|kisa-2026|win-server|SAM file permissions
W-47|L|security|0|AUTH-SESSION|L|kisa-2026|win-server|Screen saver
W-48|H|security|0|PRIV-ADMIN|L|kisa-2026|win-server|Do not allow shutdown without logon
W-49|H|security|0|PRIV-ADMIN|M|kisa-2026|win-server|Force shutdown from a remote system
W-50|H|security|0|LOG-POLICY|L|kisa-2026|win-server|Do not shut down when security audits cannot be logged
W-51|H|security|0|ANON-ACCESS|M|kisa-2026|win-server|Do not allow anonymous enumeration of SAM accounts and shares
W-52|H|security|0|CRED-PROTECT|M|kisa-2026|win-server|Automatic logon
W-53|H|security|0|MEDIA|L|kisa-2026|win-server|Format and eject removable media
W-54|M|security|0|SVC-CONFIG|H|kisa-2026|win-server|DoS protection registry settings
W-55|M|security|0|PRIV-EXEC|M|kisa-2026|win-server|Prevent users from installing printer drivers
W-56|M|security|0|AUTH-SESSION|L|kisa-2026|win-server|SMB session idle disconnect
W-57|L|security|0|NOTICE|L|kisa-2026|win-server|Logon warning message
W-58|M|security|0|FILE-SYSCONF|L|kisa-2026|fs-scan,win-server|User home directory permissions
W-59|M|security|0|AUTH-REMOTE-METHOD|H|kisa-2026|win-server|LAN Manager authentication level
W-60|M|security|0|NET-CRYPTO|H|kisa-2026|win-server|Secure channel encryption and signing
W-61|M|security|0|FILE-SYSCONF|H|kisa-2026|win-server|File and directory protection (NTFS)
W-62|M|security|1|FILE-HYGIENE|M|kisa-2026|win-server|Startup program list
W-63|M|security|0|LOG-TIME|M|kisa-2026|win-server|Domain controller clock skew tolerance
W-64|M|security|0|NET-ACCESS|H|kisa-2026|win-server|Windows Firewall
PC-01|H|account|0|AUTH-PW|L|kisa-2026|win-pc|Periodic password change
PC-02|H|account|0|AUTH-PW|L|kisa-2026|win-pc|Password complexity policy
PC-03|M|account|0|CRED-PROTECT|L|kisa-2026|win-pc|Disallow automatic administrative logon in the recovery console
PC-04|H|service|1|SVC-SHARED-INFRA|H|kisa-2026|win-pc|Remove shared folders
PC-05|H|service|1|SVC-LEGACY|M|kisa-2026|win-pc|Remove unneeded services
PC-06|H|service|1|SVC-LEGACY|M|kisa-2026|win-pc|No unauthorised commercial messengers
PC-07|M|service|0|FILE-SYSCONF|H|kisa-2026|win-pc|NTFS file system
PC-08|M|service|0|FILE-HYGIENE|H|kisa-2026|win-pc|No multi-boot to other operating systems
PC-09|L|service|0|SVC-CONFIG|L|kisa-2026|win-pc|Empty temporary internet files when the browser closes
PC-10|H|patch|1|PATCH|H|kisa-2026|win-pc|Apply security patches and vendor advisories
PC-11|H|patch|1|PATCH|H|kisa-2026|win-pc|Supported Windows OS build
PC-12|M|security|0|CRED-PROTECT|M|kisa-2026|win-pc|Windows automatic logon
PC-13|H|security|1|MALWARE|M|kisa-2026|win-pc|Antivirus installed and updated
PC-14|H|security|0|MALWARE|M|kisa-2026|win-pc|Antivirus real-time protection
PC-15|H|security|0|NET-ACCESS|H|kisa-2026|win-pc|Host firewall enabled
PC-16|H|security|0|AUTH-SESSION|L|kisa-2026|win-pc|Screen saver timeout and password
PC-17|H|security|1|MEDIA|L|kisa-2026|win-pc|Removable media autorun protection
PC-18|M|security|0|AUTH-REMOTE-ADMIN|M|kisa-2026|win-pc|Disallow Remote Assistance
'@
$PACKS = @'
kisa-2026|1.0.0|baseline|AGPL-3.0-only|82|e247a553ead9a6dba6c7cdd76d6b5956eb9513985e7bc1e49ccd1a3cfccc3fc3
'@
$PROFILES = @'
kisa-2026-pc|kisa-2026|PC-01,PC-02,PC-03,PC-04,PC-05,PC-06,PC-07,PC-08,PC-09,PC-10,PC-11,PC-12,PC-13,PC-14,PC-15,PC-16,PC-17,PC-18
kisa-2026-windows|kisa-2026|W-01,W-02,W-03,W-04,W-05,W-06,W-07,W-08,W-09,W-10,W-11,W-12,W-13,W-14,W-15,W-16,W-17,W-18,W-19,W-20,W-21,W-22,W-23,W-24,W-25,W-26,W-27,W-28,W-29,W-30,W-31,W-32,W-33,W-34,W-35,W-36,W-37,W-38,W-39,W-40,W-41,W-42,W-43,W-44,W-45,W-46,W-47,W-48,W-49,W-50,W-51,W-52,W-53,W-54,W-55,W-56,W-57,W-58,W-59,W-60,W-61,W-62,W-63,W-64
'@
$MAPPINGS = @'
'@
$BUILD_OFFICIAL = $true
$PACK_VARIABLES = @('UNNEEDED_SERVICES', 'CONDITIONAL_SERVICES', 'AUDIT_REQUIRED', 'MESSENGERS', 'MESSENGER_PUBLISHERS')
$BASELINE_IDS = @{ server = 'OPSBOM-KISA-REF-WIN-2026'; pc = 'OPSBOM-KISA-REF-PC-2026' }
$NOTICE_EN = @'
Automated checks written with reference to the KISA guide.
Not issued or endorsed by KISA. A result is the outcome of an automated check, not a determination under any law, regulation or evaluation scheme.
'@
$NOTICE_KO = @'
KISA \uC0C1\uC138\uAC00\uC774\uB4DC\uB97C \uCC38\uACE0\uD55C \uC790\uB3D9 \uC810\uAC80 \uC2A4\uD06C\uB9BD\uD2B8
'@
# END CATALOG

# Support end dates (Microsoft lifecycle, as of 2026-10-22): build|class|end date|label
# class: server; ent = Enterprise/Education; gen = Home/Pro and other editions; ltsc = Enterprise LTSC/LTSB;
# iot = IoT Enterprise LTSC. The date is the last day of security updates without a paid extension (ESU).
$LIFECYCLE = @'
7601|server|2020-01-14|Windows Server 2008 R2
9200|server|2023-10-10|Windows Server 2012
9600|server|2023-10-10|Windows Server 2012 R2
14393|server|2027-01-12|Windows Server 2016
17763|server|2029-01-09|Windows Server 2019
20348|server|2031-10-14|Windows Server 2022
26100|server|2034-11-14|Windows Server 2025
10240|ltsc|2025-10-14|Windows 10 Enterprise LTSB 2015
14393|ltsc|2026-10-13|Windows 10 Enterprise LTSB 2016
17763|ltsc|2029-01-09|Windows 10 Enterprise LTSC 2019
17763|iot|2029-01-09|Windows 10 IoT Enterprise LTSC 2019
19044|ltsc|2027-01-12|Windows 10 Enterprise LTSC 2021
19044|iot|2032-01-13|Windows 10 IoT Enterprise LTSC 2021
19044|ent|2024-06-11|Windows 10 21H2
19044|gen|2023-06-13|Windows 10 21H2
19045|ent|2025-10-14|Windows 10 22H2
19045|gen|2025-10-14|Windows 10 22H2
22000|ent|2024-10-08|Windows 11 21H2
22000|gen|2023-10-10|Windows 11 21H2
22621|ent|2025-10-14|Windows 11 22H2
22621|gen|2024-10-08|Windows 11 22H2
22631|ent|2026-11-10|Windows 11 23H2
22631|gen|2025-11-11|Windows 11 23H2
26100|ent|2027-10-12|Windows 11 24H2
26100|gen|2026-10-13|Windows 11 24H2
26100|ltsc|2029-10-09|Windows 11 Enterprise LTSC 2024
26100|iot|2034-10-10|Windows 11 IoT Enterprise LTSC 2024
26200|ent|2028-10-10|Windows 11 25H2
26200|gen|2027-10-12|Windows 11 25H2
'@

# Well-known SIDs
$SID_EVERYONE = 'S-1-1-0'
$SID_ADMINS = 'S-1-5-32-544'
$SID_SYSTEM = 'S-1-5-18'
$SID_IUSR = 'S-1-5-17'
$SID_RDU = 'S-1-5-32-555'

# Get-CatalogRows - the rows of the CATALOG block as objects (Id, Severity, Category, Policy, Control, Risk, Pack,
# Flags, Title); Flags is the comma separated text of the row
function Get-CatalogRows {
    # a pipeline keeps each row array whole (foreach over a single row would walk its fields)
    Get-BlockRows $CATALOG 9 | ForEach-Object {
        [pscustomobject]@{ Id = $_[0]; Severity = $_[1]; Category = $_[2]; Policy = $_[3]; Control = $_[4]; Risk = $_[5]; Pack = $_[6]; Flags = $_[7]; Title = $_[8] }
    }
}
# Get-BlockRows TEXT N - the lines of a block variable (CATALOG, PACKS, PROFILES, MAPPINGS) that hold a | split
# into at most N fields; each row is returned as one array (the leading comma keeps it from being unrolled)
function Get-BlockRows([string]$Text, [int]$N) {
    foreach ($line in ($Text -split "`n")) {
        $line = $line.TrimEnd("`r")
        if ($line -notmatch '\|') { continue }
        , ($line -split '\|', $N)
    }
}
# Test-Flag ROW FLAG - the catalog row carries FLAG in its flags field
function Test-Flag($Row, [string]$Flag) { return (@($Row.Flags -split ',') -contains $Flag) }

# ---------------------------------------------------------------- result helpers (item runspace)
# Reset-Result - empty result of the current item in $global:R; res and ev fill it, Invoke-PostureItem reads it.
# Global scope: the item function and every helper it calls write the same object in the item runspace.
function Reset-Result { $global:R = @{ Status = ''; Summary = ''; Evidence = New-Object System.Collections.Generic.List[string] } }

# res STATUS SUMMARY - the first call wins; the summary goes through Format-Line (at most 1000 characters)
function res([string]$Status, [string]$Summary) {
    if ($global:R.Status) { return }
    $global:R.Status = $Status
    $global:R.Summary = Format-Line $Summary 1000
}

# Mask TEXT - this host's names replaced with <host> (-MaskHostname) and IP addresses with <ipv4> / <ipv6>
# (unless -KeepAddresses); the address rules are those of mask in posture_check.sh, plus reverse zone names
function Mask([string]$Text) {
    if (-not $Text) { return $Text }
    # the host name stands alone: not joined to letters, digits, underscores or hyphens; CultureInvariant
    # keeps the case-insensitive match the same under every culture (the Turkish dotted and dotless i)
    if ($MASK_HOST_RE) { $Text = [regex]::Replace($Text, "(^|[^A-Za-z0-9_<-])($MASK_HOST_RE)(?=[^A-Za-z0-9_-]|`$)", '$1<host>', 'IgnoreCase, CultureInvariant') }
    if ($KEEP_ADDR) { return $Text }
    # an address is not joined to letters, digits or dots, and has a hyphen or underscore on one side at most
    # (keeps versions like 10.0.20348.1 and pkg-4.1.5.1-24; a trailing dot ends it); each rule runs twice because a match consumes a delimiter
    $t = [regex]::Replace($Text, '(^|[^A-Za-z0-9.])([0-9]{1,3}\.){1,4}in-addr\.arpa', '$1<ipv4>.in-addr.arpa', 'IgnoreCase')
    $v4 = '(^|[^A-Za-z0-9.])([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?(\.?)([^A-Za-z0-9._-]|$)'
    $v4b = '(^|[^A-Za-z0-9._-])([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?([_-])'
    $t = [regex]::Replace($t, $v4, '$1<ipv4>$4$5'); $t = [regex]::Replace($t, $v4, '$1<ipv4>$4$5')
    $t = [regex]::Replace($t, $v4b, '$1<ipv4>$4'); $t = [regex]::Replace($t, $v4b, '$1<ipv4>$4')
    $t = [regex]::Replace($t, $v4, '$1<ipv4>$4$5')
    $t = [regex]::Replace($t, '([0-9A-Fa-f]{1,4}:){6}<ipv4>', '<ipv6>')
    $t = [regex]::Replace($t, '([0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}', '<ipv6>')
    $t = [regex]::Replace($t, '[0-9A-Fa-f:]*[0-9A-Fa-f]::[0-9A-Fa-f:]*|::[0-9A-Fa-f]{1,4}(:[0-9A-Fa-f]{1,4})*', '<ipv6>')
    return $t
}

# Format-Line LINE MAX - control characters except tab replaced with a space, then Mask, then cut to MAX
# characters. Strings are UTF-16, so the cut counts characters, not bytes as on Linux.
function Format-Line([string]$Line, [int]$Max) {
    if ($null -eq $Line) { return '' }
    $Line = [regex]::Replace($Line, '[\x00-\x08\x0A-\x1F\x7F]', ' ')
    $Line = Mask $Line
    if ($Line.Length -gt $Max) { $Line = $Line.Substring(0, $Max) }
    # a cut between the two halves of a surrogate pair drops the lone half (J would write it as U+FFFD)
    if ($Line.Length -gt 0 -and [char]::IsHighSurrogate($Line[$Line.Length - 1])) { $Line = $Line.Substring(0, $Line.Length - 1) }
    return $Line
}

# ev LINE... - add evidence lines through Format-Line (addresses masked, control characters replaced,
# 300 characters max); arrays are flattened and text is split at line breaks; after EV_MAX lines one
# "more lines omitted" line ends the evidence
function ev {
    foreach ($a in $args) {
        foreach ($x in @($a)) {
            foreach ($line in ([string]$x -split "`r?`n")) {
                $n = $global:R.Evidence.Count
                if ($n -gt $EV_MAX) { return }
                if ($n -eq $EV_MAX) { $global:R.Evidence.Add('... (more lines omitted)'); return }
                $global:R.Evidence.Add((Format-Line $line 300))
            }
        }
    }
}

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
        if ($denied -and $null -ne $global:R) { Unreadable "access to the registry value $Name under $Path was denied; run as administrator" }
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
    res 'MANUAL' 'Needs an elevated run; run from an elevated prompt'
    return $true
}
function NeedSecPol {
    if ($FACTS.SecPolOk) { return $false }
    if (-not $FACTS.Elevated) { res 'MANUAL' 'Reading the security policy needs an elevated run' }
    else { res 'MANUAL' ('The security policy export failed: ' + $FACTS.SecPolError) }
    return $true
}

# Unreadable WHAT - stop the item as MANUAL (a value that could not be read is never PASS): throws a
# "posture-manual: " message that Invoke-PostureItem turns into the MANUAL summary
function Unreadable([string]$What) { throw "posture-manual: $What" }
# Svc NAME - the service record (Name, State, StartMode, DisplayName) from the list read once in Get-Facts,
# $null when not installed; stops the item as MANUAL when the list could not be read
function Svc([string]$Name) {
    if (-not $FACTS.ServicesOk) { Unreadable 'the service list is not readable (standard users signed in over the network cannot open the service manager); run as administrator' }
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
    if ($null -eq $shares) { ev 'shares not readable (needs WMI access)'; return @{ Bad = 0; Unknown = 1; Count = 1 } }
    if ($shares.Count -eq 0) { ev 'no shares other than the administrative ones'; return @{ Bad = 0; Unknown = 0; Count = 0 } }
    $bad = 0; $unknown = 0
    foreach ($s in $shares) {
        $e = ShareEveryone $s.Name
        if ($null -eq $e) { $unknown++; ev "share $($s.Name) ($($s.Path)): permissions not readable" }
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

# ================================================================ items: Windows server (W-xx)
# W-01: name of the built-in Administrator account (RID 500) from the local accounts
function c_W_01 {
    $adm = LocalUsers | Where-Object { (Rid $_.SID) -eq '500' } | Select-Object -First 1
    if ($null -eq $adm) { res 'MANUAL' 'The built-in Administrator account (RID 500) is not readable'; return }
    ev "built-in Administrator (RID 500): name=$($adm.Name) disabled=$($adm.Disabled)"
    if ($adm.Name -ne 'Administrator') { res 'PASS' 'The built-in Administrator account is renamed'; return }
    res 'MANUAL' 'The built-in Administrator account keeps its default name; confirm it has a strong password or rename it'
}
# W-02: the Guest account (RID 501) from the local accounts
function c_W_02 {
    $g = LocalUsers | Where-Object { (Rid $_.SID) -eq '501' } | Select-Object -First 1
    if ($null -eq $g) { res 'MANUAL' 'The Guest account (RID 501) is not readable'; return }
    ev "Guest (RID 501): name=$($g.Name) disabled=$($g.Disabled)"
    if ($g.Disabled) { res 'PASS' 'The Guest account is disabled' } else { res 'FAIL' 'The Guest account is enabled' }
}
function c_W_03 { AccountReview }
# AccountReview (W-03) - local accounts (WMI or SAM) with last logon and password-set dates from the SAM API
function AccountReview {
    $users = LocalUsers
    if ($users.Count -eq 0) { res 'MANUAL' 'Local accounts are not readable'; return }
    $lu = @{}
    try { foreach ($u in @(Get-LocalUser -ErrorAction Stop)) { $lu[$u.SID.Value] = $u } } catch { $null = $_ }
    $extra = @()
    foreach ($u in $users) {
        $rid = [int](Rid $u.SID)
        $info = "account $($u.Name) (RID $rid) disabled=$($u.Disabled)"
        if ($lu.ContainsKey($u.SID)) {
            $l = $lu[$u.SID]
            $info += " lastLogon=$(if ($l.LastLogon) { $l.LastLogon.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { 'never' }) passwordSet=$(if ($l.PasswordLastSet) { $l.PasswordLastSet.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { 'never' })"
            if (-not $u.Disabled -and $l.LastLogon -and (DaysSince $l.LastLogon) -gt 90) { $info += ' (no logon for 90 days)' }
        }
        ev $info
        if (-not $u.Disabled -and $rid -ge 1000) { $extra += $u.Name }
    }
    if ($extra.Count -eq 0) { res 'PASS' 'No enabled local accounts other than the built-in ones'; return }
    res 'MANUAL' "$($extra.Count) enabled local account(s) besides the built-in ones; confirm each is needed"
}
# W-04: lockout threshold from PwPolicy
function c_W_04 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The account lockout policy is not readable'; return }
    ev "lockout threshold: $($p.LockCount) (from $($p.Source))"
    if ($null -eq $p.LockCount) { res 'MANUAL' 'The lockout threshold is not in the policy export'; return }
    if ($p.LockCount -ge 1 -and $p.LockCount -le 5) { res 'PASS' "Account lockout after $($p.LockCount) failed attempts"; return }
    if ($p.LockCount -eq 0) { res 'FAIL' 'Accounts are never locked out (threshold 0)'; return }
    res 'FAIL' "Lockout threshold $($p.LockCount) is above 5"
}
# W-05: ClearTextPassword from the security policy export
function c_W_05 {
    if (NeedSecPol) { return }
    $v = AsInt (SecPol 'System Access' 'ClearTextPassword') -1
    ev "ClearTextPassword: $v"
    if ($v -eq 0) { res 'PASS' 'Passwords are not stored with reversible encryption' }
    elseif ($v -eq 1) { res 'FAIL' 'Passwords are stored with reversible encryption' }
    else { res 'MANUAL' 'The reversible encryption setting is not in the policy export' }
}
# W-06: members of the local Administrators group (by SID)
function c_W_06 {
    $m = GroupMembers $SID_ADMINS
    if ($null -eq $m) { res 'MANUAL' 'The Administrators group is not readable'; return }
    foreach ($x in $m) { ev "Administrators member: $($x.Name) ($($x.Sid))$(if ($x.Disabled) { ' disabled' })" }
    $active = @($m | Where-Object { -not $_.Disabled })
    if ($active.Count -eq 0) { res 'MANUAL' 'No enabled member of the Administrators group could be read'; return }
    if ($active.Count -eq 1) { res 'PASS' 'The Administrators group has 1 enabled member'; return }
    res 'MANUAL' "The Administrators group has $($active.Count) enabled members; confirm each needs administrator rights"
}
function c_W_07 { LsaFlag 'EveryoneIncludesAnonymous' 0 0 'Everyone permissions do not apply to anonymous users' 'Everyone permissions apply to anonymous users' }
# LsaFlag NAME GOOD DEFAULT PASSTEXT FAILTEXT - a value under HKLM\SYSTEM\CurrentControlSet\Control\Lsa (W-07,
# W-13, W-50); DEFAULT is the OS default used when the value is not set, $null to report an unset value as MANUAL
function LsaFlag([string]$Name, [int]$Good, $Default, [string]$PassText, [string]$FailText) {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' $Name
    if ($null -eq $v) {
        if ($null -eq $Default) { res 'MANUAL' "$Name is not set"; return }
        ev "${Name}: not set (OS default $Default)"; $v = $Default
    } else { ev "${Name}: $v" }
    if ((AsInt $v -1) -eq $Good) { res 'PASS' $PassText } else { res 'FAIL' $FailText }
}
# W-08: lockout duration and reset period from PwPolicy
function c_W_08 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The account lockout policy is not readable'; return }
    ev "lockout threshold: $($p.LockCount), lockout duration: $($p.LockDuration) min, reset counter after: $($p.LockReset) min (from $($p.Source); -1 = until an administrator unlocks)"
    if ($p.LockCount -eq 0) { res 'FAIL' 'Account lockout is not enabled, so no lockout duration applies'; return }
    if ($null -eq $p.LockDuration -or $null -eq $p.LockReset) { res 'MANUAL' 'The lockout duration is not in the policy export'; return }
    $durOk = ($p.LockDuration -eq -1 -or $p.LockDuration -ge 60)
    $rstOk = ($p.LockReset -eq -1 -or $p.LockReset -ge 60)
    if ($durOk -and $rstOk) { res 'PASS' 'Lockout duration and reset period are 60 minutes or more'; return }
    res 'FAIL' 'Lockout duration or reset period is shorter than 60 minutes'
}
# W-09: complexity, length, ages and history from PwPolicy
function c_W_09 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The password policy is not readable'; return }
    ev "from $($p.Source): complexity=$($p.Complexity) minLength=$($p.MinLen) maxAge=$($p.MaxAge) days minAge=$($p.MinAge) days history=$($p.History)"
    $f = @()
    if ($null -ne $p.Complexity -and $p.Complexity -ne 1) { $f += 'complexity off' }
    if ($null -ne $p.MinLen -and $p.MinLen -lt 8) { $f += "minimum length $($p.MinLen)" }
    if ($null -ne $p.MaxAge -and ($p.MaxAge -le 0 -or $p.MaxAge -gt 90)) { $f += 'maximum age not 1-90 days' }
    if ($null -ne $p.MinAge -and $p.MinAge -lt 1) { $f += 'minimum age below 1 day' }
    if ($null -ne $p.History -and $p.History -lt 4) { $f += "history $($p.History)" }
    if ($f.Count -gt 0) { res 'FAIL' ('Password policy: ' + ($f -join ', ')); return }
    if ($null -eq $p.Complexity) { res 'MANUAL' 'Length, age and history match the check criterion; reading complexity needs an elevated run'; return }
    res 'PASS' 'Password policy matches the check criterion (complexity, length 8, age 1-90 days, history 4)'
}
# W-10: DontDisplayLastUserName under Policies\System
function c_W_10 {
    $v = PolGet '' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DontDisplayLastUserName'
    ev "DontDisplayLastUserName: $(if ($null -eq $v.Value) { 'not set' } else { $v.Value })"
    if ((AsInt $v.Value 0) -eq 1) { res 'PASS' 'The last user name is not displayed' } else { res 'FAIL' 'The last signed-in user name is displayed' }
}
# W-11: holders of SeInteractiveLogonRight from the security policy export
function c_W_11 {
    if (NeedSecPol) { return }
    $sids = @(RightSids 'SeInteractiveLogonRight')
    $bad = @()
    foreach ($s in $sids) {
        $n = SidName $s
        ev "Allow log on locally: $n ($s)"
        if ($s -eq $SID_ADMINS -or $s -eq $SID_IUSR -or $n -match '\\IUSR(_|$)') { continue }
        $bad += $n
    }
    if ($bad.Count -eq 0) { res 'PASS' 'Only Administrators (and IUSR) may log on locally'; return }
    res 'FAIL' ('Local logon is also allowed for: ' + ($bad -join ', '))
}
# W-12: LSAAnonymousNameLookup from the security policy export
function c_W_12 {
    if (NeedSecPol) { return }
    $v = AsInt (SecPol 'System Access' 'LSAAnonymousNameLookup') -1
    ev "LSAAnonymousNameLookup: $v"
    if ($v -eq 0) { res 'PASS' 'Anonymous SID/name translation is not allowed' }
    elseif ($v -eq 1) { res 'FAIL' 'Anonymous SID/name translation is allowed' }
    else { res 'MANUAL' 'The anonymous SID/name translation setting is not in the policy export' }
}
function c_W_13 { LsaFlag 'LimitBlankPasswordUse' 1 1 'Blank passwords are limited to console logon' 'Accounts with blank passwords may log on over the network' }
# W-14: Remote Desktop state and the members of Remote Desktop Users (by SID)
function c_W_14 {
    if (-not (RdpEnabled)) { res 'NA' 'Remote Desktop is not enabled'; return }
    ev 'Remote Desktop: enabled'
    $m = GroupMembers $SID_RDU
    if ($null -eq $m) { res 'MANUAL' 'The Remote Desktop Users group is not readable'; return }
    foreach ($x in $m) { ev "Remote Desktop Users member: $($x.Name)$(if ($x.Disabled) { ' (disabled)' })" }
    if ($m.Count -eq 0) { res 'FAIL' 'No separate remote access account; the Remote Desktop Users group is empty and only administrators connect'; return }
    res 'MANUAL' "The Remote Desktop Users group has $($m.Count) member(s); confirm each needs remote access"
}
# W-15: ForceKeyProtection policy value under Policies\Microsoft\Cryptography
function c_W_15 {
    $v = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography' '' 'ForceKeyProtection'
    ev "ForceKeyProtection: $(if ($null -eq $v.Value) { 'not set (no prompt)' } else { $v.Value })$(SrcNote $v.Source)"
    if ((AsInt $v.Value 0) -eq 2) { res 'PASS' 'A password is required every time a user key is used' }
    else { res 'FAIL' 'Strong key protection does not ask for a password each time a user key is used' }
}
# W-16: share permissions of the ordinary shares (SharesCheck)
function c_W_16 {
    $s = SharesCheck
    if ($s.Count -eq 0) { res 'PASS' 'No ordinary shared folders'; return }
    if ($s.Bad -gt 0) { res 'FAIL' "$($s.Bad) shared folder(s) grant access to Everyone"; return }
    if ($s.Unknown -gt 0) { res 'MANUAL' 'Share permissions are not readable; run as administrator'; return }
    res 'PASS' "$($s.Count) shared folder(s), none grants access to Everyone"
}
# DefaultShareCheck VALUE (W-17, PC-04) - AutoShareServer or AutoShareWks under LanmanServer\Parameters and the
# administrative disk shares other than IPC$; @{RegOk; Shares}, Shares -1 when the share list cannot be read
function DefaultShareCheck([string]$Value) {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' $Value
    ev "${Value}: $(if ($null -eq $v) { 'not set (default shares are created)' } else { $v })"
    $all = AdminShares
    if ($null -eq $all) { ev 'shares not readable (needs WMI access)'; return @{ RegOk = ((AsInt $v 1) -eq 0); Shares = -1 } }
    $adm = @($all | Where-Object { $_.Name -ne 'IPC$' })
    foreach ($a in $adm) { ev "default share: $($a.Name) $($a.Path)" }
    return @{ RegOk = ((AsInt $v 1) -eq 0); Shares = $adm.Count }
}
# W-17: DefaultShareCheck with AutoShareServer
function c_W_17 {
    $d = DefaultShareCheck 'AutoShareServer'
    if ($d.Shares -lt 0) { if ($d.RegOk) { res 'MANUAL' 'Shares are not readable; run as administrator' } else { res 'FAIL' 'Default administrative shares are recreated at restart (AutoShareServer is not 0)' }; return }
    if ($d.RegOk -and $d.Shares -eq 0) { res 'PASS' 'Default administrative shares are removed and not recreated'; return }
    res 'FAIL' "Default administrative shares are present or recreated at restart ($($d.Shares) share(s))"
}
# Service names (not display names) from the guide's list of services that are generally not needed;
# CONDITIONAL_SERVICES are reported as evidence only
$UNNEEDED_SERVICES = @('Alerter', 'ClipSrv', 'Browser', 'TrkWks', 'TrkSvr', 'ERSvc', 'WerSvc', 'hidserv', 'ImapiService', 'Irmon',
    'Messenger', 'mnmsrvc', 'WmdmPmSN', 'Spooler', 'RemoteRegistry', 'simptcp', 'upnphost', 'WZCSVC')
$CONDITIONAL_SERVICES = @('wuauserv', 'CryptSvc', 'Dhcp', 'Dnscache')
# UnneededServices (W-18, PC-05) - running services of UNNEEDED_SERVICES; running CONDITIONAL_SERVICES as evidence only
function UnneededServices {
    $run = @()
    foreach ($n in $UNNEEDED_SERVICES) { if (SvcRunning $n) { $s = Svc $n; $run += $n; ev "running: $n ($($s.DisplayName)), start $($s.StartMode)" } }
    foreach ($n in $CONDITIONAL_SERVICES) { if (SvcRunning $n) { ev "running (needed unless managed otherwise, see the guide list): $n" } }
    if ($run.Count -eq 0) { res 'PASS' 'None of the generally unneeded services in the guide list is running'; return }
    res 'MANUAL' "$($run.Count) service(s) from the guide's generally unneeded list are running; confirm each is needed"
}
function c_W_18 { UnneededServices }
# W-19: W3SVC service state and the IIS sites with their bindings
function c_W_19 {
    ev (SvcText 'W3SVC')
    if (-not (SvcRunning 'W3SVC')) { res 'NA' 'IIS (World Wide Web Publishing Service) is not running'; return }
    $x = IisConfig
    if ($x -isnot [string] -and $null -ne $x) { foreach ($s in @($x.SelectNodes('/configuration/system.applicationHost/sites/site'))) { ev "site: $($s.name) bindings: $((@($s.SelectNodes('bindings/binding')) | ForEach-Object { $_.protocol + ' ' + $_.bindingInformation }) -join ', ')" } }
    res 'MANUAL' 'IIS is running; confirm the web service is needed on this server'
}
# W-20: TcpipNetbiosOptions of each IP-enabled network adapter (WMI)
function c_W_20 {
    $ads = @(Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction SilentlyContinue)
    if ($ads.Count -eq 0) { res 'MANUAL' 'No IP-enabled network adapter could be read'; return }
    $on = 0
    foreach ($a in $ads) {
        $o = [int]$a.TcpipNetbiosOptions
        $t = switch ($o) { 0 { 'default (enabled unless DHCP disables it)' } 1 { 'enabled' } 2 { 'disabled' } default { "$o" } }
        ev "adapter $($a.Description): NetBIOS over TCP/IP $t"
        if ($o -ne 2) { $on++ }
    }
    if ($on -eq 0) { res 'PASS' 'NetBIOS over TCP/IP is disabled on every adapter' } else { res 'FAIL' "NetBIOS over TCP/IP is bound on $on adapter(s)" }
}
# W-21: SSL policy of the control and data channels of each FTP site (IIS configuration)
function c_W_21 {
    $st = FtpState
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'IIS configuration is not readable; run as administrator'; return }
    if (-not $st.InUse) { res 'NA' $st.Why; return }
    $bad = 0
    foreach ($s in $st.Sites) {
        $c = FtpSetting $st.X $s 'ftpServer/security/ssl/@controlChannelPolicy' 'SslRequire'
        $d = FtpSetting $st.X $s 'ftpServer/security/ssl/@dataChannelPolicy' 'SslRequire'
        ev "FTP site $($s.name): control channel $c, data channel $d"
        if ($c -notmatch '^SslRequire' -or $d -ne 'SslRequire') { $bad++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad FTP site(s) allow unencrypted connections"; return }
    res 'PASS' 'Every FTP site requires SSL (FTPS) on the control and data channels'
}
# W-22: Everyone entries on the root directory of each FTP site (below it with -Full)
function c_W_22 {
    $st = FtpState
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'IIS configuration is not readable; run as administrator'; return }
    if (-not $st.InUse) { res 'NA' $st.Why; return }
    $roots = @(); $unresolved = 0
    foreach ($s in $st.Sites) { $r = FtpRoot $s; ev "FTP site $($s.name) root: $r"; if ($r) { $roots += $r } else { $unresolved++ } }
    $sc = ScanEveryone $roots
    foreach ($h in $sc.Hits) { ev $h }
    foreach ($u in $sc.Unreadable) { ev "not readable: $u" }
    if ($sc.Hits.Count -gt 0) { res 'FAIL' 'Everyone has permissions on an FTP home directory'; return }
    if ($sc.Unreadable.Count -gt 0) { res 'MANUAL' 'Some FTP directories are not readable'; return }
    if ($unresolved -gt 0 -or $roots.Count -eq 0) { res 'MANUAL' 'The home directory of an FTP site could not be resolved; check its permissions manually'; return }
    res 'PASS' 'No Everyone permission on the FTP home directories'
}
# W-23: SMB null session values, anonymous authentication of each FTP site, NFS and WDS (TFTP) services
function c_W_23 {
    $f = @()
    $lm = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $rn = RegGet $lm 'RestrictNullSessAccess'
    $ns = @(RegGet $lm 'NullSessionShares' | Where-Object { $_ })
    ev "SMB RestrictNullSessAccess: $(if ($null -eq $rn) { 'not set (default 1)' } else { $rn }); NullSessionShares: $($ns.Count)"
    if ((AsInt $rn 1) -ne 1) { $f += 'SMB null sessions are not restricted' }
    if ($ns.Count -gt 0) { $f += "$($ns.Count) share(s) open to null sessions" }
    $st = FtpState
    if ($st.Why -eq 'unreadable') { ev 'IIS configuration is not readable' }
    elseif ($st.InUse) {
        foreach ($s in $st.Sites) {
            $a = FtpSetting $st.X $s 'ftpServer/security/authentication/anonymousAuthentication/@enabled' 'false'
            ev "FTP site $($s.name): anonymous authentication $a"
            if ($a -eq 'true') { $f += "FTP site $($s.name) allows anonymous logon" }
        }
    } else { ev "FTP: $($st.Why)" }
    $other = @()
    foreach ($n in @('NfsService', 'WDSServer')) { if (SvcRunning $n) { $other += $n; ev "running: $n (NFS or TFTP sharing; anonymous access not checked)" } }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'FTP anonymous access settings are not readable; run as administrator'; return }
    if ($other.Count -gt 0) { res 'MANUAL' "No anonymous FTP or SMB access; confirm anonymous access for $($other -join ', ')"; return }
    res 'PASS' 'No anonymous access to FTP or SMB shares (no NFS or TFTP server running)'
}
# W-24: allowUnlisted of the FTP IP restrictions, global and per site (IIS configuration)
function c_W_24 {
    $st = FtpState
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'IIS configuration is not readable; run as administrator'; return }
    if (-not $st.InUse) { res 'NA' $st.Why; return }
    $glob = XAttr $st.X '/configuration/system.ftpServer/security/ipSecurity/@allowUnlisted'
    ev "global FTP IP restriction allowUnlisted: $(if ($null -eq $glob) { 'not set (true)' } else { $glob })"
    $bad = 0
    foreach ($s in $st.Sites) {
        $loc = $st.X.SelectSingleNode("/configuration/location[@path='$($s.name)']/system.ftpServer/security/ipSecurity")
        $v = XAttr $loc '@allowUnlisted'
        if ($null -eq $v) { $v = $glob }
        $n = 0; if ($loc) { $n = @($loc.SelectNodes('add')).Count }
        ev "FTP site $($s.name): allowUnlisted=$(if ($null -eq $v) { 'true' } else { $v }) site rules=$n"
        if ($v -ne 'false') { $bad++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad FTP site(s) accept connections from any address"; return }
    res 'PASS' 'FTP sites accept only listed addresses'
}
# W-25: zone transfer setting (SecureSecondaries) of each primary DNS zone
function c_W_25 {
    ev (SvcText 'DNS')
    if (-not (SvcRunning 'DNS')) { res 'NA' 'The DNS Server service is not running'; return }
    try { $z = DnsZones } catch { res 'MANUAL' 'DNS zones are not readable; run as administrator'; return }
    if ($z.Count -eq 0) { res 'PASS' 'No primary zone is hosted'; return }
    $bad = 0
    foreach ($x in $z) {
        $t = switch ([int]$x.SecureSecondaries) { 0 { 'to any server' } 1 { 'to name servers only' } 2 { 'to listed servers only' } 3 { 'not allowed' } default { "$($x.SecureSecondaries)" } }
        ev "zone $($x.Name): zone transfer $t"
        if ([int]$x.SecureSecondaries -eq 0) { $bad++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad zone(s) allow zone transfer to any server"; return }
    res 'PASS' 'Zone transfers are disabled or limited to specific servers'
}
# W-26: OS build number only; builds before 6000 are left to a manual check
function c_W_26 {
    if ([int]$FACTS.Build -ge 6000) { res 'NA' 'Remote Data Services applies to Windows 2003 and earlier'; return }
    res 'MANUAL' 'Check the MSADC virtual directory and the ADCLaunch registry key'
}
function c_W_27 { BuildCheck -NeedLatest }
# W-28: MinEncryptionLevel and SecurityLayer of RDP-Tcp (policy key first)
function c_W_28 {
    if (-not (RdpEnabled)) { res 'NA' 'Remote Desktop is not enabled'; return }
    $v = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel'
    $sl = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'SecurityLayer'
    ev "MinEncryptionLevel: $($v.Value)$(SrcNote $v.Source) (1 low, 2 client compatible, 3 high, 4 FIPS); SecurityLayer: $($sl.Value)"
    $n = AsInt $v.Value -1
    if ($n -ge 2) { res 'PASS' 'Remote Desktop encryption level is client compatible or higher'; return }
    if ($n -eq 1) { res 'FAIL' 'Remote Desktop encryption level is low'; return }
    res 'MANUAL' 'The Remote Desktop encryption level is not readable'
}
# W-29: SNMP service state and the number of community strings (names not recorded)
function c_W_29 {
    ev (SvcText 'SNMP')
    if (-not (SvcRunning 'SNMP')) { res 'PASS' 'The SNMP service is not running'; return }
    $c = RegNames ((SnmpParams) + '\ValidCommunities')
    if ($null -ne $c) { ev "community strings configured: $($c.Count) (values not recorded)" }
    res 'MANUAL' 'The SNMP service is running; confirm it is needed and see W-30 and W-31'
}
# W-30: names of the SNMP community strings under ValidCommunities (only counts are recorded)
function c_W_30 {
    if (-not (SvcRunning 'SNMP')) { res 'NA' 'The SNMP service is not running'; return }
    $c = RegNames ((SnmpParams) + '\ValidCommunities')
    if ($null -eq $c) {
        if (RegKeyExists ((SnmpParams) + '\ValidCommunities')) { res 'MANUAL' 'SNMP communities are not readable; run as administrator'; return }
        $c = @()
    }
    ev "community strings configured: $($c.Count) (values not recorded)"
    $weak = @($c | Where-Object { $_ -match '^(public|private)$' })
    if ($weak.Count -gt 0) { res 'FAIL' "$($weak.Count) community string(s) use a default name (public/private)"; return }
    res 'PASS' 'No default community string (public/private)'
}
# W-31: SNMP PermittedManagers
function c_W_31 {
    if (-not (SvcRunning 'SNMP')) { res 'NA' 'The SNMP service is not running'; return }
    $m = RegNames ((SnmpParams) + '\PermittedManagers')
    if ($null -eq $m) {
        if (RegKeyExists ((SnmpParams) + '\PermittedManagers')) { res 'MANUAL' 'SNMP permitted managers are not readable'; return }
        $m = @()
    }
    ev "permitted managers: $($m.Count)"
    if ($m.Count -eq 0) { res 'FAIL' 'SNMP accepts packets from any host'; return }
    res 'PASS' 'SNMP accepts packets only from listed hosts'
}
# W-32: dynamic update setting (AllowUpdate) of each primary DNS zone
function c_W_32 {
    if (-not (SvcRunning 'DNS')) { res 'NA' 'The DNS Server service is not running'; return }
    try { $z = DnsZones } catch { res 'MANUAL' 'DNS zones are not readable; run as administrator'; return }
    if ($z.Count -eq 0) { res 'PASS' 'No primary zone is hosted'; return }
    $bad = 0; $secure = 0
    foreach ($x in $z) {
        $t = switch ([int]$x.AllowUpdate) { 0 { 'none' } 1 { 'nonsecure and secure' } 2 { 'secure only' } default { "$($x.AllowUpdate)" } }
        ev "zone $($x.Name): dynamic update $t"
        if ([int]$x.AllowUpdate -eq 1) { $bad++ } elseif ([int]$x.AllowUpdate -eq 2) { $secure++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad zone(s) accept nonsecure dynamic updates"; return }
    if ($secure -gt 0) { res 'MANUAL' "$secure zone(s) accept secure dynamic updates; confirm they are needed"; return }
    res 'PASS' 'Dynamic updates are disabled'
}
# W-33: Server and X-Powered-By headers in the IIS configuration, the FTP banner of each site, the SMTP service
function c_W_33 {
    $f = @(); $manual = @(); $any = $false
    $x = IisConfig
    if (SvcRunning 'W3SVC') {
        $any = $true
        if ($x -is [string] -or $null -eq $x) { $manual += 'IIS configuration not readable' }
        else {
            $rs = XAttr $x '/configuration/system.webServer/security/requestFiltering/@removeServerHeader'
            ev "HTTP: requestFiltering removeServerHeader=$(if ($null -eq $rs) { 'not set (false)' } else { $rs })"
            $xp = $x.SelectSingleNode("/configuration/system.webServer/httpProtocol/customHeaders/add[@name='X-Powered-By']")
            if ($xp) { ev 'HTTP: X-Powered-By header is sent'; $f += 'HTTP X-Powered-By header is sent' }
            $rw = @($x.SelectNodes("/configuration/system.webServer/rewrite/outboundRules/rule[match/@serverVariable='RESPONSE_SERVER']"))
            if ($rw.Count -gt 0) { ev "HTTP: $($rw.Count) URL Rewrite outbound rule(s) on the Server header" }
            if ($rs -ne 'true') {
                if ($rw.Count -gt 0) { $manual += 'HTTP Server header is rewritten by a URL Rewrite rule; confirm the rule blanks it' }
                else { $f += 'HTTP Server header shows the product and version' }
            }
        }
    }
    $st = FtpState
    if ($st.InUse) {
        $any = $true
        foreach ($s in $st.Sites) {
            $b = FtpSetting $st.X $s 'ftpServer/messages/@suppressDefaultBanner' 'false'
            ev "FTP site $($s.name): suppressDefaultBanner=$b"
            if ($b -ne 'true') { $f += "FTP site $($s.name) shows the default banner" }
        }
    } elseif ($st.Why -eq 'unreadable') { $any = $true; $manual += 'FTP configuration not readable' }
    if (SvcRunning 'SMTPSVC') { $any = $true; ev (SvcText 'SMTPSVC'); $manual += 'SMTP banner (IIS 6 metabase) needs a manual check' }
    if (-not $any) { res 'NA' 'No HTTP, FTP or SMTP service is running'; return }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    if ($manual.Count -gt 0) { res 'MANUAL' ($manual -join '; '); return }
    res 'PASS' 'HTTP and FTP banners do not show product information'
}
# W-34: Telnet server service and its SecurityMechanism value
function c_W_34 {
    $s = Svc 'TlntSvr'
    if ($null -eq $s) { res 'NA' 'The Telnet server is not installed (not provided since Windows Server 2016)'; return }
    ev (SvcText 'TlntSvr')
    if ($s.State -ne 'Running') { res 'PASS' 'The Telnet service is not running'; return }
    $m = AsInt (RegGet 'HKLM:\SOFTWARE\Microsoft\TelnetServer\1.0' 'SecurityMechanism') -1
    ev "Telnet SecurityMechanism: $m (2 = NTLM only)"
    if ($m -eq 2) { res 'PASS' 'Telnet runs with NTLM authentication only' } else { res 'FAIL' 'Telnet runs with password authentication' }
}
# W-35: system data sources under ODBC Data Sources (64-bit and 32-bit registry views)
function c_W_35 {
    $names = @()
    foreach ($p in @('HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources', 'HKLM:\SOFTWARE\WOW6432Node\ODBC\ODBC.INI\ODBC Data Sources')) {
        $n = RegNames $p
        if ($n) { foreach ($x in $n) { $names += $x; ev "system DSN: $x ($(RegGet $p $x))" } }
    }
    if ($names.Count -eq 0) { res 'PASS' 'No system data sources (DSN)'; return }
    res 'MANUAL' "$($names.Count) system data source(s); confirm each is in use"
}
# W-36: MaxIdleTime of Remote Desktop (policy key, else RDP-Tcp when fInheritMaxIdleTime is 0)
function c_W_36 {
    if (-not (RdpEnabled)) { res 'NA' 'Remote Desktop is not enabled'; return }
    $pol = RegGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'MaxIdleTime'
    $ws = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    $loc = RegGet $ws 'MaxIdleTime'; $inh = RegGet $ws 'fInheritMaxIdleTime'
    ev "MaxIdleTime policy: $(if ($null -eq $pol) { 'not set' } else { "$pol ms" }); RDP-Tcp: $loc ms (fInheritMaxIdleTime=$inh)"
    $ms = $null
    if ($null -ne $pol) { $ms = AsInt $pol 0 } elseif ((AsInt $inh 1) -eq 0) { $ms = AsInt $loc 0 }
    if ($null -ne $ms -and $ms -gt 0 -and $ms -le 1800000) { res 'PASS' "Idle Remote Desktop sessions end after $([int]($ms / 60000)) minutes"; return }
    res 'FAIL' 'No idle session limit of 30 minutes or less for Remote Desktop'
}
# W-37: scheduled tasks outside \Microsoft\ with state and program path (WMI; the arguments are not recorded)
function c_W_37 {
    try { $t = @(Get-CimInstance -Namespace 'root/Microsoft/Windows/TaskScheduler' -ClassName MSFT_ScheduledTask -ErrorAction Stop) } catch { res 'MANUAL' 'Scheduled tasks are not readable'; return }
    $own = @($t | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
    foreach ($x in $own) {
        $exe = @($x.Actions | ForEach-Object { $_.Execute } | Where-Object { $_ }) -join '; '
        $stt = switch ([int]$x.State) { 1 { 'disabled' } 2 { 'queued' } 3 { 'ready' } 4 { 'running' } default { 'unknown' } }
        ev "task $($x.TaskPath)$($x.TaskName) state=$stt runs: $exe (arguments not recorded)"
    }
    if (-not $FACTS.Elevated) { ev 'tasks of other users are visible only to an elevated run' }
    if ($own.Count -eq 0 -and -not $FACTS.Elevated) { res 'MANUAL' 'No other scheduled task is visible to this user; run from an elevated prompt to see every task'; return }
    if ($own.Count -eq 0) { res 'PASS' 'No scheduled tasks besides the Microsoft ones'; return }
    res 'MANUAL' "$($own.Count) scheduled task(s) besides the Microsoft ones; confirm each is needed"
}
# W-38: installed updates and pending reboots, as evidence
function c_W_38 {
    HotfixEvidence
    foreach ($p in (RebootPending)) { ev $p }
    res 'MANUAL' 'Confirm the patch procedure and that security updates are installed regularly'
}
# W-39: Defender signature age, else the signature state of the products in Security Center
function c_W_39 {
    $d = DefenderStatus
    if ($d -and $d.AMServiceEnabled -and $d.AntivirusEnabled) {
        $age = [int]$d.AntivirusSignatureAge
        ev "Microsoft Defender signatures v$($d.AntivirusSignatureVersion) updated $($d.AntivirusSignatureLastUpdated) ($age days old)"
        if ($age -le 7) { res 'PASS' "Antivirus signatures are $age day(s) old"; return }
        res 'MANUAL' "Antivirus signatures are $age days old; confirm the update procedure (isolated networks)"; return
    }
    foreach ($p in (AvProducts)) { $s = AvState $p; ev "antivirus: $($p.displayName) up to date=$($s.Current)"; if ($s.Current) { res 'PASS' "$($p.displayName) reports current signatures"; return } }
    res 'MANUAL' 'Antivirus status is not readable; confirm the engine and signature updates'
}
# Guide recommendation: category -> (subcategory GUID, required setting 1 success / 2 failure / 3 both);
# the label is for evidence only, the lookup uses the GUID
$AUDIT_REQUIRED = @(
    @('Account Management (User Account Management)', '{0CCE9235-69AE-11D9-BED3-505054503030}', 2),
    @('Account Logon (Credential Validation)', '{0CCE923F-69AE-11D9-BED3-505054503030}', 3),
    @('Privilege Use (Sensitive Privilege Use)', '{0CCE9228-69AE-11D9-BED3-505054503030}', 3),
    @('DS Access (Directory Service Access)', '{0CCE923B-69AE-11D9-BED3-505054503030}', 2),
    @('Logon/Logoff (Logon)', '{0CCE9215-69AE-11D9-BED3-505054503030}', 3),
    @('Policy Change (Audit Policy Change)', '{0CCE922F-69AE-11D9-BED3-505054503030}', 3)
)
# W-40: settings of the AUDIT_REQUIRED subcategories from the audit policy backup
function c_W_40 {
    if (-not $FACTS.AuditOk) { if (NeedElevated) { return }; res 'MANUAL' ('The audit policy is not readable: ' + $FACTS.AuditError); return }
    $miss = @()
    foreach ($a in $AUDIT_REQUIRED) {
        $v = [int](AuditValue $a[1])
        $txt = @('no auditing', 'success', 'failure', 'success and failure')[$v]
        ev "$($a[0]): $txt"
        if (($v -band $a[2]) -ne $a[2]) { $miss += $a[0] }
    }
    if ($miss.Count -eq 0) { res 'PASS' 'Audit policy matches the check criterion'; return }
    res 'FAIL' "Audit policy below the recommendation for $($miss.Count) categor$(if ($miss.Count -eq 1) { 'y' } else { 'ies' })"
}
function c_W_41 { TimeSyncCheck }
# TimeSyncCheck (W-41) - W32Time Type and NtpServer (policy key first) and the W32Time service
function TimeSyncCheck {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\W32time\Parameters'
    $type = PolGet $pol $p 'Type'; $srv = PolGet $pol $p 'NtpServer'
    ev "time source type: $($type.Value)$(SrcNote $type.Source); NTP servers: $(Mask ([string]$srv.Value))"
    ev (SvcText 'W32Time')
    $t = [string]$type.Value
    if ($t -eq 'NoSync') { res 'FAIL' 'Time synchronization is disabled (NoSync)'; return }
    if (-not (SvcRunning 'W32Time')) { res 'FAIL' 'The Windows Time service is not running'; return }
    if ($t -eq 'NT5DS' -or $t -eq 'AllSync') { res 'PASS' "Time is synchronized ($t)"; return }
    if ($t -eq 'NTP' -and [string]$srv.Value) { res 'PASS' 'Time is synchronized with NTP servers'; return }
    res 'MANUAL' 'The time source could not be determined'
}
# W-42: MaxSize (policy, else the EventLog service key) and Retention of the Application, Security and System logs
function c_W_42 {
    $bad = @(); $unk = @()
    foreach ($l in @('Application', 'Security', 'System')) {
        $v = PolGet "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\$l" '' 'MaxSize'
        if ($null -ne $v.Value) { $kb = AsInt $v.Value 0 }
        else {
            $b = RegGet "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$l" 'MaxSize'
            if ($null -eq $b) { $unk += $l; ev "${l}: maximum size not readable"; continue }
            # a DWORD of 2 GB or more reads back negative
            $n = AsInt $b 0; if ($n -lt 0) { $n += 4294967296 }
            $kb = [long]($n / 1024)
        }
        $ret = RegGet "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$l" 'Retention'
        ev "${l}: maximum size $kb KB$(SrcNote $v.Source), retention=$ret"
        if ($kb -lt 10240) { $bad += $l }
    }
    if ($bad.Count -gt 0) { res 'FAIL' ('Maximum log size below 10,240 KB: ' + ($bad -join ', ')); return }
    if ($unk.Count -gt 0) { res 'MANUAL' ('Log size not readable: ' + ($unk -join ', ')); return }
    ev 'Windows 2008 and later cannot set "overwrite events older than 90 days"; confirm the retention period'
    res 'PASS' 'Application, Security and System logs are 10,240 KB or larger'
}
# W-43: Everyone entries on System32\config, System32\LogFiles and winevt\Logs (below them with -Full)
function c_W_43 {
    $dirs = @((Join-Path $env:SystemRoot 'System32\config'), (Join-Path $env:SystemRoot 'System32\LogFiles'), (Join-Path $env:SystemRoot 'System32\winevt\Logs')) | Where-Object { Test-Path -LiteralPath $_ }
    $sc = ScanEveryone $dirs
    foreach ($d in $dirs) { ev "checked: $d$(if ($FULL) { ' (and below)' })" }
    foreach ($h in $sc.Hits) { ev $h }
    foreach ($u in ($sc.Unreadable | Select-Object -First 20)) { ev "not readable: $u" }
    if ($sc.Hits.Count -gt 0) { res 'FAIL' 'Everyone has permissions on a log directory'; return }
    if ($sc.Unreadable.Count -gt 0) { res 'MANUAL' "$($sc.Unreadable.Count) log path(s) not readable; run as administrator"; return }
    res 'PASS' 'No Everyone permission on the log directories'
}
# W-44: RemoteRegistry service state and start mode
function c_W_44 {
    $s = Svc 'RemoteRegistry'
    if ($null -eq $s) { res 'PASS' 'The Remote Registry service is not installed'; return }
    ev (SvcText 'RemoteRegistry')
    if ($s.State -eq 'Running') { res 'FAIL' 'The Remote Registry service is running'; return }
    if ($s.StartMode -eq 'Disabled') { res 'PASS' 'The Remote Registry service is stopped and disabled'; return }
    res 'FAIL' "The Remote Registry service is stopped but starts on demand (start $($s.StartMode))"
}
function c_W_45 { AvInstalled }
# AvInstalled (W-45) - Defender status, else the antivirus products in Security Center
function AvInstalled {
    $d = DefenderStatus
    if ($d) { ev "Microsoft Defender: service=$($d.AMServiceEnabled) antivirus=$($d.AntivirusEnabled) real-time=$($d.RealTimeProtectionEnabled)" }
    if ($d -and $d.AMServiceEnabled -and $d.AntivirusEnabled) { res 'PASS' 'Microsoft Defender Antivirus is active'; return }
    $p = AvProducts
    foreach ($x in $p) { $s = AvState $x; ev "antivirus product: $($x.displayName) real-time=$($s.On)" }
    if ($p.Count -gt 0) { res 'PASS' "Antivirus installed: $(($p | ForEach-Object { $_.displayName }) -join ', ')"; return }
    res 'MANUAL' 'No antivirus product could be identified; confirm one is installed'
}
# W-46: allow entries on the SAM file (System32\config\SAM)
function c_W_46 {
    $sam = Join-Path $env:SystemRoot 'System32\config\SAM'
    $rules = AclRules $sam
    if ($null -eq $rules) { res 'MANUAL' 'The SAM file permissions are not readable; run as administrator'; return }
    $bad = @()
    foreach ($r in $rules) {
        if (-not $r.Allow) { continue }
        ev "SAM: $(SidName $r.Sid) $($r.Rights)"
        if ($r.Sid -ne $SID_ADMINS -and $r.Sid -ne $SID_SYSTEM) { $bad += (SidName $r.Sid) }
    }
    if ($bad.Count -gt 0) { res 'FAIL' ('SAM file permissions include: ' + (($bad | Select-Object -Unique) -join ', ')); return }
    res 'PASS' 'Only Administrators and SYSTEM have permissions on the SAM file'
}
function c_W_47 { CheckScreenLock }
# W-48: ShutdownWithoutLogon under Policies\System
function c_W_48 {
    $v = PolGet '' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ShutdownWithoutLogon'
    ev "ShutdownWithoutLogon: $(if ($null -eq $v.Value) { 'not set' } else { $v.Value })"
    if ($null -eq $v.Value) { res 'MANUAL' 'The shutdown without logon setting is not set'; return }
    if ((AsInt $v.Value 1) -eq 0) { res 'PASS' 'Shutdown without logon is not allowed' } else { res 'FAIL' 'Shutdown without logon is allowed' }
}
# W-49: holders of SeRemoteShutdownPrivilege from the security policy export
function c_W_49 {
    if (NeedSecPol) { return }
    $sids = @(RightSids 'SeRemoteShutdownPrivilege')
    $bad = @()
    foreach ($s in $sids) { ev "Force shutdown from a remote system: $(SidName $s) ($s)"; if ($s -ne $SID_ADMINS) { $bad += (SidName $s) } }
    if ($bad.Count -eq 0) { res 'PASS' 'Only Administrators may force a shutdown remotely'; return }
    res 'FAIL' ('Remote shutdown is also allowed for: ' + ($bad -join ', '))
}
function c_W_50 { LsaFlag 'CrashOnAuditFail' 0 0 'The system does not shut down when security audits cannot be logged' 'The system shuts down when security audits cannot be logged' }
# W-51: RestrictAnonymous and RestrictAnonymousSAM under Lsa
function c_W_51 {
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $ra = RegGet $lsa 'RestrictAnonymous'; $rs = RegGet $lsa 'RestrictAnonymousSAM'
    ev "RestrictAnonymous: $(if ($null -eq $ra) { 'not set (0)' } else { $ra }); RestrictAnonymousSAM: $(if ($null -eq $rs) { 'not set (1)' } else { $rs })"
    $f = @()
    if ((AsInt $ra 0) -lt 1) { $f += 'anonymous enumeration of SAM accounts and shares is allowed' }
    if ((AsInt $rs 1) -lt 1) { $f += 'anonymous enumeration of SAM accounts is allowed' }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    res 'PASS' 'Anonymous enumeration of SAM accounts and shares is not allowed'
}
function c_W_52 { AutoLogonCheck }
# W-53: AllocateDASD under Winlogon, and the OS product type when it is not set
function c_W_53 {
    $v = RegGet 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AllocateDASD'
    ev "AllocateDASD: $(if ($null -eq $v) { 'not set' } else { $v }) (0 = Administrators, 1 = Administrators and Power Users, 2 = Administrators and Interactive Users)"
    if ($null -eq $v -and $FACTS.ProductType -in 2, 3) { res 'PASS' '"Format and eject removable media" is not set; the Windows Server default is Administrators'; return }
    if ($null -eq $v) { res 'FAIL' '"Format and eject removable media" is not set to Administrators'; return }
    if ([string]$v -eq '0') { res 'PASS' 'Only Administrators may format and eject removable media'; return }
    res 'FAIL' 'Users other than Administrators may format and eject removable media'
}
# W-54: SynAttackProtect, EnableDeadGWDetect, KeepAliveTime and NoNameReleaseOnDemand under Tcpip\Parameters
function c_W_54 {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    $want = @(@('SynAttackProtect', { param($v) $v -ge 1 }, '1 or more'), @('EnableDeadGWDetect', { param($v) $v -eq 0 }, '0'),
        @('KeepAliveTime', { param($v) $v -gt 0 -and $v -le 300000 }, '300000'), @('NoNameReleaseOnDemand', { param($v) $v -eq 1 }, '1'))
    $bad = @()
    foreach ($w in $want) {
        $v = RegGet $p $w[0]
        ev "$($w[0]): $(if ($null -eq $v) { 'not set' } else { $v }) (baseline $($w[2]))"
        if ($null -eq $v -or -not (& $w[1] (AsInt $v -1))) { $bad += $w[0] }
    }
    ev 'SynAttackProtect is ignored by Windows 2008 and later; it is checked as the guide requires'
    if ($bad.Count -gt 0) { res 'FAIL' ('DoS protection values not set: ' + ($bad -join ', ')); return }
    res 'PASS' 'All four DoS protection registry values are set'
}
# W-55: AddPrinterDrivers under LanMan Print Services\Servers
function c_W_55 {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers'
    ev "AddPrinterDrivers: $(if ($null -eq $v) { 'not set' } else { $v })"
    if ((AsInt $v 0) -eq 1) { res 'PASS' 'Users cannot install printer drivers' } else { res 'FAIL' 'Users may install printer drivers' }
}
# W-56: EnableForcedLogOff and AutoDisconnect under LanmanServer\Parameters
function c_W_56 {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $fl = RegGet $p 'EnableForcedLogOff'; $ad = RegGet $p 'AutoDisconnect'
    ev "EnableForcedLogOff: $(if ($null -eq $fl) { 'not set (1)' } else { $fl }); AutoDisconnect: $(if ($null -eq $ad) { 'not set (15)' } else { $ad }) minutes"
    $f = @()
    if ((AsInt $fl 1) -ne 1) { $f += 'clients are not disconnected when logon hours expire' }
    $a = AsInt $ad 15
    if ($a -lt 0 -or $a -gt 15) { $f += 'idle SMB sessions are kept longer than 15 minutes' }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    res 'PASS' 'SMB sessions end at logon hour expiry and after at most 15 idle minutes'
}
function c_W_57 { BannerCheck }
# BannerCheck (W-57) - LegalNoticeCaption and LegalNoticeText under Policies\System, else under Winlogon (only
# whether they are set, and the text length, are recorded)
function BannerCheck {
    $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $c = [string](RegGet $p 'LegalNoticeCaption'); $t = [string](RegGet $p 'LegalNoticeText')
    if (-not $c -and -not $t) {
        $w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $c = [string](RegGet $w 'LegalNoticeCaption'); $t = [string](RegGet $w 'LegalNoticeText')
    }
    ev "logon notice title: $(if ($c.Trim()) { 'set' } else { 'empty' }); text: $(if ($t.Trim()) { "set ($($t.Trim().Length) characters)" } else { 'empty' })"
    if ($c.Trim() -and $t.Trim()) { res 'PASS' 'A logon warning title and text are set'; return }
    res 'FAIL' 'The logon warning title or text is empty'
}
# W-58: Everyone entries on the profile directories of S-1-5-21 accounts in ProfileList (below them with -Full)
function c_W_58 {
    $dirs = @()
    foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        if ($k.PSChildName -notmatch '^S-1-5-21-') { continue }
        $pth = [Environment]::ExpandEnvironmentVariables([string](RegGet $k.PSPath 'ProfileImagePath'))
        if ($pth -and (Test-Path -LiteralPath $pth)) { $dirs += $pth }
    }
    if ($dirs.Count -eq 0) { res 'MANUAL' 'No user profile directory could be found'; return }
    $sc = ScanEveryone $dirs
    foreach ($d in $dirs) { ev "home directory: $d" }
    foreach ($h in $sc.Hits) { ev $h }
    foreach ($u in ($sc.Unreadable | Select-Object -First 20)) { ev "not readable: $u" }
    if ($sc.Hits.Count -gt 0) { res 'FAIL' 'Everyone has permissions on a user home directory'; return }
    if ($sc.Unreadable.Count -gt 0) { res 'MANUAL' "$($sc.Unreadable.Count) home path(s) not readable; run as administrator"; return }
    res 'PASS' "No Everyone permission on $($dirs.Count) user home directories"
}
# W-59: LmCompatibilityLevel under Lsa
function c_W_59 {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    if ($null -eq $v) { ev 'LmCompatibilityLevel: not set (OS default 3, send NTLMv2 response only)'; res 'PASS' 'NTLMv2 responses only (OS default)'; return }
    ev "LmCompatibilityLevel: $v"
    if ((AsInt $v 0) -ge 3) { res 'PASS' 'LAN Manager authentication level sends NTLMv2 responses only' } else { res 'FAIL' 'LAN Manager authentication level allows LM or NTLM responses' }
}
# W-60: RequireSignOrSeal, SealSecureChannel and SignSecureChannel under Netlogon\Parameters
function c_W_60 {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    $bad = @()
    foreach ($n in @('RequireSignOrSeal', 'SealSecureChannel', 'SignSecureChannel')) {
        $v = RegGet $p $n
        ev "${n}: $(if ($null -eq $v) { 'not set (1)' } else { $v })"
        if ((AsInt $v 1) -ne 1) { $bad += $n }
    }
    if ($bad.Count -gt 0) { res 'FAIL' ('Secure channel protection disabled: ' + ($bad -join ', ')); return }
    res 'PASS' 'Secure channel data is always signed or encrypted'
}
function c_W_61 { NtfsCheck }
# NtfsCheck (W-61, PC-07) - file system of each local fixed disk (WMI, else .NET DriveInfo)
function NtfsCheck {
    $d = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)
    if ($d.Count -eq 0) {
        $d = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq 'Fixed' -and $_.IsReady } | ForEach-Object { [pscustomobject]@{ DeviceID = $_.Name.TrimEnd('\'); FileSystem = $_.DriveFormat } })
    }
    if ($d.Count -eq 0) { res 'MANUAL' 'Local disks are not readable'; return }
    $bad = @()
    foreach ($x in $d) { ev "$($x.DeviceID) $($x.FileSystem)"; if ($x.FileSystem -notin @('NTFS', 'ReFS')) { $bad += "$($x.DeviceID) $($x.FileSystem)" } }
    if ($bad.Count -gt 0) { res 'FAIL' ('Volumes without NTFS: ' + ($bad -join ', ')); return }
    res 'PASS' 'All local fixed volumes use NTFS or ReFS'
}
# W-62: Run and RunOnce keys (machine, 32-bit view, loaded user hives) and the Startup folders of the machine
# and the current user; the program path is recorded, the arguments are not
function c_W_62 {
    $n = 0
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    foreach ($sid in (UserHives)) { $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"; $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce" }
    foreach ($k in $keys) {
        $names = RegNames $k
        if (-not $names) { continue }
        foreach ($v in $names) {
            $cmd = [string](RegGet $k $v)
            $exe = if ($cmd -match '^\s*"([^"]+)"') { $Matches[1] } else { ($cmd.Trim() -split '\s+')[0] }
            ev "$($k -replace '^Registry::HKEY_USERS\\', 'HKU\' -replace '^HKLM:\\', 'HKLM\'): $v -> $exe"; $n++
        }
    }
    foreach ($d in @((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'))) {
        foreach ($f in @(Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) { ev "startup folder: $($f.FullName)"; $n++ }
    }
    if ($n -eq 0) { res 'PASS' 'No start-up programs are registered'; return }
    res 'MANUAL' "$n start-up program(s); review them regularly and disable the unneeded ones"
}
# W-63: MaxClockSkew of the Kerberos policy (domain controllers only)
function c_W_63 {
    if (-not $FACTS.IsDC) { res 'NA' 'Not a domain controller'; return }
    if (NeedSecPol) { return }
    $v = AsInt (SecPol 'Kerberos Policy' 'MaxClockSkew') -1
    ev "Kerberos MaxClockSkew: $v minutes"
    if ($v -lt 0) { res 'MANUAL' 'The Kerberos clock skew tolerance is not in the policy export'; return }
    if ($v -le 5) { res 'PASS' "Clock skew tolerance is $v minutes" } else { res 'FAIL' "Clock skew tolerance is $v minutes" }
}
function c_W_64 { FirewallCheck }

# ================================================================ items: Windows PC (PC-xx)
# PC-01: maximum password age from PwPolicy
function c_PC_01 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The password policy is not readable'; return }
    ev "maximum password age: $($p.MaxAge) days (from $($p.Source); 0 or -1 = never expires)"
    if ($null -eq $p.MaxAge) { res 'MANUAL' 'The maximum password age is not in the policy export'; return }
    if ($p.MaxAge -ge 1 -and $p.MaxAge -le 90) { res 'PASS' "Passwords expire after $($p.MaxAge) days" } else { res 'FAIL' 'Passwords do not expire within 90 days' }
}
# PC-02: complexity and minimum length from PwPolicy
function c_PC_02 {
    $p = PwPolicy
    if (-not $p.Source) { res 'MANUAL' 'The password policy is not readable'; return }
    ev "from $($p.Source): complexity=$($p.Complexity) minLength=$($p.MinLen)"
    if ($null -ne $p.MinLen -and $p.MinLen -lt 8) { res 'FAIL' "Minimum password length is $($p.MinLen)"; return }
    if ($null -eq $p.Complexity) { res 'MANUAL' 'Length matches the check criterion; reading complexity needs an elevated run'; return }
    if ($p.Complexity -ne 1) { res 'FAIL' 'Password complexity is not required'; return }
    res 'PASS' 'Password complexity is required with a minimum length of 8 or more'
}
# PC-03: SecurityLevel under Setup\RecoveryConsole
function c_PC_03 {
    $v = RegGet 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel'
    ev "RecoveryConsole SecurityLevel: $(if ($null -eq $v) { 'not set (0, disabled)' } else { $v })"
    if ((AsInt $v 0) -eq 0) { res 'PASS' 'Automatic administrative logon to the recovery console is not allowed' } else { res 'FAIL' 'Automatic administrative logon to the recovery console is allowed' }
}
# PC-04: share permissions (SharesCheck) and default shares (DefaultShareCheck with AutoShareWks)
function c_PC_04 {
    $s = SharesCheck
    $d = DefaultShareCheck 'AutoShareWks'
    $f = @()
    if ($s.Bad -gt 0) { $f += "$($s.Bad) shared folder(s) grant access to Everyone" }
    if (-not $d.RegOk) { $f += 'default administrative shares are recreated at restart (AutoShareWks is not 0)' }
    elseif ($d.Shares -gt 0) { $f += 'default administrative shares are present' }
    elseif ($d.Shares -lt 0) { $s.Unknown++ }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    if ($s.Unknown -gt 0) { res 'MANUAL' 'Share permissions are not readable; run as administrator'; return }
    if ($s.Count -gt 0) { res 'MANUAL' "$($s.Count) shared folder(s) with permissions; confirm each is needed"; return }
    res 'PASS' 'No shared folders and no default administrative shares'
}
function c_PC_05 { UnneededServices }
# Messenger display names (regex, matched at the start of DisplayName); the Korean names of KakaoTalk and NateOn
# are \u escapes because the script is ASCII only. MESSENGER_PUBLISHERS is matched at the start of Publisher.
$MESSENGERS = 'KakaoTalk|LINE|Telegram|WhatsApp|Skype|Discord|NateOn|WeChat|Viber|Signal|Facebook Messenger|Messenger|\uCE74\uCE74\uC624\uD1A1|\uB124\uC774\uD2B8\uC628'
$MESSENGER_PUBLISHERS = 'Kakao|SK Communications|Telegram|WhatsApp|Discord|LINE Corporation|LY Corporation|Tencent|Viber|Signal Messenger'
# PC-06: installed programs by display name or publisher (Uninstall keys of the machine, the 32-bit view and the
# loaded user hives), app packages of the current user, the Windows Messenger service and its PreventRun policy
function c_PC_06 {
    $prev = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client' '' 'PreventRun'
    ev "Windows Messenger PreventRun policy: $(if ($null -eq $prev.Value) { 'not set' } else { $prev.Value })"
    $found = @()
    $keys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
    foreach ($sid in (UserHives)) { $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Uninstall" }
    foreach ($k in $keys) {
        foreach ($sk in @(Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue)) {
            $n = [string](RegGet $sk.PSPath 'DisplayName')
            $pub = [string](RegGet $sk.PSPath 'Publisher')
            if ($n -and ($n -match "^($MESSENGERS)\b" -or ($pub -and $pub -match "^($MESSENGER_PUBLISHERS)\b"))) { $found += $n; ev "installed: $n$(if ($pub) { " (publisher $pub)" })" }
        }
    }
    foreach ($a in @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(Telegram|WhatsApp|Skype|Discord|Messenger|LINE|KakaoTalk)' })) { $found += $a.Name; ev "installed app package: $($a.Name)" }
    if (SvcRunning 'Messenger') { ev 'Windows Messenger service is running'; res 'FAIL' 'The Windows Messenger service is running'; return }
    if ($found.Count -gt 0) { res 'MANUAL' "$($found.Count) commercial messenger(s) installed; confirm they are authorized"; return }
    res 'PASS' 'No commercial messenger was found and Windows Messenger is not running'
}
function c_PC_07 { NtfsCheck }
# PC-08: entries of the Windows Boot Manager display order, from the BCD store that Windows keeps loaded as
# HKLM\BCD00000000 (no hive is loaded); elevated only
function c_PC_08 {
    if (NeedElevated) { return }
    $bm = 'HKLM:\BCD00000000\Objects\{9dea862c-5cdd-4e70-acc1-f32b344d4795}\Elements\24000001'
    $v = RegGet $bm 'Element'
    if ($null -eq $v) { res 'MANUAL' 'The boot menu is not readable'; return }
    $n = @($v).Count
    ev "Windows Boot Manager menu entries: $n (firmware boot entries of other disks are not visible here)"
    if ($n -le 1) { res 'PASS' 'One operating system in the Windows boot menu' } else { res 'FAIL' "$n operating systems in the Windows boot menu" }
}
# PC-09: Persistent of the Internet Settings cache: machine policy, else each loaded user hive (policy key first)
function c_PC_09 {
    $pol = RegGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache' 'Persistent'
    ev "machine policy Persistent: $(if ($null -eq $pol) { 'not set' } else { $pol }) (0 = empty the cache when the browser closes)"
    if ($null -ne $pol) { if ((AsInt $pol 1) -eq 0) { res 'PASS' 'Policy empties temporary internet files when the browser closes' } else { res 'FAIL' 'Policy keeps temporary internet files' }; return }
    $seen = 0; $bad = 0
    foreach ($sid in (UserHives)) {
        $up = RegGet "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache" 'Persistent'
        $ul = RegGet "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Cache" 'Persistent'
        if (-not (RegKeyExists "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings")) { continue }
        $seen++
        $v = if ($null -ne $up) { $up } else { $ul }
        ev "$(SidName $sid): Persistent=$(if ($null -eq $v) { 'not set (1)' } else { $v })"
        if ((AsInt $v 1) -ne 0) { $bad++ }
    }
    if ($seen -eq 0) { res 'MANUAL' 'No readable signed-in user profile'; return }
    if ($bad -gt 0) { res 'FAIL' "Temporary internet files are kept for $bad signed-in user(s)"; return }
    res 'PASS' 'Temporary internet files are emptied when the browser closes'
}
# PC-10: installed updates and the automatic update policy
function c_PC_10 {
    HotfixEvidence
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    if ((AsInt (RegGet $au 'NoAutoUpdate') 0) -eq 1) { res 'FAIL' 'Automatic updates are disabled by policy'; return }
    if ((AsInt (RegGet $au 'AUOptions') 0) -eq 1) { res 'FAIL' 'Automatic updates are set to never check'; return }
    res 'MANUAL' 'Automatic updates are not disabled; confirm that hotfixes are installed and the update procedure is followed'
}
function c_PC_11 { BuildCheck -NeedLatest }
function c_PC_12 { AutoLogonCheck }
# PC-13: signature state of the products in Security Center, else Defender status
function c_PC_13 {
    $p = AvProducts
    if ($p.Count -eq 0) {
        $d = DefenderStatus
        if ($null -eq $d) { res 'MANUAL' 'Antivirus status is not readable'; return }
        ev "Microsoft Defender: antivirus=$($d.AntivirusEnabled) signatures $($d.AntivirusSignatureAge) days old"
        if (-not $d.AntivirusEnabled) { res 'FAIL' 'No active antivirus'; return }
        if ([int]$d.AntivirusSignatureAge -le 7) { res 'PASS' 'Microsoft Defender is active with current signatures' } else { res 'FAIL' "Antivirus signatures are $($d.AntivirusSignatureAge) days old" }
        return
    }
    $cur = $false
    foreach ($x in $p) { $s = AvState $x; ev "antivirus: $($x.displayName) signatures up to date=$($s.Current)"; if ($s.Current) { $cur = $true } }
    if ($cur) { res 'PASS' 'An antivirus product is installed with current signatures' } else { res 'FAIL' 'The installed antivirus reports out-of-date signatures' }
}
# PC-14: real-time protection of the products in Security Center, else of Defender
function c_PC_14 {
    $p = AvProducts
    foreach ($x in $p) { $s = AvState $x; ev "antivirus: $($x.displayName) real-time=$($s.On)"; if ($s.On) { res 'PASS' "$($x.displayName) real-time protection is on"; return } }
    $d = DefenderStatus
    if ($d) { ev "Microsoft Defender real-time protection: $($d.RealTimeProtectionEnabled)"; if ($d.RealTimeProtectionEnabled) { res 'PASS' 'Microsoft Defender real-time protection is on'; return } }
    if ($p.Count -eq 0 -and $null -eq $d) { res 'MANUAL' 'Antivirus status is not readable'; return }
    res 'FAIL' 'Antivirus real-time protection is off'
}
function c_PC_15 { FirewallCheck -AllowThirdParty }
function c_PC_16 { CheckScreenLock }
# PC-17: NoDriveTypeAutoRun and NoAutorun (machine), else DisableAutoplay of each loaded user hive
function c_PC_17 {
    $m = PolGet '' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
    $na = RegGet 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun'
    ev "NoDriveTypeAutoRun: $(if ($null -eq $m.Value) { 'not set (0x91)' } else { '0x{0:X}' -f (AsInt $m.Value 0) }); NoAutorun: $na"
    if ((((AsInt $m.Value 0) -band 0xFF) -eq 0xFF) -or ((AsInt $na 0) -eq 1)) { res 'PASS' 'AutoRun is turned off for all drives; confirm the removable media procedure'; return }
    $hives = @(UserHives); $off = 0
    foreach ($sid in $hives) {
        $d = RegGet "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers" 'DisableAutoplay'
        ev "$(SidName $sid) DisableAutoplay: $(if ($null -eq $d) { 'not set' } else { $d })"
        if ((AsInt $d 0) -eq 1) { $off++ }
    }
    if ($hives.Count -gt 0 -and $off -eq $hives.Count) { res 'MANUAL' 'AutoPlay is turned off for the signed-in users only and other users are not readable; turn AutoRun off for all drives'; return }
    res 'FAIL' 'AutoRun is not turned off for all drives'
}
# PC-18: fAllowToGetHelp and fAllowUnsolicited (policy key first, else Control\Remote Assistance)
function c_PC_18 {
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $get = PolGet $pol 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
    $uns = PolGet $pol 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowUnsolicited'
    ev "fAllowToGetHelp (solicited): $($get.Value)$(SrcNote $get.Source); fAllowUnsolicited (offer): $($uns.Value)$(SrcNote $uns.Source)"
    $f = @()
    if ((AsInt $get.Value 1) -ne 0) { $f += 'remote assistance requests are allowed' }
    if ((AsInt $uns.Value 0) -ne 0) { $f += 'offering remote assistance is allowed' }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    res 'PASS' 'Remote Assistance is disabled'
}

# ================================================================ end of items
$script:LibFunctions = @(Get-ChildItem function: | ForEach-Object { $_.Name } | Where-Object { $script:PreFunctions -notcontains $_ })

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

# ---------------------------------------------------------------- JSON / CSV
# results.json is assembled as text with J and JB, so field order and escaping do not depend on the PowerShell
# version (ConvertTo-Json differs between 5.1 and 7, and a hashtable has no fixed order).
# J TEXT - JSON string literal in ASCII: every character outside printable ASCII as \uXXXX
function J([string]$s) {
    if ($null -eq $s) { $s = '' }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    for ($k = 0; $k -lt $s.Length; $k++) {
        $ch = $s[$k]; $c = [int]$ch
        if ($c -ge 0xD800 -and $c -le 0xDFFF) {
            # a surrogate pair is kept, a lone surrogate becomes U+FFFD
            if ($c -le 0xDBFF -and $k + 1 -lt $s.Length -and [char]::IsLowSurrogate($s[$k + 1])) { [void]$sb.Append(('\u{0:x4}\u{1:x4}' -f $c, [int]$s[$k + 1])); $k++ }
            else { [void]$sb.Append('\ufffd') }
        }
        elseif ($c -eq 34) { [void]$sb.Append('\"') }
        elseif ($c -eq 92) { [void]$sb.Append('\\') }
        elseif ($c -eq 10) { [void]$sb.Append('\n') }
        elseif ($c -eq 9) { [void]$sb.Append('\t') }
        elseif ($c -lt 32 -or $c -gt 126) { [void]$sb.Append(('\u{0:x4}' -f $c)) }
        else { [void]$sb.Append($ch) }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}
function JB($b) { if ($b) { return 'true' } else { return 'false' } }
# BuildJson - tool.build from BUILD_OFFICIAL and PACKS: {"official": BOOL, "packs": [{"id", "version", "kind", "sha256"}]}
function BuildJson {
    $p = @(Get-BlockRows $PACKS 6 | ForEach-Object { '{{"id": {0}, "version": {1}, "kind": {2}, "sha256": {3}}}' -f (J $_[0]), (J $_[1]), (J $_[2]), (J $_[5]) })
    return '{{"official": {0}, "packs": [{1}]}}' -f (JB $BUILD_OFFICIAL), ($p -join ', ')
}
# ItemExtraJson ROW - the fields added after evidence in a result: ', "pack": "..."' and, for an item with mapped
# references, ', "refs": {"FRAMEWORK": ["REF", ...], ...}' (MAPPINGS rows of the item, in block order)
function ItemExtraJson($Row) {
    $refs = @(Get-BlockRows $MAPPINGS 3 | Where-Object { $_[0] -eq $Row.Id } | ForEach-Object { '{0}: [{1}]' -f (J $_[1]), ((@($_[2] -split ',') | ForEach-Object { J $_ }) -join ', ') })
    $s = ', "pack": ' + (J $Row.Pack)
    if ($refs.Count -gt 0) { $s += ', "refs": {' + ($refs -join ', ') + '}' }
    return $s
}
# ProfilesJson LIST - the comma separated profile ids as JSON strings, comma separated ('' for none)
function ProfilesJson([string]$List) { return ((@($List -split ',') | Where-Object { $_ } | ForEach-Object { J $_ }) -join ', ') }
# CsvQ TEXT - CSV field, always quoted, inner quotes doubled
function CsvQ([string]$s) { return '"' + ([string]$s).Replace('"', '""') + '"' }

# Stop-Posture MESSAGE [CODE] - "[-] MESSAGE" to stderr and exit with CODE (2 usage error, 3 output error)
function Stop-Posture([string]$Message, [int]$Code = 2) {
    [Console]::Error.WriteLine("[-] $Message")
    exit $Code
}
function Write-PostureLog([string]$Message) { [Console]::Error.WriteLine("[*] $Message") }

# NormList KIND VALUE - a -Severity or -Risk list (H/M/L or the words) in ",H,M," form, $null when invalid
function NormList([string]$Kind, [string]$Value) {
    $out = ','
    foreach ($v in ($Value -split ',')) {
        $v = $v.Trim().ToUpperInvariant()
        if (-not $v) { return $null }
        $k = "${Kind}:$v"
        $m = switch -Regex ($k) {
            '^severity:(H|HIGH)$' { 'H' } '^severity:(M|MEDIUM)$' { 'M' } '^severity:(L|LOW)$' { 'L' }
            '^risk:(L|LOW)$' { 'L' } '^risk:(M|MEDIUM)$' { 'M' } '^risk:(H|HIGH)$' { 'H' }
            default { $null }
        }
        if (-not $m) { return $null }
        if ($out -notlike "*,$m,*") { $out += "$m," }
    }
    return $out
}
# SelStr LIST - ",H,M," back to "H,M"
function SelStr([string]$s) { return $s.Trim(',') }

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

# ---------------------------------------------------------------- item runner
# New-ItemRunspace - runspace with the library functions (LibFunctions) and the script-level variables that items
# read: the core ones listed here and PACK_VARIABLES (the vars.txt names of the packs, generated). A variable missing
# from both is $null in the item runspace; tools/build_posture.py checks the pack lists and tests/win/unit.ps1
# checks that every data variable defined between LIFECYCLE and this section is passed.
function New-ItemRunspace {
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($n in $script:LibFunctions) {
        $def = (Get-Item "function:$n").Definition
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($n, $def)))
    }
    foreach ($v in (@('FACTS', 'KEEP_ADDR', 'MASK_HOST_RE', 'FULL', 'EV_MAX', 'LIFECYCLE', 'SID_EVERYONE', 'SID_ADMINS', 'SID_SYSTEM', 'SID_IUSR', 'SID_RDU') + $PACK_VARIABLES)) {
        $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry($v, (Get-Variable -Name $v -ValueOnly), '')))
    }
    $rs = [runspacefactory]::CreateRunspace($iss)
    $rs.Open()
    return $rs
}

# Invoke-PostureItem RUNSPACE ID SECONDS - run c_<ID> in RUNSPACE; returns @{Status; Summary; Evidence; TimedOut;
# Errors}. A "posture-manual: " exception (Unreadable) becomes MANUAL; the status is cleared first so that MANUAL
# replaces a status set before the read failed. Any other exception is ERROR. Past SECONDS the item is abandoned
# (BeginStop, not waited for) and reported MANUAL; the caller then replaces the runspace.
function Invoke-PostureItem($Runspace, [string]$Id, [int]$Seconds) {
    $fn = 'c_' + $Id.Replace('-', '_')
    $ps = [powershell]::Create()
    $ps.Runspace = $Runspace
    [void]$ps.AddScript("Reset-Result; try { $fn } catch { if (`$_.Exception.Message -like 'posture-manual: *') { `$global:R.Status = ''; res 'MANUAL' (`$_.Exception.Message.Substring(16)) } else { res 'ERROR' ('item failed: ' + `$_.Exception.Message + ' (at: ' + ([string]`$_.InvocationInfo.Line).Trim() + ')') } }; if (-not `$global:R.Status) { res 'ERROR' 'item finished without a result' }; `$global:R")
    $h = $ps.BeginInvoke()
    $out = @{ Status = ''; Summary = ''; Evidence = @(); TimedOut = $false; Errors = @() }
    if ($h.AsyncWaitHandle.WaitOne($Seconds * 1000)) {
        try {
            $r = @($ps.EndInvoke($h))
            $last = $r | Where-Object { $_ -is [hashtable] -and $_.ContainsKey('Status') } | Select-Object -Last 1
            if ($last) { $out.Status = $last.Status; $out.Summary = $last.Summary; $out.Evidence = @($last.Evidence) }
            else { $out.Status = 'ERROR'; $out.Summary = 'item returned no result' }
        } catch { $out.Status = 'ERROR'; $out.Summary = 'item failed: ' + $_.Exception.Message }
        foreach ($e in $ps.Streams.Error) { $out.Errors += "${Id}: $e" }
        $ps.Dispose()
    } else {
        $out.TimedOut = $true
        $out.Status = 'MANUAL'
        $out.Summary = "time limit of ${Seconds}s reached; check manually or rerun with a larger -Timeout"
        try { [void]$ps.BeginStop($null, $null) } catch { $null = $_ }
    }
    return $out
}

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

# ---------------------------------------------------------------- run
$HOST_RAW = [string]$env:COMPUTERNAME
if (-not $HOST_RAW) { $HOST_RAW = [System.Net.Dns]::GetHostName() }
$HOST_KEY = if ($ASSET_ID) { $ASSET_ID } else { $HOST_RAW }
$STAMP = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ', [Globalization.CultureInfo]::InvariantCulture)
if (-not $OUT_DIR) { $OUT_DIR = Join-Path (Get-Location).Path ("posture-" + ($HOST_KEY -replace '[^A-Za-z0-9._-]', '_') + "-$STAMP") }
$OUT_DIR = [System.IO.Path]::GetFullPath($OUT_DIR)
if (Test-Path -LiteralPath $OUT_DIR) { Stop-Posture "output directory already exists: $OUT_DIR" 3 }
try { New-OutDir $OUT_DIR } catch { Stop-Posture "cannot create ${OUT_DIR}: $($_.Exception.Message)" 3 }
$script:OUT_ROOT = $OUT_DIR
# The work directory gets the same protected ACL: the policy exports written there are not readable by other
# users while the run lasts, and the finally block below removes it on every exit.
$WORK = Join-Path $OUT_DIR '.work'
try { New-OutDir $WORK } catch { Stop-Posture "cannot create the work directory: $($_.Exception.Message)" 3 }
# TEMP, TMP and the CPU priority are changed for this run and restored on every exit (the session may be the caller's)
$PREV_TEMP = $env:TEMP; $PREV_TMP = $env:TMP; $PREV_PRIORITY = $null
try { $PREV_PRIORITY = (Get-Process -Id $PID).PriorityClass } catch { $null = $_ }
try {
    # temporary files of this process and its children (secedit, the PowerShell host's policy probes) go to the work directory
    $env:TEMP = $WORK; $env:TMP = $WORK

    try { (Get-Process -Id $PID).PriorityClass = 'Idle' } catch { $null = $_ }
    $STARTED = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    try { $FACTS = Get-Facts $WORK } catch { Remove-OutFile $WORK; Stop-Posture "cannot read host facts: $($_.Exception.Message)" 3 }
    $FACTS.Baseline = $BASELINE
    $MODE = if ($FULL) { 'full' } else { 'quick' }
    Write-PostureLog "opsbom-posture $POSTURE_CHECK_VERSION on $($FACTS.OsName) (baseline $BASELINE, platform $($FACTS.Platform), elevated=$($FACTS.Elevated), mode $MODE)"
    if (-not $FACTS.Elevated) { Write-PostureLog 'not elevated: items that need an elevated run are reported as MANUAL' }

    $RESULTS = @{}
    $ERRLOG = New-Object System.Collections.Generic.List[string]
    $rs = New-ItemRunspace
    foreach ($row in $SELECTED) {
        $t = $TIMEOUT_S
        if (Test-Flag $row 'fs-scan') { $t = $TIMEOUT_S * 5 }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-PostureItem $rs $row.Id $t
        $sw.Stop()
        # an abandoned item may still be running in the old runspace
        if ($r.TimedOut) { $rs = New-ItemRunspace }
        foreach ($e in $r.Errors) { $ERRLOG.Add($e) }
        $r.Ms = [int]$sw.ElapsedMilliseconds
        $r.Summary = Format-Line $r.Summary 1000
        $RESULTS[$row.Id] = $r
        [Console]::Error.WriteLine(('[*] {0,-5} {1,-6} {2}' -f $row.Id, $r.Status, $r.Summary))
    }
    try { $rs.Dispose() } catch { $null = $_ }
    $FINISHED = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)

    # ---------------------------------------------------------------- output
    # host.root (and "root" in summary.txt) is the elevation state; the name is shared with the Linux checker
    $counts = [ordered]@{ PASS = 0; FAIL = 0; MANUAL = 0; NA = 0; ERROR = 0 }
    foreach ($r in $RESULTS.Values) { $counts[$r.Status]++ }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append("{`n  `"schema`": `"$SCHEMA_ID`",`n")
    # tool.build, the pack and refs of each result and the top-level profiles are added after the fields of the first
    # release, which keep their place
    [void]$sb.Append("  `"tool`": {`"name`": `"opsbom-posture`", `"version`": `"$POSTURE_CHECK_VERSION`", `"build`": $(BuildJson)},`n")
    [void]$sb.Append("  `"baseline`": {`"id`": `"$($BASELINE_IDS[$BASELINE])`"},`n")
    [void]$sb.Append(("  `"host`": {{`"key`": {0}, `"keyIsAssetId`": {1}, `"osId`": {2}, `"osVersion`": {3}, `"osName`": {4}, `"osFamily`": `"windows`", `"kernel`": {5}, `"arch`": {6}, `"platform`": `"{7}`", `"root`": {8}, `"domainJoined`": {9}}},`n" -f `
                (J $HOST_KEY), (JB ([bool]$ASSET_ID)), (J $FACTS.OsId), (J $FACTS.OsVersion), (J $FACTS.OsName), (J $FACTS.Kernel), (J $FACTS.Arch), $FACTS.Platform, (JB $FACTS.Elevated), (JB $FACTS.DomainJoined)))
    [void]$sb.Append(("  `"run`": {{`"started`": `"{0}`", `"finished`": `"{1}`", `"mode`": `"{2}`", `"severity`": `"{3}`", `"risk`": `"{4}`", `"only`": {5}, `"skip`": {6}, `"keepAddresses`": {7}, `"maskHostname`": {9}, `"timeoutSeconds`": {8}}},`n" -f `
                $STARTED, $FINISHED, $MODE, (SelStr $SEV_SEL), (SelStr $RISK_SEL), (J $ONLY), (J $SKIP), (JB $KEEP_ADDR), $TIMEOUT_S, (JB $MASK_HOST)))
    [void]$sb.Append(('  "summary": {{"PASS": {0}, "FAIL": {1}, "MANUAL": {2}, "NA": {3}, "ERROR": {4}}},' -f $counts.PASS, $counts.FAIL, $counts.MANUAL, $counts.NA, $counts.ERROR) + "`n")
    [void]$sb.Append("  `"results`": [`n")
    $first = $true
    foreach ($row in $SELECTED) {
        $r = $RESULTS[$row.Id]
        if (-not $first) { [void]$sb.Append(",`n") }; $first = $false
        $evs = ($r.Evidence | ForEach-Object { J $_ }) -join ', '
        [void]$sb.Append(('    {{"id": "{0}", "severity": "{1}", "category": "{2}", "policy": {3}, "control": "{4}", "risk": "{5}", "title": {6}, "status": "{7}", "summary": {8}, "durationMs": {9}, "evidence": [{10}]{11}}}' -f `
                    $row.Id, $row.Severity, $row.Category, (JB ($row.Policy -eq '1')), $row.Control, $row.Risk, (J $row.Title), $r.Status, (J $r.Summary), $r.Ms, $evs, (ItemExtraJson $row)))
    }
    [void]$sb.Append("`n  ],`n  `"profiles`": [$(ProfilesJson $PROFILE_LIST)]`n}`n")
    try { Write-OutFile (Join-Path $OUT_DIR 'results.json') $sb.ToString() } catch { Stop-Posture 'cannot write results.json' 3 }

    $csv = New-Object System.Text.StringBuilder
    [void]$csv.Append("host,id,severity,category,status,title,summary,risk,control`n")
    foreach ($row in $SELECTED) {
        $r = $RESULTS[$row.Id]
        [void]$csv.Append((@($HOST_KEY, $row.Id, $row.Severity, $row.Category, $r.Status, $row.Title, $r.Summary, $row.Risk, $row.Control) | ForEach-Object { CsvQ $_ }) -join ',')
        [void]$csv.Append("`n")
    }
    try { Write-OutFile (Join-Path $OUT_DIR 'results.csv') $csv.ToString() } catch { Stop-Posture 'cannot write results.csv' 3 }

    $sm = New-Object System.Text.StringBuilder
    [void]$sm.Append("opsbom-posture $POSTURE_CHECK_VERSION  baseline $(if ($BASELINE_IDS[$BASELINE]) { $BASELINE_IDS[$BASELINE] } else { '-' })`n")
    [void]$sm.Append("host $HOST_KEY  $($FACTS.OsName)  platform $($FACTS.Platform)  root $([int]$FACTS.Elevated)  mode $MODE`n")
    [void]$sm.Append("started $STARTED  finished $FINISHED`n")
    if ($SEV_SEL -or $RISK_SEL -or $ONLY -or $SKIP -or $PROFILE_LIST) { [void]$sm.Append("selection severity=$(SelStr $SEV_SEL) risk=$(SelStr $RISK_SEL) only=$ONLY skip=$SKIP$(if ($PROFILE_LIST) { " profile=$PROFILE_LIST" })`n") }
    [void]$sm.Append("`n")
    foreach ($st in @('FAIL', 'MANUAL', 'ERROR', 'PASS', 'NA')) { [void]$sm.Append(('{0,-6} {1}' -f $st, $counts[$st]) + "`n") }
    [void]$sm.Append("`nFAIL items (severity H first; risk = operational impact of the fix)`n")
    foreach ($sv in @('H', 'M', 'L')) {
        foreach ($row in $SELECTED) {
            $r = $RESULTS[$row.Id]
            if ($row.Severity -eq $sv -and $r.Status -eq 'FAIL') { [void]$sm.Append("  $($row.Id) [$sv risk $($row.Risk)] $($row.Title) - $($r.Summary)`n") }
        }
    }
    try {
        # NOTICE_KO holds \u escapes, so that this file stays ASCII; a build without a Korean notice has none
        Write-OutFile (Join-Path $OUT_DIR 'summary.txt') ($sm.ToString() + "`n$NOTICE_EN`n" + $(if ($NOTICE_KO) { "($([regex]::Unescape($NOTICE_KO)))`n" }))
        if ($ERRLOG.Count -gt 0) { Write-OutFile (Join-Path $OUT_DIR 'stderr.log') (($ERRLOG | ForEach-Object { Format-Line $_ 2000 }) -join "`n") }
    } catch { Stop-Posture 'cannot write summary.txt or stderr.log' 3 }
    Remove-OutFile $WORK
    [Console]::Error.Write($sm.ToString() + "`n$NOTICE_EN`n")
    Write-PostureLog "results: $OUT_DIR"
    exit 0
} finally {
    $env:TEMP = $PREV_TEMP; $env:TMP = $PREV_TMP
    # the work directory (policy exports) is removed on every exit
    if ($WORK -and (Test-Path -LiteralPath $WORK)) { Remove-OutFile $WORK; if (Test-Path -LiteralPath $WORK) { Write-PostureLog "warning: the work directory could not be removed: $WORK" } }
    if ($null -ne $PREV_PRIORITY) { try { (Get-Process -Id $PID).PriorityClass = $PREV_PRIORITY } catch { $null = $_ } }
}
