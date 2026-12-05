# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# opsbom posture check (Windows): read-only Windows configuration check, written with reference to
# the KISA guide. Not issued, reviewed or endorsed by KISA or any authority; a result is not a
# determination under any law, regulation or evaluation scheme.
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File posture_check.ps1 [options]
#   (run from an elevated prompt for complete results)
#   -OutputDir DIR, -o DIR  output directory, must not exist (default .\posture-<host>-<UTC time>)
#   -AssetId ID        record this key instead of the hostname ([A-Za-z0-9._-], up to 64)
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
# Items come from packs built into this file (-ListPacks; tools/build_posture.py). The official build has:
#   W-01..W-64    pack kisa-2026: automated checks written with reference to the Windows server
#                 section of the KISA critical information infrastructure technical vulnerability
#                 analysis and evaluation guide, 2026 edition (item codes, titles and grades follow the guide)
#   PC-01..PC-18  pack kisa-2026, the same for the PC section (Windows 10 and Windows 11)
#
# Notice: automated checks written with reference to the KISA guide. Not issued, reviewed or
# endorsed by KISA or any authority. A result is the outcome of an automated check, not a
# determination under any law, regulation or evaluation scheme.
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

$POSTURE_CHECK_VERSION = '1.0.0'
$SCHEMA_ID = 'opsbom-posture/1'
$BASELINE_IDS = @{ server = 'OPSBOM-KISA-REF-WIN-2026'; pc = 'OPSBOM-KISA-REF-PC-2026' }
$NOTICE_EN = "Automated checks written with reference to the KISA guide.`nNot issued or endorsed by KISA. A result is the outcome of an automated check, not a determination under any law, regulation or evaluation scheme."
# the same notice in Korean for summary.txt, kept as escapes so that this file stays ASCII
$NOTICE_KO = [regex]::Unescape('KISA \uC0C1\uC138\uAC00\uC774\uB4DC\uB97C \uCC38\uACE0\uD55C \uC790\uB3D9 \uC810\uAC80 \uC2A4\uD06C\uB9BD\uD2B8')
# evidence lines kept per item; ev adds one "more lines omitted" line after them
$EV_MAX = 200

