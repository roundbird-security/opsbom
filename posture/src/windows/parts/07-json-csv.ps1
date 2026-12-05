# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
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

