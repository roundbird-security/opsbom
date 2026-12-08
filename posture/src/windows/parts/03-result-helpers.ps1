# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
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

