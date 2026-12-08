# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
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
