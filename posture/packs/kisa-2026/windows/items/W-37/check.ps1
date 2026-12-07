# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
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
