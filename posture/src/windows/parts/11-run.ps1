# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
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
    if (-not $FACTS.Elevated) { Write-PostureLog 'not elevated: items that need an elevated administrator are reported as MANUAL' }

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
