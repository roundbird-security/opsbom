# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture tests: unit tests for posture_check.ps1 that need no Windows host (PowerShell 7 anywhere;
# tests/win/unit.sh runs them in the pinned PowerShell container): parse, encoding, the top level of the Windows pack
# fragments as the PowerShell parser reads them, options and exit codes (an unknown profile with control characters
# is printed escaped), selection counts against the catalog, profiles and the pack list (-Profile, -ListProfiles,
# -ListPacks), item flags and the baseline split, the item runspace variables, the result fields added after release
# 1.0.0 (tool.build, pack, refs, profiles), the baseline ids and the notice that the summary.txt statement of the
# official build writes (run here with a stub of Write-OutFile), address masking, JSON escaping, item
# logic with stubbed readers, and a static guard that every write is inside an output helper; also the encoding,
# fixture guard and secret hashing of the Windows test helpers.
# Usage: pwsh -NoProfile -File tests/win/unit.ps1 [-Analyzer]
#   -Analyzer  also run PSScriptAnalyzer on posture_check.ps1 (the module must be installed)
# Runs the checker as child processes (pwsh -File) only with options that end before a run, and loads its
# library part into this session. The only files written are a temporary directory with a symbolic link for
# the reparse point check (not removed afterwards).
# Prints one "ok" or "FAIL" line per check; exit 0 when every check passed, 1 otherwise.
param([switch]$Analyzer)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$check = Join-Path $root 'posture_check.ps1'
$script:fails = 0; $script:oks = 0
function Ok([string]$Name) { $script:oks++; Write-Output "  ok    $Name" }
function Bad([string]$Name, [string]$Why) { $script:fails++; Write-Output "  FAIL  $Name : $Why" }
# Run ARGS - run the checker in a new pwsh process; @{Code; Out} with stdout and stderr together
function Run([string[]]$ArgList) {
    $out = & pwsh -NoProfile -File $check @ArgList 2>&1
    return @{ Code = $LASTEXITCODE; Out = (@($out) -join "`n") }
}

# ---- parse and encoding
$tokens = $null; $errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($check, [ref]$tokens, [ref]$errs)
if ($errs.Count -eq 0) { Ok 'parses without errors' } else { Bad 'parse' ($errs | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ' }
$bytes = [System.IO.File]::ReadAllBytes($check)
if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { Bad 'no BOM' 'UTF-8 BOM present' } else { Ok 'no BOM' }
$nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count
if ($nonAscii -eq 0) { Ok 'ASCII only' } else { Bad 'ASCII only' "$nonAscii non-ASCII bytes" }
if (@($bytes | Where-Object { $_ -eq 13 }).Count -eq 0) { Ok 'LF line endings' } else { Bad 'LF line endings' 'CR found' }
# the top level of every Windows fragment of the packs of this repository, read by the parser of PowerShell, holds
# only function definitions and assignments of a variable whose value runs no command, method or subexpression: a
# cross-check of the reader of tools/build_posture.py, which refuses anything else there
$L = 'System.Management.Automation.Language'
$frags = @(Get-ChildItem -Recurse -File -Filter '*.ps1' -Path (Join-Path $root 'packs'), (Join-Path $root 'tests/packs') -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '[\\/]windows[\\/](lib|items)[\\/]' })
$topBad = @()
foreach ($f in $frags) {
    $ft = $null; $fe = $null
    $fa = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$ft, [ref]$fe)
    $where = $f.FullName.Substring($root.Length + 1)
    if ($fe.Count -gt 0 -or $fa.ParamBlock -or $fa.BeginBlock -or $fa.ProcessBlock -or $fa.DynamicParamBlock) { $topBad += "${where}: parse error or script block"; continue }
    foreach ($st in @($fa.EndBlock.Statements)) {
        $ok = $st -is "$L.FunctionDefinitionAst"
        if ($st -is "$L.AssignmentStatementAst" -and $st.Left -is "$L.VariableExpressionAst") {
            $runs = @($st.Right.FindAll({ param($n) $n -is "$L.CommandAst" -or $n -is "$L.InvokeMemberExpressionAst" -or $n -is "$L.SubExpressionAst" -or
                        $n -is "$L.ScriptBlockExpressionAst" -or $n -is "$L.ConvertExpressionAst" -or
                        ($n -is "$L.ExpandableStringExpressionAst" -and $n.NestedExpressions.Count -gt 0) }, $true))
            $ok = $runs.Count -eq 0
        }
        if (-not $ok) { $topBad += "${where}:$($st.Extent.StartLineNumber)" }
    }
}
if ($frags.Count -gt 0 -and $topBad.Count -eq 0) { Ok "pack fragments: only functions and literal assignments at the top level ($($frags.Count) files)" } else { Bad 'pack fragments top level' "files=$($frags.Count) $($topBad -join '; ')" }

# ---- catalog counts from the TSV files
# TsvRows FILE - item rows of a catalog TSV (comment lines and the header skipped) with Id, Severity, Risk
function TsvRows([string]$Name) {
    Get-Content (Join-Path $root "catalog/$Name") | Where-Object { $_ -and -not $_.StartsWith('#') } | Select-Object -Skip 1 | ForEach-Object {
        $p = $_ -split "`t"; [pscustomobject]@{ Id = $p[0]; Severity = $p[1]; Risk = $p[5] } }
}
$w = @(TsvRows 'kisa-windows-2026.tsv'); $pc = @(TsvRows 'kisa-pc-2026.tsv')

# ---- options and exit codes
$r = Run @('-Version')
if ($r.Code -eq 0 -and $r.Out -match '^opsbom-posture 1\.2\.0') { Ok '-Version' } else { Bad '-Version' "$($r.Code) $($r.Out)" }
$r = Run @('-Help')
if ($r.Code -eq 0 -and $r.Out -match '-Severity LIST' -and $r.Out -notmatch 'end of help') { Ok '-Help' } else { Bad '-Help' "$($r.Code)" }
$r = Run @('-List', '-Baseline', 'server')
$lines = @($r.Out -split "`n" | Where-Object { $_ })
if ($r.Code -eq 0 -and $lines.Count -eq $w.Count -and ($lines[0] -split "`t").Count -eq 7) { Ok "-List server ($($w.Count) items, 7 columns)" } else { Bad '-List server' "$($r.Code) lines=$($lines.Count)" }
$r = Run @('-List', '-Baseline', 'pc')
$lines = @($r.Out -split "`n" | Where-Object { $_ })
if ($r.Code -eq 0 -and $lines.Count -eq $pc.Count -and $lines[0].StartsWith("PC-01`t")) { Ok "-List pc ($($pc.Count) items)" } else { Bad '-List pc' "$($r.Code) lines=$($lines.Count)" }
$want = @($w | Where-Object { $_.Severity -eq 'H' -and $_.Risk -eq 'L' }).Count
$r = Run @('-List', '-Baseline', 'server', '-Severity', 'H', '-Risk', 'low')
$got = @($r.Out -split "`n" | Where-Object { $_ }).Count
if ($r.Code -eq 0 -and $got -eq $want -and $want -gt 0) { Ok "-Severity H -Risk low selects $want items" } else { Bad 'selection H/low' "got $got want $want" }
$want = @($w | Where-Object { $_.Risk -in @('L', 'M') }).Count
$r = Run @('-List', '-Baseline', 'server', '-Risk', 'L,medium')
$got = @($r.Out -split "`n" | Where-Object { $_ }).Count
if ($got -eq $want) { Ok "-Risk L,medium selects $want items" } else { Bad 'selection L,medium' "got $got want $want" }
# profiles: -Profile narrows within -Baseline and combines with -Severity; the lists print one line per profile and pack
$r = Run @('-List', '-Baseline', 'server', '-Profile', 'kisa-2026-windows')
$got = @($r.Out -split "`n" | Where-Object { $_ }).Count
if ($r.Code -eq 0 -and $got -eq $w.Count) { Ok "-Profile kisa-2026-windows selects $got items" } else { Bad '-Profile kisa-2026-windows' "code $($r.Code) got $got want $($w.Count)" }
$r = Run @('-List', '-Baseline', 'pc', '-Profile', 'kisa-2026-windows')
if ($r.Code -eq 0 -and -not $r.Out.Trim()) { Ok '-Profile of the other baseline selects nothing' } else { Bad '-Profile other baseline' "code $($r.Code): $($r.Out)" }
$want = @($pc | Where-Object { $_.Severity -eq 'H' }).Count
$r = Run @('-List', '-Baseline', 'pc', '-Profile', 'kisa-2026-windows,kisa-2026-pc', '-Severity', 'H')
$got = @($r.Out -split "`n" | Where-Object { $_ }).Count
if ($r.Code -eq 0 -and $got -eq $want -and $want -gt 0) { Ok "-Profile AND -Severity H selects $want items" } else { Bad '-Profile AND -Severity' "got $got want $want" }
$r = Run @('-ListProfiles')
if ($r.Code -eq 0 -and $r.Out.Trim() -eq "kisa-2026-pc`tkisa-2026`t18`nkisa-2026-windows`tkisa-2026`t64") { Ok '-ListProfiles' } else { Bad '-ListProfiles' "code $($r.Code): $($r.Out)" }
$r = Run @('-ListPacks')
if ($r.Code -eq 0 -and $r.Out.Trim() -match "^kisa-2026`t1\.0\.0`tbaseline`tAGPL-3\.0-only`t82`t[0-9a-f]{64}$") { Ok '-ListPacks' } else { Bad '-ListPacks' "code $($r.Code): $($r.Out)" }
$r = Run @('-List', '-Baseline', 'server', '-Only', 'W-01,W-18', '-Skip', 'W-18')
if ($r.Code -eq 0 -and $r.Out.Trim() -match "^W-01`t") { Ok '-Only minus -Skip' } else { Bad '-Only/-Skip' $r.Out }
foreach ($case in @(
        @('unknown option', @('-Bogus')), @('bad severity', @('-List', '-Baseline', 'server', '-Severity', 'X')),
        @('bad risk', @('-List', '-Baseline', 'server', '-Risk', 'urgent')), @('missing value', @('-List', '-Baseline', 'server', '-Severity')),
        @('short timeout', @('-Baseline', 'server', '-Timeout', '3')), @('bad asset id', @('-Baseline', 'server', '-AssetId', 'a b')),
        @('long timeout', @('-Baseline', 'server', '-Timeout', '86401')), @('huge timeout', @('-Baseline', 'server', '-Timeout', '99999999999')),
        @('bad baseline', @('-Baseline', 'desktop')), @('id of the other baseline', @('-List', '-Baseline', 'server', '-Only', 'PC-01')),
        @('unknown id', @('-List', '-Baseline', 'pc', '-Only', 'PC-99')),
        @('unknown profile', @('-List', '-Baseline', 'server', '-Profile', 'kisa-2026-windows,nope')),
        @('profile of the other platform', @('-List', '-Baseline', 'server', '-Profile', 'kisa-2026-unix')),
        @('profile id in upper case', @('-List', '-Baseline', 'server', '-Profile', 'KISA-2026-WINDOWS')),
        @('white space inside a profile list', @('-List', '-Baseline', 'server', '-Profile', 'kisa-2026-windows kisa-2026-pc')),
        @('empty profile list', @('-List', '-Baseline', 'server', '-Profile', ',')),
        @('profile without a value', @('-List', '-Baseline', 'server', '-Profile')),
        @('profile selection empty', @('-Baseline', 'pc', '-Profile', 'kisa-2026-windows')),
        @('empty selection', @('-Baseline', 'server', '-Only', 'W-26', '-Skip', 'W-26')),
        @('positional argument', @('somewhere')))) {
    $r = Run $case[1]
    if ($r.Code -eq 2 -and $r.Out -match '^\[-\]') { Ok "exit 2: $($case[0])" } else { Bad "exit 2: $($case[0])" "code $($r.Code): $($r.Out)" }
}
$r = Run @('-List', '-Baseline', 'server', '-Profile', "a$([char]27)[31mb$([char]0x9b)")
if ($r.Code -eq 2 -and $r.Out -ceq '[-] unknown profile: a\x1b[31mb\x9b (see -ListProfiles)') { Ok '-Profile: control characters of an unknown profile are printed as \xHH' } else { Bad '-Profile control characters' "code $($r.Code): $($r.Out -replace '[\x00-\x1f\x7f-\x9f]', '?')" }
$r = Run @('-List', '-Baseline', 'server', '-Only', 'W-01', '-Timeout', '86400')
if ($r.Code -eq 0 -and $r.Out.Trim() -match "^W-01`t") { Ok '-Timeout 86400 accepted' } else { Bad '-Timeout 86400' "code $($r.Code): $($r.Out)" }

# ---- library functions
# load the functions without running: the part of the checker before its main section (the marker line below
# must stay in posture_check.ps1)
$srcText = [System.IO.File]::ReadAllText($check)
$cut = $srcText.IndexOf("`n# ================================================================ main")
if ($cut -lt 0) { throw 'main section marker not found in posture_check.ps1' }
. ([scriptblock]::Create($srcText.Substring(0, $cut)))
if ($srcText -match 'POSTURE_PS_|PA_TEST_') { Bad 'no test hooks in the checker' 'a test environment variable is read' } else { Ok 'no test hooks in the checker' }
$KEEP_ADDR = $false
$cases = @(
    @('pkg=shadow-utils-4.1.5.1-24.amzn2', 'pkg=shadow-utils-4.1.5.1-24.amzn2'),
    @('build 10.0.20348.2700', 'build 10.0.20348.2700'),
    @('time 12:30:45', 'time 12:30:45'),
    @('\\10.20.30.40\share', '\\<ipv4>\share'),
    @('mynetworks = 127.0.0.0/8 192.168.1.0/24, 10.0.0.1', 'mynetworks = <ipv4> <ipv4>, <ipv4>'),
    @('NTP servers: 1.2.3.4,0x9 time.windows.com', 'NTP servers: <ipv4>,0x9 time.windows.com'),
    @('sshd : 192.0.2.129, 198.51.100.180', 'sshd : <ipv4>, <ipv4>'),
    @('server 203.0.113.7.', 'server <ipv4>.'),
    @('range 192.0.2.1-192.0.2.254 ok', 'range <ipv4>-<ipv4> ok'),
    @('names net_198.51.100.66 host-203.0.113.47', 'names net_<ipv4> host-<ipv4>'),
    @('relay @192.0.2.5-relay', 'relay @<ipv4>-relay'),
    @('nat64 64:ff9b:1:2:3:4:192.0.2.33', 'nat64 <ipv6>'),
    @('zone 2.0.192.in-addr.arpa and 113.0.203.IN-ADDR.ARPA', 'zone <ipv4>.in-addr.arpa and <ipv4>.in-addr.arpa'),
    @('version 1.2.3.4.5 and libfoo-4.1.5.1-24', 'version 1.2.3.4.5 and libfoo-4.1.5.1-24'),
    @('addr fe80::1 and 2001:db8::5', 'addr <ipv6> and <ipv6>'),
    @('full 2001:0db8:0000:0000:0000:ff00:0042:8329', 'full <ipv6>'))
$mfail = 0
foreach ($c in $cases) { $g = Mask $c[0]; if ($g -ne $c[1]) { $mfail++; Bad 'mask' "[$($c[0])] -> [$g], want [$($c[1])]" } }
if ($mfail -eq 0) { Ok "mask ($($cases.Count) cases)" }
$KEEP_ADDR = $true
if ((Mask '1.2.3.4') -eq '1.2.3.4') { Ok 'KeepAddresses keeps addresses' } else { Bad 'KeepAddresses' 'still masked' }
$KEEP_ADDR = $false
$j = J ("a`"b\c`n`t" + [char]0xD55C + [char]1)
if ($j -eq '"a\"b\\c\n\t\ud55c\u0001"') { Ok 'JSON escaping (ASCII output)' } else { Bad 'JSON escaping' $j }
if ((NormList 'severity' 'h,Medium') -eq ',H,M,' -and $null -eq (NormList 'risk' 'x') -and $null -eq (NormList 'risk' 'L,')) { Ok 'NormList' } else { Bad 'NormList' 'unexpected' }
$rows = @(Get-CatalogRows)
if ($rows.Count -eq ($w.Count + $pc.Count)) { Ok "catalog block has $($rows.Count) rows" } else { Bad 'catalog block' "$($rows.Count)" }
$missing = @($rows | Where-Object { -not (Get-Command ('c_' + $_.Id.Replace('-', '_')) -CommandType Function -ErrorAction SilentlyContinue) })
if ($missing.Count -eq 0) { Ok 'every catalog item has a check function' } else { Bad 'check functions' (($missing | ForEach-Object Id) -join ',') }
# item data defined at script level must be passed to the item runspace (a missing one is $null there,
# so a regex built from it matches everything)
$srcLines = Get-Content -LiteralPath $check
$from = [array]::FindIndex($srcLines, [Predicate[string]] { param($l) $l -like '$LIFECYCLE =*' })
$to = [array]::FindIndex($srcLines, [Predicate[string]] { param($l) $l -like '*-- item runner*' })
$dataVars = @($srcLines[$from..$to] | Where-Object { $_ -match '^\$([A-Z][A-Z0-9_]+) ?=' } | ForEach-Object { $Matches[1] } | Select-Object -Unique)
$rsList = (@($srcLines | Where-Object { $_ -match "'FACTS', 'KEEP_ADDR'" }) + @($PACK_VARIABLES | ForEach-Object { "'$_'" })) -join ' '
$notPassed = @($dataVars | Where-Object { $rsList -notmatch "'$_'" })
if ($from -ge 0 -and $to -gt $from -and $dataVars.Count -gt 0 -and $notPassed.Count -eq 0) { Ok "item data variables passed to the item runspace ($($dataVars.Count))" } else { Bad 'item runspace variables' "not passed: $($notPassed -join ',') (from=$from to=$to)" }
# the generated PACK_VARIABLES list reaches a real item runspace with its values
$FACTS = @{}; $FULL = $false; $MASK_HOST_RE = ''
$irs = New-ItemRunspace
$ips = [powershell]::Create(); $ips.Runspace = $irs
[void]$ips.AddScript('@($UNNEEDED_SERVICES).Count, $MESSENGERS.Length, @($AUDIT_REQUIRED).Count, $EV_MAX')
$iv = @($ips.Invoke()); $ips.Dispose(); $irs.Dispose()
if (($PACK_VARIABLES -join ',') -eq 'UNNEEDED_SERVICES,CONDITIONAL_SERVICES,AUDIT_REQUIRED,MESSENGERS,MESSENGER_PUBLISHERS' -and
    $iv.Count -eq 4 -and $iv[0] -eq @($UNNEEDED_SERVICES).Count -and $iv[0] -gt 0 -and $iv[1] -eq $MESSENGERS.Length -and $iv[2] -eq 6 -and $iv[3] -eq $EV_MAX) {
    Ok 'PACK_VARIABLES of the packs are set in the item runspace'
} else { Bad 'PACK_VARIABLES in the item runspace' "list=$($PACK_VARIABLES -join ',') values=$($iv -join ',')" }

# -Profile: the list is split at commas, each id trimmed, and a repeated id is recorded once (the parsing block of the
# main section runs here on its own, with the catalog of the checker)
$pfrom = $srcText.IndexOf('# -Profile: known profile ids only'); $pto = $srcText.IndexOf("`n`$SEV_SEL = ''", $pfrom)
$pdup = & { $PROFILE_ARG = ' kisa-2026-windows, kisa-2026-windows ,kisa-2026-pc'; . ([scriptblock]::Create($srcText.Substring($pfrom, $pto - $pfrom))); "$PROFILE_LIST|$(@($profileSet).Count)" }
if ($pfrom -ge 0 -and $pto -gt $pfrom -and $pdup -eq "kisa-2026-windows,kisa-2026-pc|$($w.Count + $pc.Count)") { Ok '-Profile: repeated ids recorded once, ids trimmed' } else { Bad '-Profile repeats' "[$pdup] (from=$pfrom to=$pto)" }

# baseline ids and notice of the official build (from src/windows/identity.tsv): the values of version 1.0.0
$noticeKo = [regex]::Unescape('KISA \uC0C1\uC138\uAC00\uC774\uB4DC\uB97C \uCC38\uACE0\uD55C \uC790\uB3D9 \uC810\uAC80 \uC2A4\uD06C\uB9BD\uD2B8')
# the statement of the checker that writes summary.txt (found in its syntax tree) runs here with an empty summary and
# Write-OutFile replaced by a function that returns the text
$sumCmd = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-OutFile' -and
            $n.Extent.Text -match "'summary\.txt'" }, $true))
$tail = if ($sumCmd.Count -eq 1) {
    & {
        function Write-OutFile([string]$Path, [string]$Text) { if ($Path -eq (Join-Path 'out' 'summary.txt')) { $Text } }
        $OUT_DIR = 'out'; $sm = New-Object System.Text.StringBuilder
        . ([scriptblock]::Create($sumCmd[0].Extent.Text))
    }
}
if ($sumCmd.Count -eq 1 -and $BASELINE_IDS['server'] -ceq 'OPSBOM-KISA-REF-WIN-2026' -and $BASELINE_IDS['pc'] -ceq 'OPSBOM-KISA-REF-PC-2026' -and
    $tail -ceq "`nAutomated checks written with reference to the KISA guide.`nNot issued or endorsed by KISA. A result is the outcome of an automated check, not a determination under any law, regulation or evaluation scheme.`n($noticeKo)`n") {
    Ok 'official build: baseline ids and the notice that the summary.txt statement of the checker writes are those of version 1.0.0'
} else { Bad 'official baseline ids and notice' "statements=$($sumCmd.Count) server=$($BASELINE_IDS['server']) pc=$($BASELINE_IDS['pc']) tail=[$tail]" }

# ---- packs, flags and the result fields added after version 1.0.0
$fsScan = @($rows | Where-Object { Test-Flag $_ 'fs-scan' } | ForEach-Object Id) -join ','
$pcOnly = @($rows | Where-Object { Test-Flag $_ 'win-pc' }).Count; $srvOnly = @($rows | Where-Object { Test-Flag $_ 'win-server' }).Count
if ($fsScan -eq 'W-22,W-43,W-58' -and $pcOnly -eq $pc.Count -and $srvOnly -eq $w.Count -and @($rows | Where-Object { $_.Pack -ne 'kisa-2026' }).Count -eq 0) { Ok 'flags: fs-scan on W-22 W-43 W-58, win-pc and win-server split the baselines; every row in pack kisa-2026' } else { Bad 'flags' "fs-scan=$fsScan win-pc=$pcOnly win-server=$srvOnly" }
if ($srcText -match "if \(Test-Flag \`$row 'fs-scan'\) \{ \`$t = \`$TIMEOUT_S \* 5 \}" -and $srcText -notmatch "-in @\('W-22'") { Ok 'the 5x time limit follows the fs-scan flag' } else { Bad 'fs-scan time limit' 'not driven by the flag' }
$bj = BuildJson | ConvertFrom-Json
if ($bj.official -eq $true -and @($bj.packs).Count -eq 1 -and $bj.packs[0].id -eq 'kisa-2026' -and $bj.packs[0].kind -eq 'baseline' -and $bj.packs[0].sha256 -match '^[0-9a-f]{64}$') { Ok 'tool.build: official, pack kisa-2026 with its digest' } else { Bad 'tool.build' (BuildJson) }
$row1 = $rows | Where-Object { $_.Id -eq 'W-01' }
$x1 = ItemExtraJson $row1
$prevMappings = $MAPPINGS; $MAPPINGS = "W-02|nist|AC-2`nW-01|example|EX-1,EX-2(1)`nW-01|zeta|Z-9"
$x2 = ItemExtraJson $row1
$MAPPINGS = $prevMappings
$p0 = ProfilesJson ''; $p2 = ProfilesJson 'kisa-2026-windows,kisa-2026-pc'
if ($x1 -eq ', "pack": "kisa-2026"' -and $x2 -eq ', "pack": "kisa-2026", "refs": {"example": ["EX-1", "EX-2(1)"], "zeta": ["Z-9"]}' -and $p0 -eq '' -and $p2 -eq '"kisa-2026-windows", "kisa-2026-pc"') { Ok 'result fields: pack, refs only with a mapping, profiles' } else { Bad 'result fields' "[$x1] [$x2] [$p0] [$p2]" }
$prevCatalog = $CATALOG; $CATALOG = 'TST-2026-0001|L|ext|0|FILE-SYSCONF|L|tst-example|fs-scan|Test item'
$one = @(Get-CatalogRows); $CATALOG = $prevCatalog
if ($one.Count -eq 1 -and $one[0].Id -eq 'TST-2026-0001' -and $one[0].Pack -eq 'tst-example' -and $one[0].Title -eq 'Test item' -and (Test-Flag $one[0] 'fs-scan') -and (Get-Command 'c_TST_2026_0001' -ErrorAction SilentlyContinue) -eq $null) { Ok 'a catalog of one row (an id of the general form) is read as one item' } else { Bad 'one-row catalog' "count=$($one.Count) id=$($one[0].Id)" }
$jsonOut = $srcText.Substring($srcText.IndexOf('# ---------------------------------------------------------------- output'))
if ($jsonOut -match '"version`": `"\$POSTURE_CHECK_VERSION`", `"build`": \$\(BuildJson\)' -and $jsonOut -match '"evidence": \[\{10\}\]\{11\}\}\}' -and $jsonOut -match '"profiles`": \[\$\(ProfilesJson \$PROFILE_LIST\)\]`n\}') { Ok 'results.json carries tool.build, pack and refs, profiles after the 1.0.0 fields' } else { Bad 'results.json added fields' 'not found in the output section' }

# user rights: an absent right is "held by nobody" only when the export had the [Privilege Rights] section
$FACTS = @{ SecPolOk = $true; Elevated = $true; DomainJoined = $false; SecPol = @{}; SecPolRights = $false }
foreach ($fn in @('c_W_11', 'c_W_49')) {
    $FACTS.SecPolRights = $false; $FACTS.SecPol = @{}; Reset-Result; $msg = ''
    try { & $fn } catch { $msg = $_.Exception.Message }
    $noSection = ($msg -like 'posture-manual: *' -and -not $global:R.Status)
    $FACTS.SecPolRights = $true; Reset-Result; $msg2 = ''
    try { & $fn } catch { $msg2 = $_.Exception.Message }
    $empty = (-not $msg2 -and $global:R.Status -eq 'PASS')
    $FACTS.SecPol = @{ 'Privilege Rights|SeInteractiveLogonRight' = '*S-1-5-32-544,*S-1-5-32-545'; 'Privilege Rights|SeRemoteShutdownPrivilege' = '*S-1-5-32-544,*S-1-5-32-545' }; Reset-Result
    try { & $fn } catch { $null = $_ }
    $held = ($global:R.Status -eq 'FAIL')
    if ($noSection -and $empty -and $held) { Ok "$fn`: section missing is MANUAL, right absent is PASS, extra holder is FAIL" } else { Bad $fn "noSection=$noSection ($msg) empty=$empty ($msg2 $($global:R.Status)) held=$held" }
}
# without an elevated token ($FACTS.Elevated is the Administrator role of the current token): the summaries and the
# evidence name an elevated run, not membership of Administrators (an administrator without elevation is not enough)
$elev = & {
    $FACTS = @{ Elevated = $false; SecPolOk = $false; SecPolError = '' }
    function Get-CimInstance { @() }
    Reset-Result; $null = NeedElevated; $a = $global:R.Summary
    Reset-Result; $null = NeedSecPol; $b = $global:R.Summary
    Reset-Result; c_W_37; @{ A = $a; B = $b; W = $global:R }
}
if ($elev.A -eq 'Needs an elevated run; run from an elevated prompt' -and $elev.B -eq 'Reading the security policy needs an elevated run' -and
    $elev.W.Status -eq 'MANUAL' -and $elev.W.Summary -like '*from an elevated prompt*' -and (@($elev.W.Evidence) -join ' ') -like '*visible only to an elevated run*') {
    Ok 'not elevated: NeedElevated, NeedSecPol and W-37 name an elevated run'
} else { Bad 'not elevated wording' "[$($elev.A)] [$($elev.B)] [$($elev.W.Status) $($elev.W.Summary) | $(@($elev.W.Evidence) -join ' | ')]" }
# W-42: a registry MaxSize of 2 GB or more reads back as a negative DWORD
# (here and below, functions defined inside & { } replace the checker's readers for that block only)
$w42 = & {
    function PolGet([string]$PolPath, [string]$Path, [string]$Name) { @{ Value = $null; Source = 'not set' } }
    function RegGet([string]$Path, [string]$Name) { if ($Name -eq 'MaxSize') { -2147483648 } else { $null } }
    Reset-Result; c_W_42; $global:R
}
if ($w42.Status -eq 'PASS' -and (@($w42.Evidence) -join ' ') -match 'maximum size 2097152 KB') { Ok 'W-42 negative MaxSize read as 2 GB' } else { Bad 'W-42 negative MaxSize' "$($w42.Status) $(@($w42.Evidence) -join ' | ')" }
# host name masking does not depend on the culture (Turkish dotless i)
$prevCulture = [System.Threading.Thread]::CurrentThread.CurrentCulture
$MASK_HOST_RE = 'DIGI01'
[System.Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('tr-TR')
$g = Mask 'user digi01\admin on DIGI01'
[System.Threading.Thread]::CurrentThread.CurrentCulture = $prevCulture
$MASK_HOST_RE = ''
if ($g -eq 'user <host>\admin on <host>') { Ok 'host name masked under tr-TR' } else { Bad 'host name mask tr-TR' $g }
# a cut inside a surrogate pair leaves no lone surrogate; J writes pairs as pairs and a lone surrogate as U+FFFD
$emoji = [char]::ConvertFromUtf32(0x1F600)
$cutLine = Format-Line (('a' * 299) + $emoji + 'b') 300
$jl = J ('x' + [char]0xD83D + 'y'); $jp = J $emoji
if ($cutLine.Length -eq 299 -and -not [char]::IsSurrogate($cutLine[$cutLine.Length - 1]) -and $jl -eq '"x\ufffdy"' -and $jp -eq '"\ud83d\ude00"') { Ok 'surrogates: cut drops a lone half, J keeps pairs and replaces lone halves' } else { Bad 'surrogates' "len=$($cutLine.Length) J lone=$jl pair=$jp" }
# date strings and date comparisons do not depend on the culture
$culturedDates = @([regex]::Matches($srcText, "ToString\('[^']*(yyyy|HH)[^']*'\)") | ForEach-Object { $_.Value })
if ($culturedDates.Count -eq 0 -and $srcText -notmatch "-lt \(Get-Date\)[^\r\n]*ToString\(") { Ok 'dates formatted with the invariant culture and compared as dates' } else { Bad 'culture dates' ($culturedDates -join ', ') }
# access denied on a registry value stops the item as MANUAL instead of falling back to the OS default (W-07)
$w07 = & {
    function Get-ItemProperty { throw [System.UnauthorizedAccessException]::new('Requested registry access is not allowed.') }
    Reset-Result; $m = ''; try { c_W_07 } catch { $m = $_.Exception.Message }; @{ Status = $global:R.Status; Msg = $m }
}
if (-not $w07.Status -and $w07.Msg -like 'posture-manual: *') { Ok 'registry access denied is MANUAL (W-07)' } else { Bad 'registry access denied' "$($w07.Status) [$($w07.Msg)]" }
$w07 = & {
    function Get-ItemProperty { throw [System.Management.Automation.PSArgumentException]::new('Property EveryoneIncludesAnonymous does not exist') }
    Reset-Result; $m = ''; try { c_W_07 } catch { $m = $_.Exception.Message }; @{ Status = $global:R.Status; Msg = $m }
}
if ($w07.Status -eq 'PASS' -and -not $w07.Msg) { Ok 'registry value absent uses the OS default (W-07)' } else { Bad 'registry value absent' "$($w07.Status) [$($w07.Msg)]" }
# W-22: an FTP site whose home directory cannot be resolved is MANUAL
$w22 = & {
    function FtpState { @{ InUse = $true; Why = ''; Sites = @(@{ name = 'site1' }) } }
    function FtpRoot($site) { '' }
    Reset-Result; c_W_22; $global:R
}
if ($w22.Status -eq 'MANUAL') { Ok 'W-22 without a resolved FTP root is MANUAL' } else { Bad 'W-22 unresolved root' "$($w22.Status) $($w22.Summary)" }
# junctions and symbolic links in the output directory: not used as output, not deleted through
$tdir = Join-Path ([System.IO.Path]::GetTempPath()) ('posture-unit-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path (Join-Path $tdir 'target'), (Join-Path $tdir 'out')
Set-Content -LiteralPath (Join-Path $tdir 'target/keep.txt') -Value 'x'
$lnk = Join-Path $tdir 'out/.work'
$null = New-Item -ItemType SymbolicLink -Path $lnk -Target (Join-Path $tdir 'target')
$script:OUT_ROOT = Join-Path $tdir 'out'
$rp = (Test-Reparse $lnk) -and -not (Test-Reparse (Join-Path $tdir 'target')) -and -not (Test-Reparse (Join-Path $tdir 'missing'))
Remove-OutFile $lnk 2>$null
$kept = (Test-Path -LiteralPath (Join-Path $tdir 'target/keep.txt')) -and (Test-Path -LiteralPath $lnk)
$msg = ''; try { New-OutDir $lnk } catch { $msg = $_.Exception.Message }
if ($rp -and $kept -and $msg -match 'junction or symbolic link') { Ok 'reparse point: detected, not removed, refused as output directory' } else { Bad 'reparse point' "detect=$rp kept=$kept newdir=[$msg]" }
$script:OUT_ROOT = $null
# main: 32-bit host refused before any check; TEMP, TMP and priority restored in a finally block
$mainText = $srcText.Substring($cut)
$g32 = $mainText.IndexOf('[Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess')
if ($g32 -gt 0 -and $g32 -lt $mainText.IndexOf("if (`$BASELINE -eq 'auto')") -and $mainText -match 'Run this script from 64-bit PowerShell') { Ok '32-bit PowerShell on 64-bit Windows refused before the run' } else { Bad '32-bit guard' 'not found before the baseline detection' }
$restore = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] -and $_.Finally -and
        $_.Body.Extent.Text -match '\$env:TEMP = \$WORK' -and $_.Body.Extent.Text -match 'exit 0' -and $_.Finally.Extent.Text -match '\$env:TEMP = \$PREV_TEMP; \$env:TMP = \$PREV_TMP' -and $_.Finally.Extent.Text -match 'PriorityClass = \$PREV_PRIORITY' })
if ($restore.Count -eq 1) { Ok 'TEMP, TMP and priority restored in a finally block around the run' } else { Bad 'session restore' "try/finally blocks found: $($restore.Count)" }
if ($restore.Count -eq 1 -and $restore[0].Finally.Extent.Text -match 'Remove-OutFile \$WORK') { Ok 'work directory removed in the finally block' } else { Bad 'work directory cleanup' 'Remove-OutFile $WORK not in the finally block' }
# every result file write in the main section ends with exit code 3 when it fails
$unwrapped = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-OutFile' }, $true) | Where-Object {
        $p = $_.Parent; $ok = $false
        while ($p) { if ($p -is [System.Management.Automation.Language.TryStatementAst] -and ($p.CatchClauses | Where-Object { $_.Body.Extent.Text -match 'Stop-Posture .* 3' })) { $ok = $true; break }; $p = $p.Parent }
        -not $ok -and $_.Extent.StartOffset -gt $cut })
if ($unwrapped.Count -eq 0) { Ok 'result file writes stop with exit code 3 on failure' } else { Bad 'output error exit code' (($unwrapped | ForEach-Object { "line $($_.Extent.StartLineNumber)" }) -join ', ') }
# a failed secedit or auditpol export is not parsed
if ($srcText -match 'LASTEXITCODE -eq 0 -and \(Test-Path -LiteralPath \$cfg\)' -and $srcText -match 'LASTEXITCODE -eq 0 -and \(Test-Path -LiteralPath \$csv\)') { Ok 'secedit and auditpol exports used only with exit code 0' } else { Bad 'export exit codes' 'an export is parsed without checking the exit code' }

# ---- test helpers: encoding, fixture guard, state digest hashing
foreach ($f in @('fixtures/weak.ps1', 'fixtures/harden.ps1', 'state-digest.ps1')) {
    $p = Join-Path $PSScriptRoot $f
    $e = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$e)
    $b = [System.IO.File]::ReadAllBytes($p)
    $enc = ($b.Length -lt 3 -or -not ($b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF)) -and @($b | Where-Object { $_ -gt 127 -or $_ -eq 13 }).Count -eq 0
    if ($e.Count -eq 0 -and $enc) { Ok "$f parses, ASCII, LF, no BOM" } else { Bad $f "parse errors $($e.Count), encoding ok=$enc" }
}
$refusal = 'This fixture changes system settings and runs only in the opsbom test VM (marker C:\posture-setup.done not found).'
foreach ($fx in @('weak', 'harden')) {
    $out = & pwsh -NoProfile -File (Join-Path $PSScriptRoot "fixtures/$fx.ps1") 2>&1
    $code = $LASTEXITCODE; $txt = (@($out) -join "`n").Trim()
    if ($code -eq 3 -and $txt -eq $refusal) { Ok "fixture $fx refuses to run without the test VM marker (exit 3, no step run)" } else { Bad "fixture $fx guard" "code $code`: $txt" }
}
$hashFn = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'state-digest.ps1'), [ref]$null, [ref]$null).FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Hash' }, $false) | Select-Object -First 1
if ($hashFn) {
    . ([scriptblock]::Create($hashFn.Extent.Text))
    $h1 = Hash 'PLANTEDAUTOLOGONPW'; $h2 = Hash 'PLANTEDAUTOLOGONPX'
    if ($h1 -match '^sha256:[0-9A-F]{64}$' -and $h1 -ne $h2 -and $h1 -eq (Hash 'PLANTEDAUTOLOGONPW') -and $h1 -notmatch 'PLANTED') { Ok 'state digest hashes secret values (changes with the value, value not shown)' } else { Bad 'state digest hash' "$h1 / $h2" }
} else { Bad 'state digest hash' 'function Hash not found in state-digest.ps1' }

# ---- static write guard: every command or .NET call that can change the host is inside an output helper
$writers = @('Write-OutFile', 'Remove-OutFile', 'New-OutDir')
$badCmds = 'Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|Rename-ItemProperty|Remove-Item|New-Item|Set-Item|Copy-Item|Move-Item|Rename-Item|Clear-Item|Set-Content|Add-Content|Clear-Content|Out-File|Export-Csv|Export-Clixml|Tee-Object|Set-Acl|Set-Service|Stop-Service|Start-Service|Restart-Service|Suspend-Service|New-Service|Remove-Service|Invoke-CimMethod|Set-CimInstance|New-CimInstance|Remove-CimInstance|Invoke-WmiMethod|Set-WmiInstance|Register-ScheduledTask|Set-ScheduledTask|Unregister-ScheduledTask|Disable-ScheduledTask|Enable-ScheduledTask|Set-NetFirewallProfile|Set-NetFirewallRule|New-SmbShare|Set-SmbShare|Remove-SmbShare|Grant-SmbShareAccess|Revoke-SmbShareAccess|Set-LocalUser|Disable-LocalUser|Enable-LocalUser|Add-LocalGroupMember|Remove-LocalGroupMember|Set-MpPreference|Update-MpSignature|Start-Process|Stop-Process|Invoke-Expression|Restart-Computer|Stop-Computer|Set-ExecutionPolicy|Set-Location|Push-Location'
$badNative = '^(reg|reg\.exe|icacls|icacls\.exe|takeown|sc|sc\.exe|netsh|net|net\.exe|wmic|bcdedit|w32tm|wevtutil|cacls|attrib|del|rd|rmdir|copy|move|schtasks|powercfg|dism|fsutil)$'
$badMembers = 'WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|CreateDirectory|SetAccessControl|Delete|DeleteValue|DeleteSubKey|DeleteSubKeyTree|SetValue|CreateSubKey|MoveTo|CopyTo|Encrypt|Decrypt|SetAttributes|SetOwner|Kill'
# static calls on file and registry types: only these read-only methods outside the output helpers
$readOnlyStatic = 'Exists|ReadAllText|ReadAllBytes|ReadAllLines|GetFullPath|Combine|GetFileName|GetDirectoryName|GetExtension|GetHostName|GetDrives'
# Enclosing NODE - name of the function that contains NODE ('' at script level)
function Enclosing($node) { $p = $node.Parent; while ($p) { if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst]) { return $p.Name }; $p = $p.Parent }; return '' }
$viol = @()
foreach ($c in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
    $name = $c.GetCommandName()
    if (-not $name) { $name = $c.CommandElements[0].Extent.Text.Trim('"', "'") }
    $leaf = Split-Path -Leaf ($name -replace '^"\$env:SystemRoot\\System32\\', '')
    $fn = Enclosing $c
    if ($name -match "^($badCmds)$" -and $writers -notcontains $fn) { $viol += "line $($c.Extent.StartLineNumber): $name in $fn" }
    if ($leaf -match $badNative) { $viol += "line $($c.Extent.StartLineNumber): native $leaf" }
    if ($leaf -match '^secedit(\.exe)?$' -and $c.Extent.Text -notmatch '/export') { $viol += "line $($c.Extent.StartLineNumber): secedit without /export" }
    if ($leaf -match '^secedit(\.exe)?$' -and $c.Extent.Text -match '/(configure|import|generaterollback)') { $viol += "line $($c.Extent.StartLineNumber): secedit write" }
    if ($leaf -match '^auditpol(\.exe)?$' -and $c.Extent.Text -match '/(set|restore|clear|remove|resourceSACL)') { $viol += "line $($c.Extent.StartLineNumber): auditpol write" }
}
foreach ($m in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
    $mn = $m.Member.Extent.Text
    $fn = Enclosing $m
    if ($mn -match "^($badMembers)$" -and $writers -notcontains $fn) { $viol += "line $($m.Extent.StartLineNumber): .$mn() in $fn" }
    if ($m.Static -and $m.Expression.Extent.Text -match '^\[(System\.)?(IO\.|Microsoft\.Win32\.)' -and $mn -notmatch "^($readOnlyStatic)$" -and $writers -notcontains $fn) { $viol += "line $($m.Extent.StartLineNumber): $($m.Expression.Extent.Text)::$mn() in $fn" }
}
# property assignments: only the process priority and members of the in-memory objects named in the pattern
foreach ($a in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
    if ($a.Left.Extent.Text -match '\.PriorityClass$') { continue }
    if ($a.Left -is [System.Management.Automation.Language.MemberExpressionAst] -and $a.Left.Expression.Extent.Text -notmatch '^\$(global:R|f|p|st|res|out|r|F|FACTS|ps|script:i)\b') { $viol += "line $($a.Extent.StartLineNumber): property assignment $($a.Left.Extent.Text)" }
}
if ($viol.Count -eq 0) { Ok 'static write guard (writes only in output helpers)' } else { Bad 'static write guard' ($viol -join '; ') }

if ($Analyzer) {
    if (Get-Module -ListAvailable PSScriptAnalyzer) {
        # the excluded rules cover style and cmdlet conventions the checker does not follow on purpose: helper names
        # and positional calls mirror the Linux checker (res, ev), $global:R holds the item result, and the output
        # helpers are internal functions without -WhatIf
        $exclude = @('PSUseApprovedVerbs', 'PSUseSingularNouns', 'PSAvoidUsingPositionalParameters', 'PSUseShouldProcessForStateChangingFunctions', 'PSAvoidGlobalVars', 'PSUseDeclaredVarsMoreThanAssignments', 'PSReviewUnusedParameter')
        $res = @(Invoke-ScriptAnalyzer -Path $check -Severity Warning, Error -ExcludeRule $exclude)
        if ($res.Count -eq 0) { Ok "PSScriptAnalyzer (warnings and errors 0; excluded style rules: $($exclude -join ', '))" }
        else { Bad 'PSScriptAnalyzer' (($res | ForEach-Object { "$($_.Line): $($_.RuleName) $($_.Message)" }) -join ' | ') }
    } else { Bad 'PSScriptAnalyzer' 'module not available' }
}

Write-Output "unit: $script:oks passed, $script:fails failed"
exit ([int]($script:fails -gt 0))
