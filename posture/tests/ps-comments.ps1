# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
#
# opsbom posture tests: prints, as one JSON array, the start offsets of the comments that the PowerShell tokenizer
# finds in each text of a table (tests/data/ps-comments.json), also the comments inside the subexpressions of
# expandable strings. tests/unit-posturectl.sh compares them with the offsets that the table records, against which
# the PowerShell reader of tools/build_posture.py is checked.
# Usage: pwsh -NoProfile -File tests/ps-comments.ps1 FILE
param([Parameter(Mandatory = $true)][string]$Path)
$ErrorActionPreference = 'Stop'

# CommentStarts TOKENS - start offsets of the comment tokens, descending into the tokens nested in expandable strings
function CommentStarts($Tokens) {
    foreach ($t in $Tokens) {
        if ($t.Kind -eq 'Comment') { $t.Extent.StartOffset }
        if ($t -is [System.Management.Automation.Language.StringExpandableToken] -and $t.NestedTokens) { CommentStarts $t.NestedTokens }
    }
}

$rows = Get-Content -Raw -LiteralPath $Path | ConvertFrom-Json
$out = foreach ($row in $rows) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($row.text, [ref]$tokens, [ref]$errors)
    , @(CommentStarts $tokens | Sort-Object)
}
[Console]::Out.WriteLine((ConvertTo-Json -InputObject @($out) -Compress -Depth 5))
