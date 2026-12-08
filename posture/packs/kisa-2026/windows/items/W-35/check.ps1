# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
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
