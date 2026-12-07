# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-19: W3SVC service state and the IIS sites with their bindings
function c_W_19 {
    ev (SvcText 'W3SVC')
    if (-not (SvcRunning 'W3SVC')) { res 'NA' 'IIS (World Wide Web Publishing Service) is not running'; return }
    $x = IisConfig
    if ($x -isnot [string] -and $null -ne $x) { foreach ($s in @($x.SelectNodes('/configuration/system.applicationHost/sites/site'))) { ev "site: $($s.name) bindings: $((@($s.SelectNodes('bindings/binding')) | ForEach-Object { $_.protocol + ' ' + $_.bindingInformation }) -join ', ')" } }
    res 'MANUAL' 'IIS is running; confirm the web service is needed on this server'
}
