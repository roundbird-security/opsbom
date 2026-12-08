# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-18: fAllowToGetHelp and fAllowUnsolicited (policy key first, else Control\Remote Assistance)
function c_PC_18 {
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $get = PolGet $pol 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
    $uns = PolGet $pol 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowUnsolicited'
    ev "fAllowToGetHelp (solicited): $($get.Value)$(SrcNote $get.Source); fAllowUnsolicited (offer): $($uns.Value)$(SrcNote $uns.Source)"
    $f = @()
    if ((AsInt $get.Value 1) -ne 0) { $f += 'remote assistance requests are allowed' }
    if ((AsInt $uns.Value 0) -ne 0) { $f += 'offering remote assistance is allowed' }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    res 'PASS' 'Remote Assistance is disabled'
}

