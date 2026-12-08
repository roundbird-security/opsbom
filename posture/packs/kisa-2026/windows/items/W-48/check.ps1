# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-48: ShutdownWithoutLogon under Policies\System
function c_W_48 {
    $v = PolGet '' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ShutdownWithoutLogon'
    ev "ShutdownWithoutLogon: $(if ($null -eq $v.Value) { 'not set' } else { $v.Value })"
    if ($null -eq $v.Value) { res 'MANUAL' 'The shutdown without logon setting is not set'; return }
    if ((AsInt $v.Value 1) -eq 0) { res 'PASS' 'Shutdown without logon is not allowed' } else { res 'FAIL' 'Shutdown without logon is allowed' }
}
