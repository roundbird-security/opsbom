# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-10: DontDisplayLastUserName under Policies\System
function c_W_10 {
    $v = PolGet '' 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DontDisplayLastUserName'
    ev "DontDisplayLastUserName: $(if ($null -eq $v.Value) { 'not set' } else { $v.Value })"
    if ((AsInt $v.Value 0) -eq 1) { res 'PASS' 'The last user name is not displayed' } else { res 'FAIL' 'The last signed-in user name is displayed' }
}
