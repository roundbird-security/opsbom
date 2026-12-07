# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-03: SecurityLevel under Setup\RecoveryConsole
function c_PC_03 {
    $v = RegGet 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Setup\RecoveryConsole' 'SecurityLevel'
    ev "RecoveryConsole SecurityLevel: $(if ($null -eq $v) { 'not set (0, disabled)' } else { $v })"
    if ((AsInt $v 0) -eq 0) { res 'PASS' 'Automatic administrative logon to the recovery console is not allowed' } else { res 'FAIL' 'Automatic administrative logon to the recovery console is allowed' }
}
