# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-53: AllocateDASD under Winlogon, and the OS product type when it is not set
function c_W_53 {
    $v = RegGet 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AllocateDASD'
    ev "AllocateDASD: $(if ($null -eq $v) { 'not set' } else { $v }) (0 = Administrators, 1 = Administrators and Power Users, 2 = Administrators and Interactive Users)"
    if ($null -eq $v -and $FACTS.ProductType -in 2, 3) { res 'PASS' '"Format and eject removable media" is not set; the Windows Server default is Administrators'; return }
    if ($null -eq $v) { res 'FAIL' '"Format and eject removable media" is not set to Administrators'; return }
    if ([string]$v -eq '0') { res 'PASS' 'Only Administrators may format and eject removable media'; return }
    res 'FAIL' 'Users other than Administrators may format and eject removable media'
}
