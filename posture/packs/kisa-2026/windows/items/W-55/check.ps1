# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-55: AddPrinterDrivers under LanMan Print Services\Servers
function c_W_55 {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' 'AddPrinterDrivers'
    ev "AddPrinterDrivers: $(if ($null -eq $v) { 'not set' } else { $v })"
    if ((AsInt $v 0) -eq 1) { res 'PASS' 'Users cannot install printer drivers' } else { res 'FAIL' 'Users may install printer drivers' }
}
