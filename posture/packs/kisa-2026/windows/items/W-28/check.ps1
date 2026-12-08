# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-28: MinEncryptionLevel and SecurityLayer of RDP-Tcp (policy key first)
function c_W_28 {
    if (-not (RdpEnabled)) { res 'NA' 'Remote Desktop is not enabled'; return }
    $v = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'MinEncryptionLevel'
    $sl = PolGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'SecurityLayer'
    ev "MinEncryptionLevel: $($v.Value)$(SrcNote $v.Source) (1 low, 2 client compatible, 3 high, 4 FIPS); SecurityLayer: $($sl.Value)"
    $n = AsInt $v.Value -1
    if ($n -ge 2) { res 'PASS' 'Remote Desktop encryption level is client compatible or higher'; return }
    if ($n -eq 1) { res 'FAIL' 'Remote Desktop encryption level is low'; return }
    res 'MANUAL' 'The Remote Desktop encryption level is not readable'
}
