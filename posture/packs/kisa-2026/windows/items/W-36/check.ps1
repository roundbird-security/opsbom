# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-36: MaxIdleTime of Remote Desktop (policy key, else RDP-Tcp when fInheritMaxIdleTime is 0)
function c_W_36 {
    if (-not (RdpEnabled)) { res 'NA' 'Remote Desktop is not enabled'; return }
    $pol = RegGet 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'MaxIdleTime'
    $ws = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    $loc = RegGet $ws 'MaxIdleTime'; $inh = RegGet $ws 'fInheritMaxIdleTime'
    ev "MaxIdleTime policy: $(if ($null -eq $pol) { 'not set' } else { "$pol ms" }); RDP-Tcp: $loc ms (fInheritMaxIdleTime=$inh)"
    $ms = $null
    if ($null -ne $pol) { $ms = AsInt $pol 0 } elseif ((AsInt $inh 1) -eq 0) { $ms = AsInt $loc 0 }
    if ($null -ne $ms -and $ms -gt 0 -and $ms -le 1800000) { res 'PASS' "Idle Remote Desktop sessions end after $([int]($ms / 60000)) minutes"; return }
    res 'FAIL' 'No idle session limit of 30 minutes or less for Remote Desktop'
}
