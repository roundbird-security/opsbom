# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# TimeSyncCheck (W-41) - W32Time Type and NtpServer (policy key first) and the W32Time service
function TimeSyncCheck {
    $p = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters'
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\W32time\Parameters'
    $type = PolGet $pol $p 'Type'; $srv = PolGet $pol $p 'NtpServer'
    ev "time source type: $($type.Value)$(SrcNote $type.Source); NTP servers: $(Mask ([string]$srv.Value))"
    ev (SvcText 'W32Time')
    $t = [string]$type.Value
    if ($t -eq 'NoSync') { res 'FAIL' 'Time synchronization is disabled (NoSync)'; return }
    if (-not (SvcRunning 'W32Time')) { res 'FAIL' 'The Windows Time service is not running'; return }
    if ($t -eq 'NT5DS' -or $t -eq 'AllSync') { res 'PASS' "Time is synchronized ($t)"; return }
    if ($t -eq 'NTP' -and [string]$srv.Value) { res 'PASS' 'Time is synchronized with NTP servers'; return }
    res 'MANUAL' 'The time source could not be determined'
}
