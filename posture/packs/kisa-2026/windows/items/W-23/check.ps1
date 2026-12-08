# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-23: SMB null session values, anonymous authentication of each FTP site, NFS and WDS (TFTP) services
function c_W_23 {
    $f = @()
    $lm = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $rn = RegGet $lm 'RestrictNullSessAccess'
    $ns = @(RegGet $lm 'NullSessionShares' | Where-Object { $_ })
    ev "SMB RestrictNullSessAccess: $(if ($null -eq $rn) { 'not set (default 1)' } else { $rn }); NullSessionShares: $($ns.Count)"
    if ((AsInt $rn 1) -ne 1) { $f += 'SMB null sessions are not restricted' }
    if ($ns.Count -gt 0) { $f += "$($ns.Count) share(s) open to null sessions" }
    $st = FtpState
    if ($st.Why -eq 'unreadable') { ev 'IIS configuration is not readable' }
    elseif ($st.InUse) {
        foreach ($s in $st.Sites) {
            $a = FtpSetting $st.X $s 'ftpServer/security/authentication/anonymousAuthentication/@enabled' 'false'
            ev "FTP site $($s.name): anonymous authentication $a"
            if ($a -eq 'true') { $f += "FTP site $($s.name) allows anonymous logon" }
        }
    } else { ev "FTP: $($st.Why)" }
    $other = @()
    foreach ($n in @('NfsService', 'WDSServer')) { if (SvcRunning $n) { $other += $n; ev "running: $n (NFS or TFTP sharing; anonymous access not checked)" } }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'FTP anonymous access settings are not readable; run as administrator'; return }
    if ($other.Count -gt 0) { res 'MANUAL' "No anonymous FTP or SMB access; confirm anonymous access for $($other -join ', ')"; return }
    res 'PASS' 'No anonymous access to FTP or SMB shares (no NFS or TFTP server running)'
}
