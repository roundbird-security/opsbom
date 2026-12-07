# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-21: SSL policy of the control and data channels of each FTP site (IIS configuration)
function c_W_21 {
    $st = FtpState
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'IIS configuration is not readable; run as administrator'; return }
    if (-not $st.InUse) { res 'NA' $st.Why; return }
    $bad = 0
    foreach ($s in $st.Sites) {
        $c = FtpSetting $st.X $s 'ftpServer/security/ssl/@controlChannelPolicy' 'SslRequire'
        $d = FtpSetting $st.X $s 'ftpServer/security/ssl/@dataChannelPolicy' 'SslRequire'
        ev "FTP site $($s.name): control channel $c, data channel $d"
        if ($c -notmatch '^SslRequire' -or $d -ne 'SslRequire') { $bad++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad FTP site(s) allow unencrypted connections"; return }
    res 'PASS' 'Every FTP site requires SSL (FTPS) on the control and data channels'
}
