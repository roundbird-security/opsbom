# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-24: allowUnlisted of the FTP IP restrictions, global and per site (IIS configuration)
function c_W_24 {
    $st = FtpState
    if ($st.Why -eq 'unreadable') { res 'MANUAL' 'IIS configuration is not readable; run as administrator'; return }
    if (-not $st.InUse) { res 'NA' $st.Why; return }
    $glob = XAttr $st.X '/configuration/system.ftpServer/security/ipSecurity/@allowUnlisted'
    ev "global FTP IP restriction allowUnlisted: $(if ($null -eq $glob) { 'not set (true)' } else { $glob })"
    $bad = 0
    foreach ($s in $st.Sites) {
        $loc = $st.X.SelectSingleNode("/configuration/location[@path='$($s.name)']/system.ftpServer/security/ipSecurity")
        $v = XAttr $loc '@allowUnlisted'
        if ($null -eq $v) { $v = $glob }
        $n = 0; if ($loc) { $n = @($loc.SelectNodes('add')).Count }
        ev "FTP site $($s.name): allowUnlisted=$(if ($null -eq $v) { 'true' } else { $v }) site rules=$n"
        if ($v -ne 'false') { $bad++ }
    }
    if ($bad -gt 0) { res 'FAIL' "$bad FTP site(s) accept connections from any address"; return }
    res 'PASS' 'FTP sites accept only listed addresses'
}
