# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-33: Server and X-Powered-By headers in the IIS configuration, the FTP banner of each site, the SMTP service
function c_W_33 {
    $f = @(); $manual = @(); $any = $false
    $x = IisConfig
    if (SvcRunning 'W3SVC') {
        $any = $true
        if ($x -is [string] -or $null -eq $x) { $manual += 'IIS configuration not readable' }
        else {
            $rs = XAttr $x '/configuration/system.webServer/security/requestFiltering/@removeServerHeader'
            ev "HTTP: requestFiltering removeServerHeader=$(if ($null -eq $rs) { 'not set (false)' } else { $rs })"
            $xp = $x.SelectSingleNode("/configuration/system.webServer/httpProtocol/customHeaders/add[@name='X-Powered-By']")
            if ($xp) { ev 'HTTP: X-Powered-By header is sent'; $f += 'HTTP X-Powered-By header is sent' }
            $rw = @($x.SelectNodes("/configuration/system.webServer/rewrite/outboundRules/rule[match/@serverVariable='RESPONSE_SERVER']"))
            if ($rw.Count -gt 0) { ev "HTTP: $($rw.Count) URL Rewrite outbound rule(s) on the Server header" }
            if ($rs -ne 'true') {
                if ($rw.Count -gt 0) { $manual += 'HTTP Server header is rewritten by a URL Rewrite rule; confirm the rule blanks it' }
                else { $f += 'HTTP Server header shows the product and version' }
            }
        }
    }
    $st = FtpState
    if ($st.InUse) {
        $any = $true
        foreach ($s in $st.Sites) {
            $b = FtpSetting $st.X $s 'ftpServer/messages/@suppressDefaultBanner' 'false'
            ev "FTP site $($s.name): suppressDefaultBanner=$b"
            if ($b -ne 'true') { $f += "FTP site $($s.name) shows the default banner" }
        }
    } elseif ($st.Why -eq 'unreadable') { $any = $true; $manual += 'FTP configuration not readable' }
    if (SvcRunning 'SMTPSVC') { $any = $true; ev (SvcText 'SMTPSVC'); $manual += 'SMTP banner (IIS 6 metabase) needs a manual check' }
    if (-not $any) { res 'NA' 'No HTTP, FTP or SMTP service is running'; return }
    if ($f.Count -gt 0) { res 'FAIL' ($f -join '; '); return }
    if ($manual.Count -gt 0) { res 'MANUAL' ($manual -join '; '); return }
    res 'PASS' 'HTTP and FTP banners do not show product information'
}
