# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-34: Telnet server service and its SecurityMechanism value
function c_W_34 {
    $s = Svc 'TlntSvr'
    if ($null -eq $s) { res 'NA' 'The Telnet server is not installed (not provided since Windows Server 2016)'; return }
    ev (SvcText 'TlntSvr')
    if ($s.State -ne 'Running') { res 'PASS' 'The Telnet service is not running'; return }
    $m = AsInt (RegGet 'HKLM:\SOFTWARE\Microsoft\TelnetServer\1.0' 'SecurityMechanism') -1
    ev "Telnet SecurityMechanism: $m (2 = NTLM only)"
    if ($m -eq 2) { res 'PASS' 'Telnet runs with NTLM authentication only' } else { res 'FAIL' 'Telnet runs with password authentication' }
}
