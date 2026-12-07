# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-59: LmCompatibilityLevel under Lsa
function c_W_59 {
    $v = RegGet 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
    if ($null -eq $v) { ev 'LmCompatibilityLevel: not set (OS default 3, send NTLMv2 response only)'; res 'PASS' 'NTLMv2 responses only (OS default)'; return }
    ev "LmCompatibilityLevel: $v"
    if ((AsInt $v 0) -ge 3) { res 'PASS' 'LAN Manager authentication level sends NTLMv2 responses only' } else { res 'FAIL' 'LAN Manager authentication level allows LM or NTLM responses' }
}
