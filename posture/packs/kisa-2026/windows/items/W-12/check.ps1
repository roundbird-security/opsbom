# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-12: LSAAnonymousNameLookup from the security policy export
function c_W_12 {
    if (NeedSecPol) { return }
    $v = AsInt (SecPol 'System Access' 'LSAAnonymousNameLookup') -1
    ev "LSAAnonymousNameLookup: $v"
    if ($v -eq 0) { res 'PASS' 'Anonymous SID/name translation is not allowed' }
    elseif ($v -eq 1) { res 'FAIL' 'Anonymous SID/name translation is allowed' }
    else { res 'MANUAL' 'The anonymous SID/name translation setting is not in the policy export' }
}
