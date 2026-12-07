# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-63: MaxClockSkew of the Kerberos policy (domain controllers only)
function c_W_63 {
    if (-not $FACTS.IsDC) { res 'NA' 'Not a domain controller'; return }
    if (NeedSecPol) { return }
    $v = AsInt (SecPol 'Kerberos Policy' 'MaxClockSkew') -1
    ev "Kerberos MaxClockSkew: $v minutes"
    if ($v -lt 0) { res 'MANUAL' 'The Kerberos clock skew tolerance is not in the policy export'; return }
    if ($v -le 5) { res 'PASS' "Clock skew tolerance is $v minutes" } else { res 'FAIL' "Clock skew tolerance is $v minutes" }
}
