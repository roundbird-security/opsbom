# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-40: settings of the AUDIT_REQUIRED subcategories from the audit policy backup
function c_W_40 {
    if (-not $FACTS.AuditOk) { if (NeedElevated) { return }; res 'MANUAL' ('The audit policy is not readable: ' + $FACTS.AuditError); return }
    $miss = @()
    foreach ($a in $AUDIT_REQUIRED) {
        $v = [int](AuditValue $a[1])
        $txt = @('no auditing', 'success', 'failure', 'success and failure')[$v]
        ev "$($a[0]): $txt"
        if (($v -band $a[2]) -ne $a[2]) { $miss += $a[0] }
    }
    if ($miss.Count -eq 0) { res 'PASS' 'Audit policy matches the check criterion'; return }
    res 'FAIL' "Audit policy below the recommendation for $($miss.Count) categor$(if ($miss.Count -eq 1) { 'y' } else { 'ies' })"
}
