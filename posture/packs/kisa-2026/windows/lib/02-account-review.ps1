# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# AccountReview (W-03) - local accounts (WMI or SAM) with last logon and password-set dates from the SAM API
function AccountReview {
    $users = LocalUsers
    if ($users.Count -eq 0) { res 'MANUAL' 'Local accounts are not readable'; return }
    $lu = @{}
    try { foreach ($u in @(Get-LocalUser -ErrorAction Stop)) { $lu[$u.SID.Value] = $u } } catch { $null = $_ }
    $extra = @()
    foreach ($u in $users) {
        $rid = [int](Rid $u.SID)
        $info = "account $($u.Name) (RID $rid) disabled=$($u.Disabled)"
        if ($lu.ContainsKey($u.SID)) {
            $l = $lu[$u.SID]
            $info += " lastLogon=$(if ($l.LastLogon) { $l.LastLogon.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { 'never' }) passwordSet=$(if ($l.PasswordLastSet) { $l.PasswordLastSet.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { 'never' })"
            if (-not $u.Disabled -and $l.LastLogon -and (DaysSince $l.LastLogon) -gt 90) { $info += ' (no logon for 90 days)' }
        }
        ev $info
        if (-not $u.Disabled -and $rid -ge 1000) { $extra += $u.Name }
    }
    if ($extra.Count -eq 0) { res 'PASS' 'No enabled local accounts other than the built-in ones'; return }
    res 'MANUAL' "$($extra.Count) enabled local account(s) besides the built-in ones; confirm each is needed"
}
