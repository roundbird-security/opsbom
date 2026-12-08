# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-16: share permissions of the ordinary shares (SharesCheck)
function c_W_16 {
    $s = SharesCheck
    if ($s.Count -eq 0) { res 'PASS' 'No ordinary shared folders'; return }
    if ($s.Bad -gt 0) { res 'FAIL' "$($s.Bad) shared folder(s) grant access to Everyone"; return }
    if ($s.Unknown -gt 0) { res 'MANUAL' 'Share permissions are not readable; run as administrator'; return }
    res 'PASS' "$($s.Count) shared folder(s), none grants access to Everyone"
}
