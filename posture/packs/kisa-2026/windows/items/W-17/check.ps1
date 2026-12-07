# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-17: DefaultShareCheck with AutoShareServer
function c_W_17 {
    $d = DefaultShareCheck 'AutoShareServer'
    if ($d.Shares -lt 0) { if ($d.RegOk) { res 'MANUAL' 'Shares are not readable; run as administrator' } else { res 'FAIL' 'Default administrative shares are recreated at restart (AutoShareServer is not 0)' }; return }
    if ($d.RegOk -and $d.Shares -eq 0) { res 'PASS' 'Default administrative shares are removed and not recreated'; return }
    res 'FAIL' "Default administrative shares are present or recreated at restart ($($d.Shares) share(s))"
}
