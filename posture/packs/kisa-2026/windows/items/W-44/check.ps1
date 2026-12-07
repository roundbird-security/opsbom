# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-44: RemoteRegistry service state and start mode
function c_W_44 {
    $s = Svc 'RemoteRegistry'
    if ($null -eq $s) { res 'PASS' 'The Remote Registry service is not installed'; return }
    ev (SvcText 'RemoteRegistry')
    if ($s.State -eq 'Running') { res 'FAIL' 'The Remote Registry service is running'; return }
    if ($s.StartMode -eq 'Disabled') { res 'PASS' 'The Remote Registry service is stopped and disabled'; return }
    res 'FAIL' "The Remote Registry service is stopped but starts on demand (start $($s.StartMode))"
}
