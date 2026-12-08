# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-38: installed updates and pending reboots, as evidence
function c_W_38 {
    HotfixEvidence
    foreach ($p in (RebootPending)) { ev $p }
    res 'MANUAL' 'Confirm the patch procedure and that security updates are installed regularly'
}
