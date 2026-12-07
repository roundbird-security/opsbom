# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-26: OS build number only; builds before 6000 are left to a manual check
function c_W_26 {
    if ([int]$FACTS.Build -ge 6000) { res 'NA' 'Remote Data Services applies to Windows 2003 and earlier'; return }
    res 'MANUAL' 'Check the MSADC virtual directory and the ADCLaunch registry key'
}
