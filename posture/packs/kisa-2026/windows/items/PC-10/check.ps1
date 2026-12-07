# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# PC-10: installed updates and the automatic update policy
function c_PC_10 {
    HotfixEvidence
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    if ((AsInt (RegGet $au 'NoAutoUpdate') 0) -eq 1) { res 'FAIL' 'Automatic updates are disabled by policy'; return }
    if ((AsInt (RegGet $au 'AUOptions') 0) -eq 1) { res 'FAIL' 'Automatic updates are set to never check'; return }
    res 'MANUAL' 'Automatic updates are not disabled; confirm that hotfixes are installed and the update procedure is followed'
}
