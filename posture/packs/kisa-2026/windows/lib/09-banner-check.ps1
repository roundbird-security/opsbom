# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# BannerCheck (W-57) - LegalNoticeCaption and LegalNoticeText under Policies\System, else under Winlogon (only
# whether they are set, and the text length, are recorded)
function BannerCheck {
    $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $c = [string](RegGet $p 'LegalNoticeCaption'); $t = [string](RegGet $p 'LegalNoticeText')
    if (-not $c -and -not $t) {
        $w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        $c = [string](RegGet $w 'LegalNoticeCaption'); $t = [string](RegGet $w 'LegalNoticeText')
    }
    ev "logon notice title: $(if ($c.Trim()) { 'set' } else { 'empty' }); text: $(if ($t.Trim()) { "set ($($t.Trim().Length) characters)" } else { 'empty' })"
    if ($c.Trim() -and $t.Trim()) { res 'PASS' 'A logon warning title and text are set'; return }
    res 'FAIL' 'The logon warning title or text is empty'
}
