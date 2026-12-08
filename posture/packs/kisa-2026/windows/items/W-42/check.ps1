# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# W-42: MaxSize (policy, else the EventLog service key) and Retention of the Application, Security and System logs
function c_W_42 {
    $bad = @(); $unk = @()
    foreach ($l in @('Application', 'Security', 'System')) {
        $v = PolGet "HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\$l" '' 'MaxSize'
        if ($null -ne $v.Value) { $kb = AsInt $v.Value 0 }
        else {
            $b = RegGet "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$l" 'MaxSize'
            if ($null -eq $b) { $unk += $l; ev "${l}: maximum size not readable"; continue }
            # a DWORD of 2 GB or more reads back negative
            $n = AsInt $b 0; if ($n -lt 0) { $n += 4294967296 }
            $kb = [long]($n / 1024)
        }
        $ret = RegGet "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\$l" 'Retention'
        ev "${l}: maximum size $kb KB$(SrcNote $v.Source), retention=$ret"
        if ($kb -lt 10240) { $bad += $l }
    }
    if ($bad.Count -gt 0) { res 'FAIL' ('Maximum log size below 10,240 KB: ' + ($bad -join ', ')); return }
    if ($unk.Count -gt 0) { res 'MANUAL' ('Log size not readable: ' + ($unk -join ', ')); return }
    ev 'Windows 2008 and later cannot set "overwrite events older than 90 days"; confirm the retention period'
    res 'PASS' 'Application, Security and System logs are 10,240 KB or larger'
}
