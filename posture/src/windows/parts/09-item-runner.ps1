# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# ---------------------------------------------------------------- item runner
# New-ItemRunspace - runspace with the library functions (LibFunctions) and the script-level variables that items
# read: the core ones listed here and PACK_VARIABLES (the vars.txt names of the packs, generated). A variable missing
# from both is $null in the item runspace; tools/build_posture.py checks the pack lists and tests/win/unit.ps1
# checks that every data variable defined between LIFECYCLE and this section is passed.
function New-ItemRunspace {
    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    foreach ($n in $script:LibFunctions) {
        $def = (Get-Item "function:$n").Definition
        $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($n, $def)))
    }
    foreach ($v in (@('FACTS', 'KEEP_ADDR', 'MASK_HOST_RE', 'FULL', 'EV_MAX', 'LIFECYCLE', 'SID_EVERYONE', 'SID_ADMINS', 'SID_SYSTEM', 'SID_IUSR', 'SID_RDU') + $PACK_VARIABLES)) {
        $iss.Variables.Add((New-Object System.Management.Automation.Runspaces.SessionStateVariableEntry($v, (Get-Variable -Name $v -ValueOnly), '')))
    }
    $rs = [runspacefactory]::CreateRunspace($iss)
    $rs.Open()
    return $rs
}

# Invoke-PostureItem RUNSPACE ID SECONDS - run c_<ID> in RUNSPACE; returns @{Status; Summary; Evidence; TimedOut;
# Errors}. A "posture-manual: " exception (Unreadable) becomes MANUAL; the status is cleared first so that MANUAL
# replaces a status set before the read failed. Any other exception is ERROR. Past SECONDS the item is abandoned
# (BeginStop, not waited for) and reported MANUAL; the caller then replaces the runspace.
function Invoke-PostureItem($Runspace, [string]$Id, [int]$Seconds) {
    $fn = 'c_' + $Id.Replace('-', '_')
    $ps = [powershell]::Create()
    $ps.Runspace = $Runspace
    [void]$ps.AddScript("Reset-Result; try { $fn } catch { if (`$_.Exception.Message -like 'posture-manual: *') { `$global:R.Status = ''; res 'MANUAL' (`$_.Exception.Message.Substring(16)) } else { res 'ERROR' ('item failed: ' + `$_.Exception.Message + ' (at: ' + ([string]`$_.InvocationInfo.Line).Trim() + ')') } }; if (-not `$global:R.Status) { res 'ERROR' 'item finished without a result' }; `$global:R")
    $h = $ps.BeginInvoke()
    $out = @{ Status = ''; Summary = ''; Evidence = @(); TimedOut = $false; Errors = @() }
    if ($h.AsyncWaitHandle.WaitOne($Seconds * 1000)) {
        try {
            $r = @($ps.EndInvoke($h))
            $last = $r | Where-Object { $_ -is [hashtable] -and $_.ContainsKey('Status') } | Select-Object -Last 1
            if ($last) { $out.Status = $last.Status; $out.Summary = $last.Summary; $out.Evidence = @($last.Evidence) }
            else { $out.Status = 'ERROR'; $out.Summary = 'item returned no result' }
        } catch { $out.Status = 'ERROR'; $out.Summary = 'item failed: ' + $_.Exception.Message }
        foreach ($e in $ps.Streams.Error) { $out.Errors += "${Id}: $e" }
        $ps.Dispose()
    } else {
        $out.TimedOut = $true
        $out.Status = 'MANUAL'
        $out.Summary = "time limit of ${Seconds}s reached; check manually or rerun with a larger -Timeout"
        try { [void]$ps.BeginStop($null, $null) } catch { $null = $_ }
    }
    return $out
}

