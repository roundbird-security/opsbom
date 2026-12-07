# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: AGPL-3.0-only
# Service names (not display names) from the guide's list of services that are generally not needed;
# CONDITIONAL_SERVICES are reported as evidence only
$UNNEEDED_SERVICES = @('Alerter', 'ClipSrv', 'Browser', 'TrkWks', 'TrkSvr', 'ERSvc', 'WerSvc', 'hidserv', 'ImapiService', 'Irmon',
    'Messenger', 'mnmsrvc', 'WmdmPmSN', 'Spooler', 'RemoteRegistry', 'simptcp', 'upnphost', 'WZCSVC')
$CONDITIONAL_SERVICES = @('wuauserv', 'CryptSvc', 'Dhcp', 'Dnscache')
# UnneededServices (W-18, PC-05) - running services of UNNEEDED_SERVICES; running CONDITIONAL_SERVICES as evidence only
function UnneededServices {
    $run = @()
    foreach ($n in $UNNEEDED_SERVICES) { if (SvcRunning $n) { $s = Svc $n; $run += $n; ev "running: $n ($($s.DisplayName)), start $($s.StartMode)" } }
    foreach ($n in $CONDITIONAL_SERVICES) { if (SvcRunning $n) { ev "running (needed unless managed otherwise, see the guide list): $n" } }
    if ($run.Count -eq 0) { res 'PASS' 'None of the generally unneeded services in the guide list is running'; return }
    res 'MANUAL' "$($run.Count) service(s) from the guide's generally unneeded list are running; confirm each is needed"
}
