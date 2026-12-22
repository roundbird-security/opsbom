# Copyright 2026 RoundBird Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Tests for rsbom_builder.ps1, the Windows collector: the per-port inbound allowance and firewallEnabled
# logic, the option checks that run before anything is collected, -Help and -Version, and the restore of
# the caller's settings at every exit of a pasted or piped run.
# The functions and the top-level blocks under test are read from the shipped file through its syntax
# tree; Windows cmdlets are replaced by stubs that answer from a fixture.
# Usage: pwsh -NoProfile -File tests/ps1/cases.ps1 [-Path <rsbom_builder.ps1>]   (tests/ps1/run.sh runs it in a container)
# Runs on PowerShell 7 (Linux or Windows): it checks the verdict logic, not Windows cmdlet behaviour.
# Some checks start the collector in a child pwsh, always with -SkipSend and a temporary output file.
# Prints one FAIL line per failed case and "passed N / M". Exit code 0 when every case passes; 1 when a
# case fails, the collector does not parse, or an anchor below is missing.
#
# Anchors in rsbom_builder.ps1 (keep them when changing it): every function definition; the top-level
# assignments to $script:Alw* and $script:Fw*; the top-level if that assigns $annotated; the top-level try
# that assigns $firewallEnabled; the top-level statements that use $aidCheck or $impCheck; Set-StrictMode;
# the $hxCallerEap and $hxRestoreCaller assignments; '. $hxRestoreCaller' before every top-level return
# after Set-StrictMode and as the last statement; the two hardware try blocks; the literal service
# registry read and network path warning; and the -Help text from "Usage:" to the "More:" line.
param([string]$Path = [System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'rsbom_builder.ps1'))
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { Write-Host "parse errors in ${Path}: $($parseErrors.Count)"; exit 1 }

# Every function of the shipped file, defined in this scope. The stubs below are defined later, so they
# replace the shipped Write-Warn and Write-Log.
foreach ($fn in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
# True when $Node contains an assignment to the variable $Name
function Test-AssignsVariable {
    param($Node, [string]$Name)
    return (@($Node.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -eq $Name }, $true)).Count -gt 0)
}
# Initial allowance state, the per-port annotation block and the firewallEnabled block
$stateInit = @(); $loopText = ''; $fwText = ''
foreach ($st in $ast.EndBlock.Statements) {
    if ($st -is [System.Management.Automation.Language.AssignmentStatementAst] -and
        $st.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
        $st.Left.VariablePath.UserPath -match '^script:(Alw|Fw)') { $stateInit += $st.Extent.Text }
    elseif ($st -is [System.Management.Automation.Language.IfStatementAst] -and (Test-AssignsVariable $st 'annotated')) { $loopText = $st.Extent.Text }
    elseif ($st -is [System.Management.Automation.Language.TryStatementAst] -and (Test-AssignsVariable $st 'firewallEnabled')) { $fwText = $st.Extent.Text }
}
foreach ($need in 'Initialize-PortAllowance', 'Get-PortAllowance', 'Get-FwPolicy') {
    if (-not (Get-Command $need -CommandType Function -ErrorAction SilentlyContinue)) { Write-Host "function not found in ${Path}: $need"; exit 1 }
}
if ($stateInit.Count -eq 0 -or -not $loopText -or -not $fwText) { Write-Host "allowance state or blocks not found in $Path"; exit 1 }

# Get-AlwListener reads $isWow64; the shipped statement that sets it is not run here.
# $script:Fx is the fixture of the running case; $script:Warnings collects its Write-Warn messages.
$isWow64 = $false
$script:Fx = $null
$script:Warnings = @()

# ---------------------------------------------------------------- stubs
# Stubs of the Windows cmdlets the allowance code calls. [CmdletBinding()] makes them accept -ErrorAction
# and -ErrorVariable like the real cmdlets.
# Throws the message the fixture's Throw table holds for $Name, if any
function Test-FxThrow { param([string]$Name) if ($script:Fx.Throw.ContainsKey($Name)) { throw $script:Fx.Throw[$Name] } }
function Write-Warn { param([string]$Msg) $script:Warnings += $Msg }
function Write-Log { param([string]$Msg) }
function Get-NetFirewallProfile { [CmdletBinding()] param($PolicyStore) Test-FxThrow 'Get-NetFirewallProfile'; $script:Fx.Profiles }
function Get-NetConnectionProfile {
    [CmdletBinding()] param()
    Test-FxThrow 'Get-NetConnectionProfile'
    foreach ($c in $script:Fx.Categories) { [pscustomobject]@{ NetworkCategory = $c } }
}
function Get-NetFirewallRule {
    [CmdletBinding()] param($PolicyStore, $Direction, $Enabled)
    Test-FxThrow 'Get-NetFirewallRule'
    foreach ($r in $script:Fx.Rules) {
        $o = [pscustomobject]@{ InstanceID = $r.Id; Action = $r.Action; Profile = $r.Profile; Owner = $r.Owner; EnforcementStatus = $r.EnforcementStatus }
        $o
    }
}
# Filter objects of one kind, one per fixture rule; NoFilters leaves a rule out, DuplicateFilters lists it twice
function Get-FxFilter {
    param([string]$Cmdlet, [scriptblock]$Make)
    Test-FxThrow $Cmdlet
    foreach ($r in $script:Fx.Rules) {
        if ($r.NoFilters) { continue }
        $o = & $Make $r
        $o
        if ($r.DuplicateFilters) { $o }
    }
}
function Get-NetFirewallPortFilter { [CmdletBinding()] param($PolicyStore) Get-FxFilter 'Get-NetFirewallPortFilter' { param($r) [pscustomobject]@{ InstanceID = $r.Id; Protocol = $r.Protocol; LocalPort = $r.LocalPort; RemotePort = $r.RemotePort; DynamicTarget = $r.DynamicTarget } } }
function Get-NetFirewallAddressFilter { [CmdletBinding()] param($PolicyStore) Get-FxFilter 'Get-NetFirewallAddressFilter' { param($r) [pscustomobject]@{ InstanceID = $r.Id; RemoteAddress = $r.RemoteAddress; LocalAddress = $r.LocalAddress } } }
function Get-NetFirewallApplicationFilter { [CmdletBinding()] param($PolicyStore) Get-FxFilter 'Get-NetFirewallApplicationFilter' { param($r) [pscustomobject]@{ InstanceID = $r.Id; Program = $r.Program; Package = $r.Package } } }
function Get-NetFirewallServiceFilter { [CmdletBinding()] param($PolicyStore) Get-FxFilter 'Get-NetFirewallServiceFilter' { param($r) [pscustomobject]@{ InstanceID = $r.Id; Service = $r.Service } } }
function Get-NetFirewallInterfaceFilter { [CmdletBinding()] param($PolicyStore) Get-FxFilter 'Get-NetFirewallInterfaceFilter' { param($r) [pscustomobject]@{ InstanceID = $r.Id; InterfaceAlias = $r.InterfaceAlias } } }
function Get-NetFirewallInterfaceTypeFilter { [CmdletBinding()] param($PolicyStore) Get-FxFilter 'Get-NetFirewallInterfaceTypeFilter' { param($r) [pscustomobject]@{ InstanceID = $r.Id; InterfaceType = $r.InterfaceType } } }
function Get-NetFirewallSecurityFilter { [CmdletBinding()] param($PolicyStore) Get-FxFilter 'Get-NetFirewallSecurityFilter' { param($r) [pscustomobject]@{ InstanceID = $r.Id; Authentication = $r.Authentication; RemoteUser = $r.RemoteUser; RemoteMachine = $r.RemoteMachine; LocalUser = $r.LocalUser } } }
# FirewallProduct and Win32_Service only; any other class throws, so a new query in the tested code is noticed
function Get-CimInstance {
    [CmdletBinding()] param($Namespace, $ClassName, $Property)
    if ($ClassName -eq 'FirewallProduct') {
        if ($script:Fx.Sc2 -is [string]) { throw $script:Fx.Sc2 }
        return $script:Fx.Sc2
    }
    if ($ClassName -eq 'Win32_Service') {
        Test-FxThrow 'Win32_Service'
        foreach ($p in $script:Fx.Procs.Keys) { foreach ($s in @($script:Fx.Procs[$p].Services)) { [pscustomobject]@{ Name = $s; ProcessId = $p } } }
        return
    }
    throw "Get-CimInstance stub: unexpected class $ClassName"
}
# A PID missing from the fixture behaves like a process that has exited
function Get-Process {
    [CmdletBinding()] param([int]$Id)
    if (-not $script:Fx.Procs.ContainsKey($Id)) { throw "process $Id not found" }
    $p = $script:Fx.Procs[$Id]
    [pscustomobject]@{ SessionId = $p.Session; Path = $p.Path; ProcessName = 'stub' }
}
# Only the HNetCfg.FwProducts COM probe; FwProducts -1 makes it fail as on a host without that class
function New-Object {
    [CmdletBinding()] param([string]$ComObject, [Parameter(ValueFromRemainingArguments = $true)]$Rest)
    if ($ComObject -eq 'HNetCfg.FwProducts') {
        if ($script:Fx.FwProducts -lt 0) { throw 'class not registered' }
        return [pscustomobject]@{ Count = $script:Fx.FwProducts }
    }
    throw 'New-Object stub: unexpected use'
}

# ---------------------------------------------------------------- fixtures
# Firewall profile; defaults: enabled, inbound Block, local inbound rules applied
function New-Profile { param([string]$Name, [string]$Enabled = 'True', [string]$Action = 'Block', [string]$AllowRules = 'True')
    [pscustomobject]@{ Name = $Name; Enabled = $Enabled; DefaultInboundAction = $Action; AllowInboundRules = $AllowRules } }
# Enabled inbound rule; defaults: allow any TCP port from any source for every profile, one filter of
# each kind. $Over replaces single fields.
function New-Rule { param([hashtable]$Over)
    $r = @{ Id = [System.Guid]::NewGuid().ToString(); Action = 'Allow'; Profile = 'Any'; Protocol = 'TCP'; LocalPort = @('Any'); RemotePort = 'Any'; DynamicTarget = 'Any'
            Program = 'Any'; Package = ''; Service = 'Any'; RemoteAddress = @('Any'); LocalAddress = 'Any'; Owner = ''; Authentication = 'NotRequired'
            RemoteUser = 'Any'; RemoteMachine = 'Any'; LocalUser = 'Any'; InterfaceAlias = 'Any'; InterfaceType = 'Any'; EnforcementStatus = 'Enforced'
            NoFilters = $false; DuplicateFilters = $false }
    foreach ($k in $Over.Keys) { $r[$k] = $Over[$k] }
    return $r
}
# Listener process: image path ('' = not readable), session ID and hosted services
function New-Proc { param([string]$Path, [int]$Session = 0, [string[]]$Services = @()) @{ Path = $Path; Session = $Session; Services = $Services } }
# Fixture: all three profiles on with inbound Block, one connected network in the Public category
function New-Fx { param([hashtable[]]$Rules = @(), [hashtable]$Procs = @{}, [hashtable]$Over = @{})
    $fx = @{ Profiles = @((New-Profile 'Domain'), (New-Profile 'Private'), (New-Profile 'Public')); Categories = @('Public')
             Rules = @($Rules | ForEach-Object { New-Rule $_ }); Procs = $Procs; FwProducts = 0; Sc2 = @(); Throw = @{} }
    foreach ($k in $Over.Keys) { $fx[$k] = $Over[$k] }
    return $fx
}
# Listening port entries with their owning PIDs, as the port collection builds them
function Tcp { param([int]$Port, [object[]]$Owners) @{ port = $Port; protocol = 'tcp'; owners = $Owners } }
function Udp { param([int]$Port, [object[]]$Owners) @{ port = $Port; protocol = 'udp'; owners = $Owners } }

# Enabled inbound rules that apply to the Public profile, as read from default installs (Windows Server 2019
# with DNS, IIS and OpenSSH; Windows 11 24H2 with OpenSSH). User SIDs are replaced by a placeholder.
$Rules_ws2019 = @(
    @{ Id='DeliveryOptimization-TCP-In'; Profile='Any'; Protocol='TCP'; LocalPort=@('7680'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='dosvc'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WINRM-HTTP-In-TCP-PUBLIC'; Profile='Public'; Protocol='TCP'; LocalPort=@('5985'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('LocalSubnet'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-HTTPSTR-In-TCP-PlayToScope'; Profile='Public'; Protocol='TCP'; LocalPort=@('10246'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-In-RTSP-PlayToScope'; Profile='Public'; Protocol='TCP'; LocalPort=@('23554','23555','23556'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\mdeserver.exe'; Package=''; Service='Any'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-UPnP-Events-PlayToScope'; Profile='Public'; Protocol='TCP'; LocalPort=@('2869'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-QWave-In-TCP-PlayToScope'; Profile='Private, Public'; Protocol='TCP'; LocalPort=@('2177'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='Qwave'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='CoreNet-IPHTTPS-In'; Profile='Any'; Protocol='TCP'; LocalPort=@('IPHTTPSIn'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WMI-RPCSS-In-TCP'; Profile='Domain, Private, Public'; Protocol='TCP'; LocalPort=@('135'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='rpcss'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WMI-WINMGMT-In-TCP'; Profile='Domain, Private, Public'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='winmgmt'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WMI-ASYNC-In-TCP'; Profile='Domain, Private, Public'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\wbem\unsecapp.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='{0B65D762-F8AD-493B-89F4-D45A3D032919}'; Profile='Domain, Private, Public'; Protocol='Any'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='Any'; Program='Any'; Package='S-1-15-2-1310292540-1029022339-4008023048-2190398717-53961996-4257829345-603366646'; Service='Any'; RemoteAddress=@('Any'); Owner='S-1-5-21-0-0-0-1000'; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='OpenSSH-Server-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('22'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\OpenSSH\sshd.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='DNSSrv-RPCEPMAP-TCP-In'; Profile='Any'; Protocol='TCP'; LocalPort=@('RPCEPMap'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='rpcss'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='DNSSrv-DNS-TCP-In'; Profile='Any'; Protocol='TCP'; LocalPort=@('53'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\System32\dns.exe'; Package=''; Service='dns'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='DNSSrv-RPC-TCP-In'; Profile='Any'; Protocol='TCP'; LocalPort=@('RPC'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\System32\dns.exe'; Package=''; Service='dns'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='IIS-WebServerRole-HTTP-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('80'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='IIS-WebServerRole-HTTPS-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('443'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='IIS-WebServerRole-FTP-In-TCP-21'; Profile='Any'; Protocol='TCP'; LocalPort=@('21'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='FTPSVC'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='IIS-WebServerRole-FTP-In-TCP-990'; Profile='Any'; Protocol='TCP'; LocalPort=@('990'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='FTPSVC'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='IIS-WebServerRole-FTP-Passive-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('1024-65535'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Windows\system32\svchost.exe'; Package=''; Service='FTPSVC'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
)
$Rules_win11 = @(
    @{ Id='WFDPRINT-SPOOL-In-Active'; Profile='Public'; Protocol='Any'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='WifiDirectPrinting'; Program='C:\WINDOWS\system32\spoolsv.exe'; Package=''; Service='Spooler'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WFDPRINT-SCAN-In-Active'; Profile='Public'; Protocol='Any'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='WifiDirectPrinting'; Program='C:\WINDOWS\system32\svchost.exe'; Package=''; Service='stisvc'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='DeliveryOptimization-TCP-In'; Profile='Any'; Protocol='TCP'; LocalPort=@('7680'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\WINDOWS\system32\svchost.exe'; Package=''; Service='dosvc'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WirelessDisplay-Infra-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('7250'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\WINDOWS\system32\CastSrv.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='NVS-FrameServer-In-TCP-NoScope'; Profile='Any'; Protocol='TCP'; LocalPort=@('554','8554-8558'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\WINDOWS\system32\svchost.exe'; Package=''; Service='FrameServer'; RemoteAddress=@('LocalSubnet'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WiFiDirect-KM-Driver-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget=''; Program='System'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='NETDIS-UPnPHost-In-TCP-Teredo'; Profile='Public'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget=''; Program='System'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='CoreNet-IPHTTPS-In'; Profile='Any'; Protocol='TCP'; LocalPort=@('IPHTTPSIn'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='CDPSvc-WFD-In-TCP'; Profile='Public'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget=''; Program='C:\WINDOWS\system32\svchost.exe'; Package=''; Service='CDPSvc'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='WFDPRINT-DAFWSD-In-Active'; Profile='Public'; Protocol='Any'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='WifiDirectPrinting'; Program='C:\WINDOWS\system32\dashost.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='O:LSD:(A;;CC;;;S-1-5-92-3339056971-1291069075-3798698925-2882100687-0)' }
    @{ Id='WirelessDisplay-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='WifiDirectDisplay'; Program='C:\WINDOWS\system32\WUDFHost.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='O:LSD:(A;;CC;;;S-1-5-84-0-0-0-0-0)' }
    @{ Id='ProximityUxHost-Sharing-In-TCP-NoScope'; Profile='Any'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='ProximitySharing'; Program='C:\WINDOWS\system32\proximityuxhost.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-QWave-In-TCP-PlayToScope'; Profile='Private, Public'; Protocol='TCP'; LocalPort=@('2177'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\WINDOWS\system32\svchost.exe'; Package=''; Service='Qwave'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-UPnP-Events-PlayToScope'; Profile='Public'; Protocol='TCP'; LocalPort=@('2869'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-HTTPSTR-In-TCP-PlayToScope'; Profile='Public'; Protocol='TCP'; LocalPort=@('10246'); RemotePort='Any'; DynamicTarget='Any'; Program='System'; Package=''; Service='Any'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='PlayTo-In-RTSP-PlayToScope'; Profile='Public'; Protocol='TCP'; LocalPort=@('23554','23555','23556'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\WINDOWS\system32\mdeserver.exe'; Package=''; Service='Any'; RemoteAddress=@('PlayToDevice'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='Microsoft.Win32WebViewHost_cw5n1h2txyewy-In-Allow-ServerCapability'; Profile='Domain, Private, Public'; Protocol='Any'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='Any'; Program='Any'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner='S-1-5-18'; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='{1257C9D3-65BA-4D9E-949E-E45CD7E74354}'; Profile='Any'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Program Files\WindowsApps\MSTeams_26260.1717.5229.7049_x64__8wekyb3d8bbwe\ms-teams.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='{046D376A-E764-45AC-A227-8FE1603198E9}'; Profile='Any'; Protocol='TCP'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\Program Files\WindowsApps\MSTeams_26260.1717.5229.7049_x64__8wekyb3d8bbwe\ms-teams.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='Microsoft.WindowsStore_8wekyb3d8bbwe-In-Allow-ServerCapability'; Profile='Domain, Private, Public'; Protocol='Any'; LocalPort=@('Any'); RemotePort='Any'; DynamicTarget='Any'; Program='Any'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner='S-1-5-21-0-0-0-1000'; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
    @{ Id='OpenSSH-Server-In-TCP'; Profile='Any'; Protocol='TCP'; LocalPort=@('22'); RemotePort='Any'; DynamicTarget='Any'; Program='C:\WINDOWS\system32\OpenSSH\sshd.exe'; Package=''; Service='Any'; RemoteAddress=@('Any'); Owner=''; Authentication='NotRequired'; RemoteUser='Any'; RemoteMachine='Any'; LocalUser='Any' }
)
# Listener processes of those hosts. Image paths are as read (empty = not readable); the hosted services are assigned for the test.
$Procs_ws2019 = @{
    1816 = (New-Proc 'C:\Windows\System32\OpenSSH\sshd.exe' 0 @('sshd'))
    1684 = (New-Proc 'C:\Windows\system32\dns.exe' 0 @('DNS'))
    828  = (New-Proc 'C:\Windows\system32\svchost.exe' 0 @('RpcEptMapper', 'RpcSs'))
    452  = (New-Proc '' 0 @())
    960  = (New-Proc 'C:\Windows\System32\svchost.exe' 0 @('EventLog'))
    900  = (New-Proc 'C:\Windows\system32\svchost.exe' 0 @('Winmgmt'))
    1592 = (New-Proc 'C:\Windows\System32\spoolsv.exe' 0 @('Spooler'))
    592  = (New-Proc '' 0 @())
    600  = (New-Proc 'C:\Windows\system32\lsass.exe' 0 @('SamSs', 'KeyIso'))
}
$Procs_win11 = @{
    2996 = (New-Proc 'C:\WINDOWS\System32\OpenSSH\sshd.exe' 0 @('sshd'))
    520  = (New-Proc 'C:\WINDOWS\system32\svchost.exe' 0 @('RpcEptMapper', 'RpcSs'))
    5464 = (New-Proc '' 0 @('DoSvc'))
    804  = (New-Proc '' 0 @('SamSs', 'KeyIso'))
    656  = (New-Proc '' 0 @())
    1756 = (New-Proc 'C:\WINDOWS\System32\svchost.exe' 0 @('EventLog'))
    2064 = (New-Proc 'C:\WINDOWS\system32\svchost.exe' 0 @('Schedule'))
    2700 = (New-Proc 'C:\WINDOWS\System32\spoolsv.exe' 0 @('Spooler'))
    788  = (New-Proc '' 0 @())
}

# ---------------------------------------------------------------- driver
# Runs the shipped per-port block and the shipped firewallEnabled block against one fixture, after
# re-running the shipped state assignments so that every case starts from a clean state
function Invoke-Scenario {
    param([hashtable]$Fixture, [object[]]$Ports)
    foreach ($line in $stateInit) { Invoke-Expression $line }
    $script:Fx = $Fixture
    $script:Warnings = @()
    $openPorts = @(foreach ($p in $Ports) { [ordered]@{ port = $p.port; protocol = $p.protocol; service = 'stub'; owners = @($p.owners); bindAddress = '0.0.0.0' } })
    $firewallEnabled = $null
    $threw = ''
    try {
        . ([scriptblock]::Create($loopText))
        . ([scriptblock]::Create($fwText))
    } catch { $threw = [string]$_.Exception.Message }
    $fw = if ($firewallEnabled -eq $true) { 'true' } elseif ($firewallEnabled -eq $false) { 'false' } else { 'unknown' }
    return @{ ports = @($openPorts); fw = $fw; warnings = @($script:Warnings); threw = $threw }
}

$script:Total = 0; $script:Failed = 0
# One case: expected "allowance/reason" per port in order; optional firewallEnabled value and warning pattern
function Test-Case {
    param([string]$Name, [hashtable]$Fixture, [object[]]$Ports, [string[]]$Expect, [string]$Fw = '', [string]$Warn = '', [switch]$NoWarn)
    $script:Total++
    $problems = @()
    $res = Invoke-Scenario $Fixture $Ports
    if ($res.threw) { $problems += "threw: $($res.threw)" }
    for ($i = 0; $i -lt $Expect.Count; $i++) {
        $got = '(none)'
        if ($i -lt $res.ports.Count -and $res.ports[$i].Contains('allowance')) { $got = "$($res.ports[$i].allowance)/$($res.ports[$i].allowanceReason)" }
        if ($got -ne $Expect[$i]) { $problems += "$($Ports[$i].protocol)/$($Ports[$i].port): expected $($Expect[$i]), got $got" }
    }
    if ($Fw -and $res.fw -ne $Fw) { $problems += "firewallEnabled: expected $Fw, got $($res.fw)" }
    if ($Warn -and @($res.warnings | Where-Object { $_ -cmatch $Warn }).Count -eq 0) { $problems += "no warning matching /$Warn/ (got: $($res.warnings -join ' | '))" }
    if ($NoWarn -and $res.warnings.Count -gt 0) { $problems += "unexpected warning: $($res.warnings -join ' | ')" }
    if ($problems.Count -gt 0) { $script:Failed++; Write-Host "FAIL  $Name"; foreach ($p in $problems) { Write-Host "        $p" } }
}

# Expected "allowance/reason" values
$OPEN = 'open-any/rule-accept-any'; $SCOPED = 'restricted/rule-accept-scoped'; $BLOCKED = 'blocked/policy-block-no-rule'
$UNK = 'unknown/unparsable-rule'; $NOPRIV = 'unknown/no-privilege'; $NODENY = 'open-any/no-deny-policy'; $UDPV = 'unknown/udp-not-evaluated'
$app = 'C:\Program Files\App\app.exe'
$appProcs = @{ 100 = (New-Proc $app) }

# ---------------------------------------------------------------- real rule sets
Test-Case 'real: Windows Server 2019 default rules' (New-Fx $Rules_ws2019 $Procs_ws2019) @(
    (Tcp 22 1816), (Tcp 53 1684), (Tcp 80 4), (Tcp 135 828), (Tcp 139 4), (Tcp 445 4), (Tcp 5985 4), (Tcp 47001 4),
    (Tcp 49664 452), (Tcp 49665 960), (Tcp 49666 900), (Tcp 49667 1592), (Tcp 49668 592), (Tcp 49669 1684), (Tcp 49686 600), (Udp 53 1684)) @(
    $OPEN, $OPEN, $OPEN, $OPEN, $UNK, $UNK, $UNK, $UNK,
    $UNK, $BLOCKED, $OPEN, $BLOCKED, $UNK, $UNK, $BLOCKED, $UDPV) -Fw 'true' -NoWarn
Test-Case 'real: Windows 11 24H2 default rules' (New-Fx $Rules_win11 $Procs_win11) @(
    (Tcp 22 2996), (Tcp 135 520), (Tcp 139 4), (Tcp 445 4), (Tcp 7680 5464), (Tcp 49664 804), (Tcp 49665 656),
    (Tcp 49666 1756), (Tcp 49667 2064), (Tcp 49668 2700), (Tcp 49669 788)) @(
    $OPEN, $BLOCKED, $UNK, $UNK, $UNK, $UNK, $UNK,
    $BLOCKED, $BLOCKED, $UNK, $UNK) -Fw 'true' -NoWarn

# ---------------------------------------------------------------- definite verdicts
$happyRules = @(@{ LocalPort = @('8080'); Program = 'C:\srv\web.exe' }, @{ LocalPort = @('5985'); Program = 'System'; RemoteAddress = @('LocalSubnet'); Profile = 'Public' })
$happyProcs = @{ 200 = (New-Proc 'C:\srv\web.exe'); 201 = (New-Proc 'C:\srv\idle.exe') }
Test-Case 'definite: open-any, restricted and blocked on one host' (New-Fx $happyRules $happyProcs) @((Tcp 8080 200), (Tcp 5985 4), (Tcp 9999 201)) @($OPEN, $SCOPED, $BLOCKED) -Fw 'true' -NoWarn
Test-Case 'definite: no enabled inbound rule at all' (New-Fx @() $happyProcs) @((Tcp 8080 200)) @($BLOCKED) -Fw 'true'
Test-Case 'definite: PID 4 listener with a Program=System rule' (New-Fx @(@{ LocalPort = @('445'); Program = 'System' })) @((Tcp 445 4), (Tcp 139 4)) @($OPEN, $BLOCKED)
Test-Case 'udp is not evaluated' (New-Fx $happyRules $happyProcs) @((Udp 8080 200), (Udp 53 4)) @($UDPV, $UDPV)
Test-Case 'rule of another protocol is ignored' (New-Fx @(@{ Protocol = 'UDP'; LocalPort = @('8080') }) $appProcs) @((Tcp 8080 100)) @($BLOCKED)
Test-Case 'rule with protocol Any counts' (New-Fx @(@{ Protocol = 'Any' }) $appProcs) @((Tcp 8080 100)) @($OPEN)
Test-Case 'rule of a profile that is not in use is ignored' (New-Fx @(@{ LocalPort = @('8080'); Profile = 'Domain, Private' }) $appProcs) @((Tcp 8080 100)) @($BLOCKED)
Test-Case 'rule covering one of two profiles in use is scoped' (New-Fx @(@{ LocalPort = @('8080'); Profile = 'Private' }) $appProcs @{ Categories = @('Public', 'Private') }) @((Tcp 8080 100)) @($SCOPED)

# ---------------------------------------------------------------- program path forms
$sep = if ($IsWindows) { $OPEN } else { $UNK }   # GetFullPath normalises these two forms on Windows only
$programRows = @(
    @('C:\program files\app\APP.exe', $OPEN), @('C:\PROGRA~1\App\app.exe', $UNK), @('C:/Program Files/App/app.exe', $sep),
    @('\\?\C:\Program Files\App\app.exe', $OPEN), @('\??\C:\Program Files\App\app.exe', $OPEN), @('C:\Program Files\App\\app.exe', $sep),
    @('D:\Apps\app.exe', $UNK), @('C:\Other\other.exe', $BLOCKED), @('System', $BLOCKED))
foreach ($row in $programRows) {
    Test-Case "program: rule [$($row[0])] vs listener [$app]" (New-Fx @(@{ LocalPort = @('8080'); Program = $row[0] }) $appProcs) @((Tcp 8080 100)) @($row[1])
}
Test-Case 'program: 8.3 form on the listener side' (New-Fx @(@{ LocalPort = @('8080'); Program = 'C:\Other\other.exe' }) @{ 100 = (New-Proc 'C:\PROGRA~1\App\app.exe') }) @((Tcp 8080 100)) @($UNK)
Test-Case 'program: path rule vs PID 4' (New-Fx @(@{ LocalPort = @('445'); Program = $app })) @((Tcp 445 4)) @($BLOCKED)
Test-Case 'program: listener path not readable (protected process)' (New-Fx @(@{ LocalPort = @('8080'); Program = $app }) @{ 100 = (New-Proc '') }) @((Tcp 8080 100)) @($UNK)
Test-Case 'program: listener process gone' (New-Fx @(@{ LocalPort = @('8080'); Program = $app }) @{}) @((Tcp 8080 100)) @($UNK)

# ---------------------------------------------------------------- port keywords
$kwRows = @(
    @('RPC', @($UNK, $UNK, $UNK, $UNK)), @('IPHTTPSIn', @($UNK, $UNK, $UNK, $UNK)), @('Teredo', @($UNK, $UNK, $UNK, $UNK)),
    @('RPCEPMap', @($OPEN, $BLOCKED, $BLOCKED, $BLOCKED)), @('Any', @($OPEN, $OPEN, $OPEN, $OPEN)),
    @('443', @($BLOCKED, $OPEN, $BLOCKED, $BLOCKED)), @('1000-2000', @($BLOCKED, $BLOCKED, $OPEN, $BLOCKED)))
foreach ($row in $kwRows) {
    Test-Case "port keyword: LocalPort [$($row[0])] at 135, 443, 1500, 50000" (New-Fx @(@{ LocalPort = @($row[0]) }) $appProcs) @((Tcp 135 100), (Tcp 443 100), (Tcp 1500 100), (Tcp 50000 100)) $row[1]
}
Test-Case 'port keyword: fixed port next to a keyword' (New-Fx @(@{ LocalPort = @('443', 'RPC') }) $appProcs) @((Tcp 443 100), (Tcp 9000 100)) @($OPEN, $UNK)
Test-Case 'port keyword: empty port list' (New-Fx @(@{ LocalPort = @() }) $appProcs) @((Tcp 443 100)) @($UNK)

# ---------------------------------------------------------------- service-restricted rules
$svcRows = @(
    @('Spooler', @(), $UNK), @('Spooler', @('Dnscache'), $BLOCKED), @('Spooler', @('Spooler', 'X'), $OPEN), @('spooler', @('Spooler'), $OPEN),
    @('*', @(), $UNK), @('*', @('Dnscache'), $OPEN))
foreach ($row in $svcRows) {
    Test-Case "service: rule [$($row[0])], listener hosts [$($row[1] -join ',')]" (New-Fx @(@{ LocalPort = @('9000'); Service = $row[0] }) @{ 100 = (New-Proc $app 0 $row[1]) }) @((Tcp 9000 100)) @($row[2])
}
Test-Case 'service: service table not readable' (New-Fx @(@{ LocalPort = @('9000'); Service = 'Spooler' }) @{ 100 = (New-Proc $app 0 @('Dnscache')) } @{ Throw = @{ 'Win32_Service' = 'Access denied' } }) @((Tcp 9000 100)) @($UNK)

# ---------------------------------------------------------------- remote address scope
$addrRows = @(
    @('Any', $OPEN), @('Internet', $OPEN), @('LocalSubnet', $SCOPED), @('DefaultGateway', $SCOPED), @('Intranet', $SCOPED), @('DNS', $SCOPED),
    @('10.1.2.3', $SCOPED), @('10.1.0.0/16', $SCOPED), @('192.168.1.0/255.255.255.0', $SCOPED), @('10.1.1.1-10.1.1.9', $SCOPED), @('10.0.0.0/9', $SCOPED),
    @('10.0.0.0/8', $UNK), @('10.0.0.0/255.0.0.0', $UNK), @('0.0.0.0/0', $UNK), @('0.0.0.0-255.255.255.255', $UNK), @('1.0.0.0-126.255.255.255', $UNK),
    @('::/0', $UNK), @('2001:db8::/32', $SCOPED), @('2001:db8::/16', $UNK), @('fe80::1', $SCOPED), @('SomeNewKeyword', $UNK))
foreach ($row in $addrRows) {
    Test-Case "remote address: [$($row[0])]" (New-Fx @(@{ LocalPort = @('8080'); RemoteAddress = @($row[0]) }) $appProcs) @((Tcp 8080 100)) @($row[1])
}
Test-Case 'remote address: keyword plus wide range' (New-Fx @(@{ LocalPort = @('8080'); RemoteAddress = @('LocalSubnet', '10.0.0.0/8') }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'remote address: keyword plus Any' (New-Fx @(@{ LocalPort = @('8080'); RemoteAddress = @('LocalSubnet', 'Any') }) $appProcs) @((Tcp 8080 100)) @($OPEN)
Test-Case 'remote address: two narrow scopes' (New-Fx @(@{ LocalPort = @('8080'); RemoteAddress = @('LocalSubnet', '10.1.2.3') }) $appProcs) @((Tcp 8080 100)) @($SCOPED)
Test-Case 'scope: local address set' (New-Fx @(@{ LocalPort = @('8080'); LocalAddress = '10.1.2.3' }) $appProcs) @((Tcp 8080 100)) @($SCOPED)
Test-Case 'scope: interface alias set' (New-Fx @(@{ LocalPort = @('8080'); InterfaceAlias = 'Ethernet' }) $appProcs) @((Tcp 8080 100)) @($SCOPED)
Test-Case 'scope: interface type set' (New-Fx @(@{ LocalPort = @('8080'); InterfaceType = 'Wireless' }) $appProcs) @((Tcp 8080 100)) @($SCOPED)
Test-Case 'open rule wins over a scoped rule' (New-Fx @(@{ LocalPort = @('8080'); RemoteAddress = @('LocalSubnet') }, @{ LocalPort = @('8080') }) $appProcs) @((Tcp 8080 100)) @($OPEN)
Test-Case 'possible rule outranks a scoped rule' (New-Fx @(@{ LocalPort = @('8080'); RemoteAddress = @('LocalSubnet') }, @{ LocalPort = @('RPC') }) $appProcs) @((Tcp 8080 100)) @($UNK)

# ---------------------------------------------------------------- several owning processes
$ownerRule = @(@{ LocalPort = @('8080'); Program = 'C:\a\web.exe' })
$ownerProcs = @{ 100 = (New-Proc 'C:\a\web.exe'); 200 = (New-Proc 'C:\b\other.exe'); 300 = (New-Proc 'C:\a\web.exe') }
Test-Case 'owners: one owner that matches' (New-Fx $ownerRule $ownerProcs) @((Tcp 8080 100)) @($OPEN)
Test-Case 'owners: two owners that disagree' (New-Fx $ownerRule $ownerProcs) @((Tcp 8080 @(100, 200))) @($UNK)
Test-Case 'owners: two owners that disagree, other order' (New-Fx $ownerRule $ownerProcs) @((Tcp 8080 @(200, 100))) @($UNK)
Test-Case 'owners: two owners that agree' (New-Fx $ownerRule $ownerProcs) @((Tcp 8080 @(100, 300))) @($OPEN)
Test-Case 'owners: one owner that does not match' (New-Fx $ownerRule $ownerProcs) @((Tcp 8080 200)) @($BLOCKED)
Test-Case 'owners: none recorded' (New-Fx $ownerRule $ownerProcs) @((Tcp 8080 @())) @($UNK)

# ---------------------------------------------------------------- rule conditions that cannot be checked
Test-Case 'condition: owner SID rule, session 0 listener' (New-Fx @(@{ Protocol = 'Any'; Owner = 'S-1-5-21-0-0-0-1000' }) $appProcs) @((Tcp 8080 100)) @($BLOCKED)
Test-Case 'condition: owner SID rule, user session listener' (New-Fx @(@{ Protocol = 'Any'; Owner = 'S-1-5-21-0-0-0-1000' }) @{ 100 = (New-Proc $app 1) }) @((Tcp 8080 100)) @($UNK)
Test-Case 'condition: package SID rule, user session listener' (New-Fx @(@{ Protocol = 'Any'; Package = 'S-1-15-2-1' }) @{ 100 = (New-Proc $app 2) }) @((Tcp 8080 100)) @($UNK)
Test-Case 'condition: dynamic target reads back empty' (New-Fx @(@{ Program = 'System'; DynamicTarget = '' })) @((Tcp 445 4)) @($UNK)
Test-Case 'condition: dynamic target set' (New-Fx @(@{ LocalPort = @('8080'); DynamicTarget = 'WifiDirectPrinting' }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'condition: remote port set' (New-Fx @(@{ LocalPort = @('8080'); RemotePort = '1024-65535' }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'condition: authentication required' (New-Fx @(@{ LocalPort = @('8080'); Authentication = 'Required' }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'condition: local user set' (New-Fx @(@{ LocalPort = @('8080'); LocalUser = 'O:LSD:(A;;CC;;;S-1-5-84-0-0-0-0-0)' }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'condition: filter missing for a rule' (New-Fx @(@{ LocalPort = @('8080'); NoFilters = $true }) $appProcs) @((Tcp 8080 100), (Tcp 9 100)) @($UNK, $UNK)
Test-Case 'condition: filter listed twice for a rule' (New-Fx @(@{ LocalPort = @('8080'); DuplicateFilters = $true }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'condition: rule profile set, connected networks not readable' (New-Fx @(@{ LocalPort = @('8080'); Profile = 'Public' }) $appProcs @{ Throw = @{ 'Get-NetConnectionProfile' = 'not available' } }) @((Tcp 8080 100)) @($UNK) -Fw 'true'

# ---------------------------------------------------------------- block rules
Test-Case 'block rule next to an allow rule' (New-Fx @(@{ LocalPort = @('8080') }, @{ LocalPort = @('8080'); Action = 'Block' }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'block rule next to a scoped allow rule' (New-Fx @(@{ LocalPort = @('8080'); RemoteAddress = @('LocalSubnet') }, @{ Action = 'Block'; Program = $app }) $appProcs) @((Tcp 8080 100)) @($UNK)
Test-Case 'block rule alone' (New-Fx @(@{ LocalPort = @('8080'); Action = 'Block' }) $appProcs) @((Tcp 8080 100)) @($BLOCKED)
Test-Case 'block rule for another port' (New-Fx @(@{ LocalPort = @('8080') }, @{ LocalPort = @('9090'); Action = 'Block' }) $appProcs) @((Tcp 8080 100)) @($OPEN)

# ---------------------------------------------------------------- default policy and firewallEnabled
$oneRule = @(@{ LocalPort = @('8080') })
$two = @((Tcp 8080 100), (Tcp 9999 100))
Test-Case 'policy: default inbound Allow on the profile in use' (New-Fx $oneRule $appProcs @{ Profiles = @((New-Profile 'Domain'), (New-Profile 'Private'), (New-Profile 'Public' 'True' 'Allow')) }) $two @($NODENY, $NODENY) -Fw 'false'
Test-Case 'policy: profile in use disabled' (New-Fx $oneRule $appProcs @{ Profiles = @((New-Profile 'Domain'), (New-Profile 'Private'), (New-Profile 'Public' 'False')) }) $two @($NODENY, $NODENY) -Fw 'false'
Test-Case 'policy: profile not in use disabled' (New-Fx $oneRule $appProcs @{ Profiles = @((New-Profile 'Domain' 'False'), (New-Profile 'Private'), (New-Profile 'Public')) }) $two @($OPEN, $BLOCKED) -Fw 'true'
Test-Case 'policy: profile not in use allows inbound' (New-Fx $oneRule $appProcs @{ Profiles = @((New-Profile 'Domain'), (New-Profile 'Private' 'True' 'Allow'), (New-Profile 'Public')) }) $two @($OPEN, $BLOCKED) -Fw 'true'
Test-Case 'policy: mixed over two profiles in use' (New-Fx $oneRule $appProcs @{ Categories = @('Public', 'Private'); Profiles = @((New-Profile 'Domain'), (New-Profile 'Private' 'False'), (New-Profile 'Public')) }) $two @($UNK, $UNK) -Fw 'unknown'
Test-Case 'policy: both profiles in use deny' (New-Fx $oneRule $appProcs @{ Categories = @('Public', 'DomainAuthenticated') }) $two @($OPEN, $BLOCKED) -Fw 'true'
Test-Case 'policy: mixed, connected networks not readable' (New-Fx $oneRule $appProcs @{ Throw = @{ 'Get-NetConnectionProfile' = 'not available' }; Profiles = @((New-Profile 'Domain' 'False'), (New-Profile 'Private'), (New-Profile 'Public')) }) $two @($UNK, $UNK) -Fw 'unknown'
Test-Case 'policy: unresolved Enabled value' (New-Fx $oneRule $appProcs @{ Profiles = @((New-Profile 'Domain'), (New-Profile 'Private'), (New-Profile 'Public' 'NotConfigured')) }) $two @($NOPRIV, $NOPRIV) -Fw 'unknown'
Test-Case 'policy: unresolved default action' (New-Fx $oneRule $appProcs @{ Profiles = @((New-Profile 'Domain'), (New-Profile 'Private'), (New-Profile 'Public' 'True' 'NotConfigured')) }) $two @($NOPRIV, $NOPRIV) -Fw 'unknown'
Test-Case 'policy: inbound rules ignored on the profile in use' (New-Fx $oneRule $appProcs @{ Profiles = @((New-Profile 'Domain'), (New-Profile 'Private'), (New-Profile 'Public' 'True' 'Block' 'False')) }) $two @($UNK, $UNK) -Fw 'true'
Test-Case 'policy: no ports measured, firewallEnabled only' (New-Fx $oneRule $appProcs) @() @() -Fw 'true'

# ---------------------------------------------------------------- other firewall products
Test-Case 'foreign: product registered (HNetCfg.FwProducts)' (New-Fx $oneRule $appProcs @{ FwProducts = 1 }) $two @($NOPRIV, $NOPRIV) -Fw 'unknown' -Warn 'firewall product'
Test-Case 'foreign: product registered (SecurityCenter2)' (New-Fx $oneRule $appProcs @{ Sc2 = @([pscustomobject]@{ displayName = 'Other Firewall' }) }) $two @($NOPRIV, $NOPRIV) -Fw 'unknown'
Test-Case 'foreign: neither probe available' (New-Fx $oneRule $appProcs @{ FwProducts = -1; Sc2 = 'Invalid namespace' }) $two @($OPEN, $BLOCKED) -Fw 'true' -NoWarn
Test-Case 'foreign: rule with CategoryOff' (New-Fx @(@{ LocalPort = @('8080') }, @{ LocalPort = @('1'); EnforcementStatus = 'CategoryOff' }) $appProcs) $two @($NOPRIV, $NOPRIV) -Fw 'unknown'
Test-Case 'foreign: inactive rule states of a stock host do not count' (New-Fx @(@{ LocalPort = @('8080'); EnforcementStatus = 'ProfileInactive Enforced' }, @{ LocalPort = @('1'); EnforcementStatus = 'NoRemoteAddress' }) $appProcs) $two @($OPEN, $BLOCKED) -Fw 'true'

# ---------------------------------------------------------------- failures and limits
$many = @(1..5001 | ForEach-Object { @{ LocalPort = @('8080') } })
Test-Case 'limit: more than 5000 enabled inbound rules' (New-Fx $many $appProcs) $two @($UNK, $UNK) -Fw 'true' -Warn '5001 enabled inbound rules'
Test-Case 'failure: not elevated, profiles not readable' (New-Fx $oneRule $appProcs @{ Throw = @{ 'Get-NetFirewallProfile' = 'Cannot connect to CIM server. Access denied' } }) @((Tcp 8080 100), (Udp 53 100)) @($NOPRIV, $UDPV) -Fw 'unknown' -Warn 'Access denied'
Test-Case 'failure: rules not readable' (New-Fx $oneRule $appProcs @{ Throw = @{ 'Get-NetFirewallRule' = 'Access denied' } }) $two @($NOPRIV, $NOPRIV) -Fw 'true'
Test-Case 'failure: one filter kind not readable' (New-Fx $oneRule $appProcs @{ Throw = @{ 'Get-NetFirewallSecurityFilter' = 'Access denied' } }) $two @($NOPRIV, $NOPRIV) -Fw 'true'
Test-Case 'failure: exception while rules are classified (port number out of range)' (New-Fx @(@{ LocalPort = @('8080') }, @{ LocalPort = @('99999999999') }) $appProcs) @((Tcp 8080 100), (Tcp 9999 100), (Udp 53 100)) @($NOPRIV, $NOPRIV, $UDPV) -Fw 'true' -Warn '^firewall rules not evaluated'
Test-Case 'failure: exception while one port is evaluated' (New-Fx $oneRule $appProcs) @((Tcp 8080 100), (Tcp 9999 @('not-a-pid')), (Tcp 7777 100), (Udp 53 100)) @($NOPRIV, $NOPRIV, $NOPRIV, $UDPV) -Warn '^inbound allowance of a port not evaluated'

# ---------------------------------------------------------------- options checked before collection, help, piped runs
# One assertion, counted and reported like a case
function Test-Check {
    param([string]$Name, [bool]$Ok, [string]$Detail = '')
    $script:Total++
    if (-not $Ok) { $script:Failed++; Write-Host "FAIL  $Name"; if ($Detail) { Write-Host "        $Detail" } }
}
# Runs the collector as a file in a child pwsh, with $EnvVars set for that run only; for runs that stop
# before anything is collected. Passes when the exit code is $Code, the output matches $Match and does
# not match $NoMatch.
function Test-EarlyRun {
    param([string]$Name, [string[]]$ArgList, [hashtable]$EnvVars, [int]$Code, [string]$Match, [string]$NoMatch = 'Collecting')
    $ErrorActionPreference = 'Continue'
    # A collector that does not stop early still never uploads and writes only a temporary file
    $tmpOut = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'rsbom-case-' + [System.Guid]::NewGuid().ToString('N') + '.json')
    foreach ($k in $EnvVars.Keys) { [Environment]::SetEnvironmentVariable($k, $EnvVars[$k]) }
    try { $out = @(& pwsh -NoProfile -NonInteractive -File $Path @ArgList -SkipSend -OutputFile $tmpOut 2>&1); $rc = $LASTEXITCODE }
    finally { foreach ($k in $EnvVars.Keys) { [Environment]::SetEnvironmentVariable($k, $null) }; Remove-Item -LiteralPath $tmpOut -Force -ErrorAction SilentlyContinue }
    $text = (@($out | ForEach-Object { [string]$_ }) -join "`n")
    Test-Check $Name ($rc -eq $Code -and $text -match $Match -and $text -notmatch $NoMatch) "exit $rc (want $Code): $text"
}
Test-EarlyRun 'early: bad -AssetId stops with exit 2' @('-AssetId', 'a b') @{} 2 'AssetId: start with a letter or digit'
Test-EarlyRun 'early: bad ASSET_ID variable stops with exit 2' @() @{ ASSET_ID = '-x' } 2 'AssetId: start with a letter or digit'
Test-EarlyRun 'early: bad -AssetImportance stops with exit 2' @('-AssetImportance', '7') @{} 2 'AssetImportance: use 1-4'
Test-EarlyRun 'early: bad HX_ASSET_IMPORTANCE stops with exit 2' @() @{ HX_ASSET_IMPORTANCE = 'high' } 2 'AssetImportance: use 1-4'
Test-EarlyRun 'early: HX_COLLECT_SERVICES must be 1 or 0' @() @{ HX_COLLECT_SERVICES = 'yes' } 2 'HX_COLLECT_SERVICES: use 1 or 0'
Test-EarlyRun 'early: HX_COLLECT_PUBLIC_IP must be 1 or 0' @() @{ HX_COLLECT_PUBLIC_IP = 'true' } 2 'HX_COLLECT_PUBLIC_IP: use 1 or 0'
Test-EarlyRun 'help: printed with a bad variable' @('-Help') @{ HX_NO_HOSTNAME = 'yes'; ASSET_ID = '-x' } 0 '(?s)^Usage: .*-Version .*After a successful upload the local file is removed\.\nMore: ' '(Collecting|Not printed by -Help|use 1 or 0|AssetId:)'
Test-EarlyRun 'version: printed with a bad variable' @('-Version') @{ HX_NO_HOSTNAME = '2'; HX_COLLECT_SERVICES = '2' } 0 '^rsbom_builder\.ps1 \d' 'use 1 or 0'
# The asset checks accept valid values: the shipped check statements run in a script block, with
# $PSCommandPath replaced by $false so that a stop returns instead of exiting
$checkText = (@($ast.EndBlock.Statements | Where-Object { $_.Extent.Text -match '\$(aidCheck|impCheck)\b' } | ForEach-Object { $_.Extent.Text }) -join "`n") -replace '\$PSCommandPath', '$false'
foreach ($row in @(@('web-01', '4', 'pass'), @('  web-01  ', ' 0 ', 'pass'), @('', '', 'pass'), @(('a' * 64), '1', 'pass'), @(('a' * 65), '', 'stop'), @('_x', '', 'stop'), @('ok', '5', 'stop'))) {
    $AssetId = $row[0]; $AssetImportance = $row[1]
    $got = if (@(& ([scriptblock]::Create($checkText + "`n'pass'")) 6>$null) -contains 'pass') { 'pass' } else { 'stop' }
    Test-Check "asset check: id [$($row[0])] importance [$($row[1])] -> $($row[2])" ($checkText -and $got -eq $row[2]) "got $got"
}
# Piped run: every exit after strict mode restores the caller's error preference and strict mode
$strictLine = @($ast.EndBlock.Statements | Where-Object { $_.Extent.Text -like 'Set-StrictMode*' })[0].Extent.StartLineNumber
$restoreText = (@($ast.EndBlock.Statements | Where-Object { $_.Extent.Text -match '^\$hx(CallerEap|RestoreCaller) =' } | ForEach-Object { $_.Extent.Text }) -join "`n")
$returns = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ReturnStatementAst] -and $n.Extent.StartLineNumber -gt $strictLine }, $true) | Where-Object {
        $p = $_.Parent; $top = $true; while ($p) { if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst] -or $p -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) { $top = $false }; $p = $p.Parent }; $top })
$unrestored = @($returns | Where-Object { $s = $_.Parent.Statements; $i = $s.IndexOf($_); $i -lt 1 -or $s[$i - 1].Extent.Text -ne '. $hxRestoreCaller' })
$last = $ast.EndBlock.Statements[$ast.EndBlock.Statements.Count - 1].Extent.Text
Test-Check "piped run: $($returns.Count) exits after strict mode and the end restore the caller" ($returns.Count -ge 5 -and $unrestored.Count -eq 0 -and $last -eq '. $hxRestoreCaller') "unrestored at lines: $(@($unrestored | ForEach-Object { $_.Extent.StartLineNumber }) -join ',') last: $last"
$probe = "`$ErrorActionPreference = 'Continue'`n$restoreText`nSet-StrictMode -Version Latest`n`$ErrorActionPreference = 'Stop'`n. `$hxRestoreCaller`n" +
    "try { `$null = `$notSetAnywhere; `"`$ErrorActionPreference strict-off`" } catch { `"`$ErrorActionPreference strict-on`" }"
$probeOut = (@(& pwsh -NoProfile -NonInteractive -EncodedCommand ([Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($probe)))) -join ' ').Trim()
Test-Check 'piped run: restore gives back the caller preference and turns strict mode off' ($restoreText -and $probeOut -eq 'Continue strict-off') "got [$probeOut]"
# Hardware probes (syntax tree), the service registry read and the output path warning (source text)
$hwTries = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] -and $_.Body.Extent.Text -match 'HARDWARE\\DESCRIPTION\\System\\(CentralProcessor|BIOS)' })
Test-Check 'hardware: both probes set hardware.measured and warn on failure' ($hwTries.Count -eq 2 -and @($hwTries | Where-Object { $_.Body.Extent.Text -match '\$hwProbed = \$true' -and $_.CatchClauses[0].Body.Extent.Text -match 'Write-Warn' }).Count -eq 2)
Test-Check 'services: registry key of a service read with -LiteralPath' ([System.IO.File]::ReadAllText($Path) -match "Get-ItemProperty -LiteralPath \('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' \+ \`$svc\.Name\)")
Test-Check 'output: network path warning present' ([System.IO.File]::ReadAllText($Path) -cmatch 'if \(\$outRemote\) \{\s+Write-Warn "output is on a network path: access is not restricted by this script"\s')

Write-Host "passed $($script:Total - $script:Failed) / $($script:Total)"
if ($script:Failed -gt 0) { exit 1 }
exit 0
