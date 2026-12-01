<#PSScriptInfo
.VERSION 1.0.0
.GUID 71d2e9a4-3b8c-4f16-9d05-e4a6c0b85f23
.AUTHOR Coinetic AI Security - https://coinetic.io
.COMPANYNAME Coinetic AI Security
.COPYRIGHT (c) 2026 Coinetic AI Security - https://coinetic.io. MIT licence.
.TAGS Coinetic Windows WindowsServer Firewall WindowsFirewall FirewallManager Audit Security RDP SMB CIS
.LICENSEURI https://github.com/Coinetic-AI-Security/windows-firewall-manager/blob/main/LICENSE
.PROJECTURI https://github.com/Coinetic-AI-Security/windows-firewall-manager
.ICONURI https://coinetic.io/logo-192.png
.RELEASENOTES 1.0.0: finds firewall profiles that are off, allow-everything rules, admin ports allowed from any address and rules for programs that no longer exist.
#>

<#
.SYNOPSIS
    Audits the Windows Firewall: profiles switched off, inbound allowed by default, "allow everything" rules,
    admin ports (RDP, SMB, WinRM, SQL ...) allowed from any address, and rules for programs that no longer exist.

    Free tool by Coinetic AI Security - https://coinetic.io

.DESCRIPTION
    The checks follow the public recommendations of the CIS Benchmarks and Microsoft for the Windows Firewall.
    Each finding names the rule, so you can open it in the Windows Firewall console (Start, type "firewall")
    and tighten or remove it.

    The script looks at the RULES only. Whether something is really reachable also depends on what is listening
    (Get-ListeningPrograms.ps1) and on your router or cloud firewall.

    The script CHANGES NOTHING. Run it as administrator to include rules from Group Policy.

.PARAMETER Quiet
    Do not print the report; only return the objects.

.EXAMPLE
    .\Find-RiskyFirewallRules.ps1

.EXAMPLE
    .\Find-RiskyFirewallRules.ps1 -Quiet | Export-Csv firewall-audit.csv -NoTypeInformation

.EXAMPLE
    Invoke-Command -ComputerName SRV1, SRV2 -FilePath .\Find-RiskyFirewallRules.ps1

.LINK
    https://coinetic.io

.LINK
    https://coinetic.io/manage-windows-firewall
#>
[CmdletBinding()]
param([switch]$Quiet)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
    throw 'The NetSecurity module is missing. It is built into Windows 8 / Windows Server 2012 and later.'
}

# well-known admin / data ports that should never be open to any address (public port assignments)
$AdminPorts = @{
    '21' = 'FTP'; '22' = 'SSH'; '23' = 'Telnet'; '135' = 'RPC'; '139' = 'NetBIOS / SMB'; '445' = 'SMB (file sharing)'
    '1433' = 'SQL Server'; '3306' = 'MySQL'; '3389' = 'Remote Desktop'; '5432' = 'PostgreSQL'
    '5900' = 'VNC'; '5985' = 'WinRM (HTTP)'; '5986' = 'WinRM (HTTPS)'
}

$findings = New-Object System.Collections.Generic.List[object]
function Add-Finding([string]$Severity, [string]$Check, [string]$Rule, [string]$Detail) {
    $findings.Add([pscustomobject]@{ Severity = $Severity; Check = $Check; Rule = $Rule; Detail = $Detail })
}
function Test-Any($Value) { return (@($Value) | Where-Object { "$_" -eq 'Any' }).Count -gt 0 -or $null -eq $Value }

# 1 profiles (the active setting, Group Policy included)
foreach ($pr in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
    if ("$($pr.Enabled)" -eq 'False') {
        Add-Finding 'High' 'Firewall profile switched off' "$($pr.Name) profile" 'Every network of this type is unprotected. Switch the profile on.'
    }
    if ("$($pr.DefaultInboundAction)" -eq 'Allow') {
        Add-Finding 'High' 'Inbound allowed by default' "$($pr.Name) profile" 'Connections that no rule blocks are allowed. Set inbound connections to Block.'
    }
    if ("$($pr.LogBlocked)" -ne 'True') {
        Add-Finding 'Info' 'Dropped packets are not logged' "$($pr.Name) profile" 'Without the log you cannot see what the firewall blocks. Turn on "Log dropped packets".'
    }
}

# 2 rules - every filter read once, looked up by the rule's InstanceID
$ports = @{}; foreach ($f in @(Get-NetFirewallPortFilter -All)) { $ports[$f.InstanceID] = $f }
$apps = @{}; foreach ($f in @(Get-NetFirewallApplicationFilter -All)) { $apps[$f.InstanceID] = $f }
$addrs = @{}; foreach ($f in @(Get-NetFirewallAddressFilter -All)) { $addrs[$f.InstanceID] = $f }

foreach ($r in @(Get-NetFirewallRule -Enabled True)) {
    $p = $ports[$r.InstanceID]; $a = $apps[$r.InstanceID]; $d = $addrs[$r.InstanceID]
    $name = "$($r.DisplayName) ($($r.Direction), $($r.Profile))"
    $anyAddr = (-not $d) -or (Test-Any $d.RemoteAddress)
    $anyPort = (-not $p) -or (Test-Any $p.LocalPort)
    $anyProg = (-not $a) -or (Test-Any $a.Program)

    if ("$($r.Direction)" -eq 'Inbound' -and "$($r.Action)" -eq 'Allow') {
        $publicToo = "$($r.Profile)" -match 'Any|Public'
        if ($anyAddr -and $anyPort -and $anyProg) {
            Add-Finding 'High' 'Inbound rule allows everything' $name 'Any program, any port, any address. Limit it to the program, port and addresses that need it.'
        }
        elseif ($anyAddr -and $p) {
            foreach ($port in @($p.LocalPort)) {
                if ($AdminPorts.ContainsKey("$port")) {
                    $sev = if ($publicToo) { 'High' } else { 'Medium' }
                    Add-Finding $sev "$($AdminPorts["$port"]) allowed from any address" $name "Port $port is allowed from every address$(if ($publicToo) { ', also on Public networks' }). Limit Remote IP address to the addresses that need it, or use a VPN."
                }
            }
        }
    }

    # a rule for a program that is no longer there (stale after an uninstall or an update into a new folder)
    if (-not $anyProg) {
        foreach ($prog in @($a.Program)) {
            $exe = [Environment]::ExpandEnvironmentVariables("$prog")
            if ($exe -and $exe -ne 'System' -and -not $exe.Contains('*') -and [IO.Path]::IsPathRooted($exe) -and -not (Test-Path -LiteralPath $exe)) {
                Add-Finding 'Low' 'Rule for a program that does not exist' $name "$prog is not on this computer. Remove the rule, or update the path if the program moved."
            }
        }
    }
}

$order = @{ 'High' = 0; 'Medium' = 1; 'Low' = 2; 'Info' = 3 }
$list = @($findings | Sort-Object { $order[$_.Severity] }, Check, Rule)
if ($Quiet) { return $list }

if ($list.Count -eq 0) { Write-Host 'No findings.' -ForegroundColor Green }
foreach ($f in $list) {
    $color = switch ($f.Severity) { 'High' { 'Red' } 'Medium' { 'Yellow' } 'Low' { 'Cyan' } default { 'Gray' } }
    Write-Host ("[{0}] {1}: {2}" -f $f.Severity, $f.Check, $f.Rule) -ForegroundColor $color
    Write-Host ("        {0}" -f $f.Detail)
}
$n = @($list | Where-Object { $_.Severity -ne 'Info' }).Count
Write-Host ''
Write-Host "$n findings to look at. The rules only - check what is listening with Get-ListeningPrograms.ps1."
Write-Host 'Free tool by Coinetic AI Security - https://coinetic.io'
