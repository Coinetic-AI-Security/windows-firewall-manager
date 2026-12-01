<#PSScriptInfo
.VERSION 1.0.0
.GUID 3d1c8f52-7b44-4e0a-9f6e-2a5d81c4b7e0
.AUTHOR Coinetic AI Security - https://coinetic.io
.COMPANYNAME Coinetic AI Security
.COPYRIGHT (c) 2026 Coinetic AI Security - https://coinetic.io. MIT licence.
.TAGS Coinetic Windows WindowsServer Firewall WindowsFirewall FirewallManager Rules Report Audit
.LICENSEURI https://github.com/Coinetic-AI-Security/windows-firewall-manager/blob/main/LICENSE
.PROJECTURI https://github.com/Coinetic-AI-Security/windows-firewall-manager
.ICONURI https://coinetic.io/logo-192.png
.RELEASENOTES 1.0.0: all Windows Firewall rules in one table - program, ports, addresses, profiles - as objects, CSV or HTML.
#>

<#
.SYNOPSIS
    Lists every Windows Firewall rule with its program, ports, addresses and profiles - on screen, as CSV or as HTML.

    Free tool by Coinetic AI Security - https://coinetic.io

.DESCRIPTION
    The Windows Firewall console shows ports, programs and addresses on separate tabs of each rule. This script puts
    all of it into one row per rule, so you can sort, filter and keep a record of your rules.

    The script CHANGES NOTHING. It only reads the rules with the built-in NetSecurity commands
    (Get-NetFirewallRule and its filters), so it works on every Windows display language.

    Run it as administrator to also see rules that come from Group Policy.

.PARAMETER Enabled
    Only rules that are switched on.

.PARAMETER Direction
    Inbound or Outbound only.

.PARAMETER Csv
    Also write the table to this CSV file.

.PARAMETER Html
    Also write the table to this HTML file (opens in any browser).

.PARAMETER Quiet
    Do not print the table; only return the objects.

.EXAMPLE
    .\Get-FirewallRuleReport.ps1 -Enabled -Direction Inbound

.EXAMPLE
    .\Get-FirewallRuleReport.ps1 -Html "$env:USERPROFILE\Desktop\firewall-rules.html"

.EXAMPLE
    .\Get-FirewallRuleReport.ps1 -Quiet | Where-Object { $_.Action -eq 'Allow' -and $_.RemoteAddress -eq 'Any' }

.LINK
    https://coinetic.io

.LINK
    https://coinetic.io/manage-windows-firewall
#>
[CmdletBinding()]
param(
    [switch]$Enabled,
    [ValidateSet('Inbound', 'Outbound')][string]$Direction,
    [string]$Csv,
    [string]$Html,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
    throw 'The NetSecurity module is missing. It is built into Windows 8 / Windows Server 2012 and later.'
}

function Join-Value($Value) {
    # filter properties are a string or a list of strings
    if ($null -eq $Value) { return '' }
    return (@($Value) | ForEach-Object { "$_" }) -join ', '
}

# Reading the filters of each rule one by one is slow with hundreds of rules - read every filter once and
# look them up by the rule's InstanceID.
Write-Verbose 'Reading rules and filters ...'
$rules = @(Get-NetFirewallRule)
$ports = @{}; foreach ($f in @(Get-NetFirewallPortFilter -All)) { $ports[$f.InstanceID] = $f }
$apps = @{}; foreach ($f in @(Get-NetFirewallApplicationFilter -All)) { $apps[$f.InstanceID] = $f }
$addrs = @{}; foreach ($f in @(Get-NetFirewallAddressFilter -All)) { $addrs[$f.InstanceID] = $f }
$svcs = @{}; foreach ($f in @(Get-NetFirewallServiceFilter -All)) { $svcs[$f.InstanceID] = $f }

$report = foreach ($r in $rules) {
    if ($Enabled -and "$($r.Enabled)" -ne 'True') { continue }
    if ($Direction -and "$($r.Direction)" -ne $Direction) { continue }
    $p = $ports[$r.InstanceID]; $a = $apps[$r.InstanceID]; $d = $addrs[$r.InstanceID]; $s = $svcs[$r.InstanceID]
    [pscustomobject]@{
        Name          = $r.DisplayName
        Enabled       = "$($r.Enabled)" -eq 'True'
        Direction     = "$($r.Direction)"
        Action        = "$($r.Action)"
        Profile       = "$($r.Profile)"
        Program       = if ($a) { Join-Value $a.Program } else { '' }
        Service       = if ($s) { Join-Value $s.Service } else { '' }
        Protocol      = if ($p) { Join-Value $p.Protocol } else { '' }
        LocalPort     = if ($p) { Join-Value $p.LocalPort } else { '' }
        RemotePort    = if ($p) { Join-Value $p.RemotePort } else { '' }
        RemoteAddress = if ($d) { Join-Value $d.RemoteAddress } else { '' }
        Group         = "$($r.DisplayGroup)"
        Source        = "$($r.PolicyStoreSourceType)"
        Id            = $r.Name
    }
}
$report = @($report | Sort-Object Direction, Name)

if ($Csv) {
    $report | Export-Csv -Path $Csv -NoTypeInformation -Encoding UTF8
    Write-Host "CSV written: $Csv"
}
if ($Html) {
    $title = "Windows Firewall rules - $env:COMPUTERNAME - $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
    $style = '<style>body{font-family:Segoe UI,Arial,sans-serif;font-size:13px}table{border-collapse:collapse}' +
             'th,td{border:1px solid #ccc;padding:3px 6px;text-align:left}th{background:#f0f0f0}</style>'
    $foot = '<p>Made with Get-FirewallRuleReport.ps1, a free tool by <a href="https://coinetic.io">Coinetic AI Security - https://coinetic.io</a></p>'
    $report | ConvertTo-Html -Title $title -Head $style -PreContent "<h2>$title</h2><p>$($report.Count) rules</p>" -PostContent $foot |
        Out-File -FilePath $Html -Encoding UTF8
    Write-Host "HTML written: $Html"
}
if (-not $Quiet -and -not $Csv -and -not $Html) {
    $report | Format-Table Name, Enabled, Direction, Action, Profile, Program, Protocol, LocalPort, RemoteAddress -AutoSize -Wrap | Out-Host
    Write-Host "$($report.Count) rules. Free tool by Coinetic AI Security - https://coinetic.io"
}
if ($Quiet) { $report }
