<#PSScriptInfo
.VERSION 1.0.0
.GUID 9a7e2b16-4c3d-4f58-8e21-6b0d93f5a4c7
.AUTHOR Coinetic AI Security - https://coinetic.io
.COMPANYNAME Coinetic AI Security
.COPYRIGHT (c) 2026 Coinetic AI Security - https://coinetic.io. MIT licence.
.TAGS Coinetic Windows WindowsServer Firewall WindowsFirewall FirewallManager Backup Export Rules
.LICENSEURI https://github.com/Coinetic-AI-Security/windows-firewall-manager/blob/main/LICENSE
.PROJECTURI https://github.com/Coinetic-AI-Security/windows-firewall-manager
.ICONURI https://coinetic.io/logo-192.png
.RELEASENOTES 1.0.0: backs up all Windows Firewall rules and settings to a .wfw file, plus a readable CSV next to it.
#>

<#
.SYNOPSIS
    Backs up all Windows Firewall rules and settings to a .wfw file (plus a readable CSV of the rules).

    Free tool by Coinetic AI Security - https://coinetic.io

.DESCRIPTION
    Uses the built-in "netsh advfirewall export", the same backup as "Export Policy..." in the Windows Firewall
    console. The .wfw file holds all rules and the profile settings and can be restored with
    Restore-FirewallRules.ps1 (or "Import Policy..." in the console).

    The .wfw file is binary. A CSV of the rules is written next to it, so you can see what the backup contains.

    Run it as administrator. The firewall itself is not changed.

.PARAMETER Path
    The .wfw file to write. Default: a dated file in the "FirewallBackup" folder of your Documents.

.PARAMETER NoCsv
    Do not write the readable CSV next to the backup.

.EXAMPLE
    .\Backup-FirewallRules.ps1

.EXAMPLE
    .\Backup-FirewallRules.ps1 -Path D:\Backups\srv1-firewall.wfw

.LINK
    https://coinetic.io

.LINK
    https://coinetic.io/manage-windows-firewall
#>
[CmdletBinding()]
param(
    [string]$Path,
    [switch]$NoCsv
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Please run this script in PowerShell as administrator.' }

if (-not $Path) {
    $dir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'FirewallBackup'
    $Path = Join-Path $dir ("firewall-$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.wfw')
}
$Path = [IO.Path]::GetFullPath($Path)
$folder = Split-Path $Path -Parent
if (-not (Test-Path $folder)) { New-Item -ItemType Directory -Path $folder | Out-Null }
if (Test-Path $Path) { throw "The file already exists: $Path" }

# netsh prints a translated message; only its exit code and the file are checked
& netsh.exe advfirewall export "$Path" | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $Path)) { throw "netsh advfirewall export failed (exit code $LASTEXITCODE)." }
Write-Host "Backup written: $Path ($([math]::Round((Get-Item $Path).Length / 1KB)) KB)"

if (-not $NoCsv -and (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
    $csv = [IO.Path]::ChangeExtension($Path, '.csv')
    $ports = @{}; foreach ($f in @(Get-NetFirewallPortFilter -All)) { $ports[$f.InstanceID] = $f }
    $apps = @{}; foreach ($f in @(Get-NetFirewallApplicationFilter -All)) { $apps[$f.InstanceID] = $f }
    Get-NetFirewallRule | ForEach-Object {
        $p = $ports[$_.InstanceID]; $a = $apps[$_.InstanceID]
        [pscustomobject]@{
            Name      = $_.DisplayName
            Enabled   = "$($_.Enabled)"
            Direction = "$($_.Direction)"
            Action    = "$($_.Action)"
            Profile   = "$($_.Profile)"
            Program   = if ($a) { (@($a.Program) -join ', ') } else { '' }
            Protocol  = if ($p) { (@($p.Protocol) -join ', ') } else { '' }
            LocalPort = if ($p) { (@($p.LocalPort) -join ', ') } else { '' }
        }
    } | Sort-Object Direction, Name | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    Write-Host "Readable list:  $csv"
}
Write-Host 'Restore with: .\Restore-FirewallRules.ps1 -Path "<the .wfw file>"'
Write-Host 'Free tool by Coinetic AI Security - https://coinetic.io'
