<#PSScriptInfo
.VERSION 1.0.0
.GUID 5e0b7c38-1d9a-4a62-b4f7-8c2e60d1f935
.AUTHOR Coinetic AI Security - https://coinetic.io
.COMPANYNAME Coinetic AI Security
.COPYRIGHT (c) 2026 Coinetic AI Security - https://coinetic.io. MIT licence.
.TAGS Coinetic Windows WindowsServer Firewall WindowsFirewall FirewallManager Restore Import Rules
.LICENSEURI https://github.com/Coinetic-AI-Security/windows-firewall-manager/blob/main/LICENSE
.PROJECTURI https://github.com/Coinetic-AI-Security/windows-firewall-manager
.ICONURI https://coinetic.io/logo-192.png
.RELEASENOTES 1.0.0: restores a .wfw backup; backs up the current rules first; asks before it replaces anything.
#>

<#
.SYNOPSIS
    Restores Windows Firewall rules and settings from a .wfw backup - after backing up the current state first.

    Free tool by Coinetic AI Security - https://coinetic.io

.DESCRIPTION
    Uses the built-in "netsh advfirewall import", the same as "Import Policy..." in the Windows Firewall console.

    IMPORTANT: an import REPLACES all local firewall rules and profile settings with those in the file. Rules that
    are not in the file are gone afterwards. Rules from Group Policy are not affected.

    Before importing, the script saves the current state with Backup-FirewallRules.ps1 logic (netsh export) next
    to the file you restore, so you can go back. It asks for confirmation unless you add -Confirm:$false.

    Run it as administrator. Do not run it over a remote session whose connection depends on a rule that the
    backup does not contain.

.PARAMETER Path
    The .wfw file to restore.

.EXAMPLE
    .\Restore-FirewallRules.ps1 -Path "$env:USERPROFILE\Documents\FirewallBackup\firewall-SRV1-20261201-101500.wfw"

.EXAMPLE
    .\Restore-FirewallRules.ps1 -Path D:\Backups\srv1-firewall.wfw -WhatIf

.LINK
    https://coinetic.io

.LINK
    https://coinetic.io/manage-windows-firewall
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][string]$Path
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Please run this script in PowerShell as administrator.' }

$Path = [IO.Path]::GetFullPath($Path)
if (-not (Test-Path $Path)) { throw "File not found: $Path" }

if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Replace ALL local Windows Firewall rules and settings with $Path")) {
    # 1 the current state first, so this step can be undone
    $undo = Join-Path (Split-Path $Path -Parent) ("before-restore-$env:COMPUTERNAME-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.wfw')
    & netsh.exe advfirewall export "$undo" | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $undo)) { throw "Could not back up the current rules first (exit code $LASTEXITCODE) - nothing was changed." }
    Write-Host "Current rules saved to: $undo"

    # 2 the import (netsh prints a translated message; only its exit code is checked)
    & netsh.exe advfirewall import "$Path" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "netsh advfirewall import failed (exit code $LASTEXITCODE). To go back: .\Restore-FirewallRules.ps1 -Path `"$undo`"" }
    Write-Host "Restored: $Path"
    Write-Host "To undo:  .\Restore-FirewallRules.ps1 -Path `"$undo`""
    Write-Host 'Free tool by Coinetic AI Security - https://coinetic.io'
}
