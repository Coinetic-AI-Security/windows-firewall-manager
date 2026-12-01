# Windows Firewall manager tools

**Free PowerShell tools to manage the built-in Windows Firewall:** list every rule in one table, back up and restore all rules, audit them for risky openings, and see which program listens on which port. For Windows Servers and PCs.

- **Built-in commands only.** The scripts use the NetSecurity PowerShell module and `netsh advfirewall` that come with Windows. Nothing to install.
- **Read-only, except restore.** Only `Restore-FirewallRules.ps1` changes the firewall - and it backs up the current state first and asks before it does anything.
- **Nothing leaves the machine.** No network calls, no telemetry. Short scripts you can read before you run them.
- **Any Windows language.** No translated text is parsed.
- **Free**, MIT licence.

## The tools

| Script | What it does |
|---|---|
| [`Get-FirewallRuleReport.ps1`](Get-FirewallRuleReport.ps1) | Every firewall rule in one row: on/off, direction, action, profiles, program, service, protocol, ports, remote addresses, group, and whether it comes from Group Policy. On screen, as CSV or as an HTML page. |
| [`Backup-FirewallRules.ps1`](Backup-FirewallRules.ps1) | Backs up all rules and profile settings to a `.wfw` file (the same format as *Export Policy* in the Windows Firewall console), plus a readable CSV of the rules next to it. |
| [`Restore-FirewallRules.ps1`](Restore-FirewallRules.ps1) | Restores a `.wfw` backup. Saves the current state first, so you can undo, and asks before it replaces anything (`-WhatIf` shows what would happen). |
| [`Find-RiskyFirewallRules.ps1`](Find-RiskyFirewallRules.ps1) | Audit: profiles switched off, inbound allowed by default, "allow everything" rules, Remote Desktop / SMB / WinRM / SQL Server and other admin ports allowed from any address, rules for programs that no longer exist, dropped packets not logged. |
| [`Get-ListeningPrograms.ps1`](Get-ListeningPrograms.ps1) | Which program listens on which TCP / UDP port - with the program path, and whether the port is open on all network cards or only on this computer. Like `netstat -ano`, but readable. |

## Quick start

Download the repository (green **Code** button > **Download ZIP**) or a single script, then open **PowerShell as administrator** in that folder:

```powershell
Get-ChildItem *.ps1 | Unblock-File

.\Find-RiskyFirewallRules.ps1                     # what to look at first
.\Get-FirewallRuleReport.ps1 -Enabled -Direction Inbound
.\Get-FirewallRuleReport.ps1 -Html "$env:USERPROFILE\Desktop\firewall-rules.html"
.\Get-ListeningPrograms.ps1 -Udp
.\Backup-FirewallRules.ps1                        # to Documents\FirewallBackup
.\Restore-FirewallRules.ps1 -Path "<backup>.wfw" -WhatIf
```

If your execution policy blocks scripts: `powershell -ExecutionPolicy Bypass -File .\Find-RiskyFirewallRules.ps1` (applies to this one run only).

For many Servers at once:

```powershell
Invoke-Command -ComputerName SRV1, SRV2 -FilePath .\Find-RiskyFirewallRules.ps1
Invoke-Command -ComputerName SRV1, SRV2 -FilePath .\Get-ListeningPrograms.ps1
```

## Requirements

Windows 8 / Windows Server 2012 or later (the NetSecurity module), Windows PowerShell 5.1 or PowerShell 7. Administrator rights for backup and restore, and to see rules from Group Policy.

## Limits

- The tools manage the **Windows** side. Whether a port is reachable from the internet also depends on your router, cloud security group or upstream firewall.
- A `.wfw` restore replaces **all local** rules - rules that are not in the backup are gone afterwards. Rules from Group Policy are not touched. Do not restore over a remote session whose connection depends on a rule the backup does not contain.
- The audit looks at the **rules**. It is a starting point, not a replacement for the [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) or the Microsoft Security Baselines.
- The scripts show the state at the moment you run them. They do not watch the firewall over time.

## Learn more

- [How to manage Windows Firewall: rules, backup, reset and audit](https://coinetic.io/manage-windows-firewall) - the guide these tools belong to
- [Blocked by Windows Firewall? See what is blocked and allow it](https://coinetic.io/windows-firewall-blocked)
- [Windows Server hardening checklist](https://coinetic.io/windows-server-hardening-checklist) and the matching [hardening check script](https://github.com/Coinetic-AI-Security/windows-hardening-tools)

## Watching the firewall around the clock

These scripts are snapshots. [Coinetic AI Security](https://coinetic.io) is a Windows Firewall manager that runs all the time: every connection live with the rule that decided it, password guessers and port scanners banned automatically, programs that ask before they connect out, and an AI security analyst that explains any log line in plain English. It works through the Windows Firewall that is already there, on Windows 7 to Server 2025.

---

Free tool by **Coinetic AI Security - https://coinetic.io** · MIT licence
