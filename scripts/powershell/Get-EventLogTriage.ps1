<#
.SYNOPSIS
    Windows event-log triage for the most common first-look SOC signals.

.DESCRIPTION
    Queries the Windows Security and PowerShell Operational logs for the
    last N hours and summarises four event types that show up in almost
    every incident review:

      4625  Failed logon (brute force / password spraying)
      7045  New service installed (persistence)
      4698  Scheduled task created (persistence)
      4104  PowerShell ScriptBlock logging (script execution review)

    Output is a JSON summary plus a short console table. All data is
    read-only; nothing is modified on the host.

    WINDOWS ONLY. Requires Get-WinEvent, which does not exist on
    PowerShell 7 on Linux/macOS. On a non-Windows host this script
    exits with a clear message instead of failing obscurely.

.PARAMETER Hours
    Look-back window in hours. Default 24.

.PARAMETER OutputPath
    Path for the JSON summary. Default: event-triage-<timestamp>.json
    in the current directory.

.EXAMPLE
    .\Get-EventLogTriage.ps1 -Hours 24
    .\Get-EventLogTriage.ps1 -Hours 72 -OutputPath C:\Temp\triage.json
#>
[CmdletBinding()]
param(
    [int]$Hours = 24,
    [string]$OutputPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) {
    [Console]::Error.WriteLine("Get-EventLogTriage.ps1 requires Windows: Get-WinEvent is not available on PowerShell 7 for Linux/macOS. Run this script on a Windows host.")
    exit 2
}

$startTime = (Get-Date).AddHours(-$Hours)
if (-not $OutputPath) {
    $OutputPath = "event-triage-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
}

$targets = @(
    @{ Id = 4625; Log = 'Security';                  Label = 'FailedLogon' }
    @{ Id = 7045; Log = 'System';                    Label = 'ServiceInstalled' }
    @{ Id = 4698; Log = 'Security';                  Label = 'ScheduledTaskCreated' }
    @{ Id = 4104; Log = 'Microsoft-Windows-PowerShell/Operational'; Label = 'ScriptBlock' }
)

$summary = [ordered]@{
    Host      = $env:COMPUTERNAME
    Generated = (Get-Date).ToString('o')
    WindowHours = $Hours
    From      = $startTime.ToString('o')
    Findings  = @()
}

foreach ($t in $targets) {
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName   = $t.Log
            Id        = $t.Id
            StartTime = $startTime
        } -ErrorAction Stop)
    } catch {
        Write-Warning "Could not read $($t.Log) event $($t.Id): $($_.Exception.Message)"
    }

    $finding = [ordered]@{
        EventId = $t.Id
        Log     = $t.Log
        Label   = $t.Label
        Count   = $events.Count
    }

    # 4625: break down the failures so a spray stands out immediately.
    if ($t.Id -eq 4625 -and $events.Count -gt 0) {
        $byUser = $events | Group-Object { $_.Properties[5].Value } |
            Sort-Object Count -Descending | Select-Object -First 5 |
            ForEach-Object { [ordered]@{ User = $_.Name; Count = $_.Count } }
        $byIp = $events | Group-Object { $_.Properties[19].Value } |
            Sort-Object Count -Descending | Select-Object -First 5 |
            ForEach-Object { [ordered]@{ SourceIp = $_.Name; Count = $_.Count } }
        $finding['TopTargetedUsers'] = @($byUser)
        $finding['TopSourceIps']     = @($byIp)
    }

    # 7045 / 4698: list what was installed / created, newest first.
    if (($t.Id -eq 7045 -or $t.Id -eq 4698) -and $events.Count -gt 0) {
        $finding['Recent'] = @($events | Select-Object -First 10 | ForEach-Object {
            [ordered]@{
                TimeCreated = $_.TimeCreated.ToString('o')
                Message     = ($_.Message -replace '\s+', ' ').Trim().Substring(0, [Math]::Min(200, $_.Message.Length))
            }
        })
    }

    # 4104: ScriptBlock text is the review surface; keep first 500 chars.
    if ($t.Id -eq 4104 -and $events.Count -gt 0) {
        $finding['Recent'] = @($events | Select-Object -First 10 | ForEach-Object {
            [ordered]@{
                TimeCreated = $_.TimeCreated.ToString('o')
                ScriptBlock = ($_.Message -replace '\s+', ' ').Trim().Substring(0, [Math]::Min(500, $_.Message.Length))
            }
        })
    }

    $summary.Findings += $finding
    Write-Host ("{0,-22} {1,6} events" -f $t.Label, $events.Count)
}

$summary | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputPath -Encoding utf8
Write-Host "Summary written to $OutputPath"
