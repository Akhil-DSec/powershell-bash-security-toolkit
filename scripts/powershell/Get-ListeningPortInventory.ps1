<#
.SYNOPSIS
    Listening-port inventory with the owning process for a Windows host.

.DESCRIPTION
    Lists every listening TCP port, the process that owns it, and the
    process path, so an unexpected listener (or an unexpected binary
    behind a familiar port) is visible at a glance. Read-only.

    WINDOWS ONLY. Get-NetTCPConnection is a Windows-only cmdlet and
    does not exist on PowerShell 7 for Linux/macOS. On a non-Windows
    host this script exits with a clear message. The Linux equivalent
    in this repo is scripts/bash/linux_audit.sh (listening-ports section).

.PARAMETER OutputPath
    Path for the JSON report. Default:
    listening-ports-<timestamp>.json in the current directory.

.EXAMPLE
    .\Get-ListeningPortInventory.ps1
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) {
    [Console]::Error.WriteLine("Get-ListeningPortInventory.ps1 requires Windows: Get-NetTCPConnection is not available on PowerShell 7 for Linux/macOS. Run this script on a Windows host, or use scripts/bash/linux_audit.sh on Linux.")
    exit 2
}

if (-not $OutputPath) {
    $OutputPath = "listening-ports-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
}

$listeners = Get-NetTCPConnection -State Listen | ForEach-Object {
    $proc = $null
    try { $proc = Get-Process -Id $_.OwningProcess -ErrorAction Stop } catch { }
    [ordered]@{
        LocalAddress  = $_.LocalAddress.ToString()
        LocalPort     = $_.LocalPort
        OwningProcess = $_.OwningProcess
        ProcessName   = if ($proc) { $proc.ProcessName } else { $null }
        ProcessPath   = if ($proc) { $proc.Path } else { $null }
    }
} | Sort-Object LocalPort

$report = [ordered]@{
    Host      = $env:COMPUTERNAME
    Generated = (Get-Date).ToString('o')
    ListenerCount = $listeners.Count
    Listeners = $listeners
}

$report | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputPath -Encoding utf8

$listeners | Format-Table LocalPort, LocalAddress, ProcessName, ProcessPath -AutoSize | Out-String | Write-Host
Write-Host ("{0} listening TCP ports. Report written to {1}" -f $listeners.Count, $OutputPath)
