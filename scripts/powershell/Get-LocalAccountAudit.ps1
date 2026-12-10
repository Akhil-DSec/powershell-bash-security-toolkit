<#
.SYNOPSIS
    Local account audit for a Windows host.

.DESCRIPTION
    Lists every local account with its enabled/disabled state and
    password flags, flags accounts whose password never expires, and
    lists the members of the local Administrators group. Read-only;
    nothing is modified on the host.

    WINDOWS ONLY. Get-LocalUser / Get-LocalGroupMember are Windows-only
    cmdlets and do not exist on PowerShell 7 for Linux/macOS. On a
    non-Windows host this script exits with a clear message.

.PARAMETER OutputPath
    Path for the JSON report. Default:
    local-account-audit-<timestamp>.json in the current directory.

.EXAMPLE
    .\Get-LocalAccountAudit.ps1
    .\Get-LocalAccountAudit.ps1 -OutputPath C:\Temp\accounts.json
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) {
    [Console]::Error.WriteLine("Get-LocalAccountAudit.ps1 requires Windows: Get-LocalUser and Get-LocalGroupMember are not available on PowerShell 7 for Linux/macOS. Run this script on a Windows host.")
    exit 2
}

if (-not $OutputPath) {
    $OutputPath = "local-account-audit-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
}

$users = Get-LocalUser | ForEach-Object {
    [ordered]@{
        Name                 = $_.Name
        Enabled              = $_.Enabled
        PasswordNeverExpires = $_.PasswordNeverExpires
        PasswordExpired      = $_.PasswordExpired
        LastLogon            = if ($_.LastLogon) { $_.LastLogon.ToString('o') } else { $null }
        Description          = $_.Description
    }
}

$admins = Get-LocalGroupMember -Group 'Administrators' | ForEach-Object {
    [ordered]@{
        Name        = $_.Name
        ObjectClass = $_.ObjectClass
        PrincipalSource = $_.PrincipalSource.ToString()
    }
}

$report = [ordered]@{
    Host      = $env:COMPUTERNAME
    Generated = (Get-Date).ToString('o')
    TotalAccounts      = $users.Count
    EnabledAccounts    = @($users | Where-Object { $_.Enabled }).Count
    DisabledAccounts   = @($users | Where-Object { -not $_.Enabled }).Count
    PasswordNeverExpires = @($users | Where-Object { $_.PasswordNeverExpires } | ForEach-Object { $_.Name })
    Administrators     = @($admins | ForEach-Object { $_.Name })
    Accounts           = $users
    AdminGroupMembers  = $admins
}

$report | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputPath -Encoding utf8

Write-Host ("Accounts: {0} total, {1} enabled, {2} disabled" -f $report.TotalAccounts, $report.EnabledAccounts, $report.DisabledAccounts)
Write-Host ("Password never expires: {0}" -f ($report.PasswordNeverExpires -join ', '))
Write-Host ("Administrators: {0}" -f ($report.Administrators -join ', '))
Write-Host "Report written to $OutputPath"
