<#
.SYNOPSIS
    Quick IOC check: hash a file and check IPs/domains against a
    known-bad list.

.DESCRIPTION
    Two checks an analyst runs dozens of times a day, in one place:

      1. SHA-256 hash of a file (Get-FileHash) and whether that hash
         appears in a supplied known-bad list.
      2. Whether a supplied IP address or domain appears in the same
         known-bad list.

    CROSS-PLATFORM. Uses only Get-FileHash and core PowerShell, so it
    runs on PowerShell 7 on Windows, Linux, and macOS. It is the one
    script in this folder that was executed on this Linux VM — see
    docs/TEST_RESULTS.md for the real output.

    The known-bad list is a plain text file, one indicator per line.
    Lines starting with '#' are comments. The list shipped in
    data/known_bad_iocs.txt is synthetic lab data, not real threat
    intelligence.

.PARAMETER FilePath
    File to hash. Optional.

.PARAMETER IPAddress
    IP address to check against the list. Optional.

.PARAMETER Domain
    Domain to check against the list. Optional.

.PARAMETER KnownBadList
    Path to the known-bad list. Default: data/known_bad_iocs.txt
    relative to the repository root (two levels up from this script).

.PARAMETER OutputPath
    Optional path for a JSON report. If omitted, results go to the
    console only.

.EXAMPLE
    .\Test-QuickIOC.ps1 -FilePath .\suspicious.exe
    .\Test-QuickIOC.ps1 -IPAddress 203.0.113.45 -Domain evil.example
#>
[CmdletBinding()]
param(
    [string]$FilePath = "",
    [string]$IPAddress = "",
    [string]$Domain = "",
    [string]$KnownBadList = "",
    [string]$OutputPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $KnownBadList) {
    $KnownBadList = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'data/known_bad_iocs.txt'
}

if (-not (Test-Path $KnownBadList)) {
    [Console]::Error.WriteLine("Known-bad list not found: $KnownBadList")
    exit 2
}

$badIndicators = @(Get-Content $KnownBadList | ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and -not $_.StartsWith('#') })

$result = [ordered]@{
    Generated   = (Get-Date).ToString('o')
    ListEntries = $badIndicators.Count
    Checks      = @()
}

if ($FilePath) {
    if (-not (Test-Path $FilePath)) {
        Write-Error "File not found: $FilePath"
        exit 2
    }
    $hash = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash
    $match = $badIndicators -contains $hash
    $result.Checks += [ordered]@{
        Type   = 'FileHashSHA256'
        Target = $FilePath
        Value  = $hash
        Match  = $match
        Verdict = if ($match) { 'KNOWN-BAD' } else { 'NOT-IN-LIST' }
    }
}

if ($IPAddress) {
    $match = $badIndicators -contains $IPAddress
    $result.Checks += [ordered]@{
        Type   = 'IPAddress'
        Target = $IPAddress
        Value  = $IPAddress
        Match  = $match
        Verdict = if ($match) { 'KNOWN-BAD' } else { 'NOT-IN-LIST' }
    }
}

if ($Domain) {
    $match = $badIndicators -contains $Domain.ToLower()
    $result.Checks += [ordered]@{
        Type   = 'Domain'
        Target = $Domain
        Value  = $Domain.ToLower()
        Match  = $match
        Verdict = if ($match) { 'KNOWN-BAD' } else { 'NOT-IN-LIST' }
    }
}

if ($result.Checks.Count -eq 0) {
    Write-Host "No checks requested. Use -FilePath, -IPAddress, or -Domain."
    exit 0
}

foreach ($check in $result.Checks) {
    Write-Host ("{0,-16} {1} -> {2}" -f $check.Type, $check.Value, $check.Verdict)
}

if ($OutputPath) {
    $result | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputPath -Encoding utf8
    Write-Host "Report written to $OutputPath"
}

# Exit 1 when anything matched, so this composes with automation.
if (@($result.Checks | Where-Object { $_.Match }).Count -gt 0) { exit 1 }
exit 0
