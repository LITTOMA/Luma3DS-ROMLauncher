[CmdletBinding()]
param(
    [string]$FirmwareRoot,
    [string]$VersionPrefix = "11.",
    [switch]$Detailed
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
if ([string]::IsNullOrWhiteSpace($FirmwareRoot)) {
    $FirmwareRoot = Join-Path $repoRoot "analysis\firmware"
}
$FirmwareRoot = [System.IO.Path]::GetFullPath($FirmwareRoot)
Import-Module (Join-Path $PSScriptRoot "Process9ProfileMatrix.psm1") -Force

if (-not (Test-Path -LiteralPath $FirmwareRoot -PathType Container)) {
    throw "Firmware root does not exist: $FirmwareRoot"
}

$samples = @(Get-ChildItem -LiteralPath $FirmwareRoot -Directory | Where-Object {
    $_.Name.StartsWith($VersionPrefix, [StringComparison]::Ordinal)
} | Sort-Object Name)
if ($samples.Count -eq 0) {
    throw "No Process9 sample directories beginning with '$VersionPrefix' under $FirmwareRoot"
}

$rows = [System.Collections.Generic.List[object]]::new()
foreach ($sample in $samples) {
    $match = [regex]::Match($sample.Name, "^(?<version>[^-]+-[^-]+)-(?<region>[A-Z]+)-(?<model>OLD|NEW)$")
    $codePath = Join-Path $sample.FullName "process9.bin"
    $exheaderPath = Join-Path $sample.FullName "process9.exheader"
    $reportPath = Join-Path $sample.FullName "report.json"
    $failure = $null
    $profile = $null
    try {
        if (-not $match.Success) { throw "Directory name is not <version>-<region>-<model>" }
        if (-not (Test-Path -LiteralPath $codePath -PathType Leaf)) { throw "process9.bin is missing" }
        if (Test-Path -LiteralPath $exheaderPath -PathType Leaf) {
            $exheader = [System.IO.File]::ReadAllBytes($exheaderPath)
            if ($exheader.Length -lt 0x1C) { throw "process9.exheader is shorter than 0x1C bytes" }
            $baseAddress = [uint64][BitConverter]::ToUInt32($exheader, 0x10)
        } elseif (Test-Path -LiteralPath $reportPath -PathType Leaf) {
            $savedReport = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
            $baseText = [string]$savedReport.artifacts.process9Code.baseAddress
            if ($baseText -notmatch '^0x[0-9A-Fa-f]{8}$') {
                throw "report.json has no valid Process9 base address"
            }
            $baseAddress = [Convert]::ToUInt64($baseText.Substring(2), 16)
        } else {
            throw "neither process9.exheader nor report.json is available for the base address"
        }
        $code = [System.IO.File]::ReadAllBytes($codePath)
        $profile = Test-Process9ProfileMatrix -Code $code -BaseAddress $baseAddress -RequestedVersion $match.Groups['version'].Value -RequestedModel $match.Groups['model'].Value
        if (-not $profile.uniqueMatch) {
            throw "fail-closed: expected exactly one descriptor match, found $($profile.matchCount)"
        }
        if (-not $profile.runtimePatchAvailable) {
            throw "matched descriptor does not agree with the sample model"
        }
    } catch {
        $failure = $_.Exception.Message
    }

    $rows.Add([pscustomobject]@{
        Sample = $sample.Name
        Profile = if ($null -ne $profile) { $profile.name } else { $null }
        Matches = if ($null -ne $profile) { $profile.matchCount } else { 0 }
        Status = if ($null -eq $failure) { "PASS" } else { "FAIL" }
        Detail = $failure
        ProfileResult = $profile
    })
}

$rows | Select-Object Sample, Profile, Matches, Status, Detail | Format-Table -AutoSize
$passed = @($rows | Where-Object Status -eq "PASS")
$failed = @($rows | Where-Object Status -eq "FAIL")
Write-Host ("Profile matrix: {0}/{1} passed; {2} failed." -f $passed.Count, $rows.Count, $failed.Count)
if ($passed.Count -gt 0) {
    Write-Host "Profile counts:"
    $passed | Group-Object Profile | Sort-Object Name | ForEach-Object {
        Write-Host ("  {0}: {1}" -f $_.Name, $_.Count)
    }
}
if ($Detailed -and $failed.Count -gt 0) {
    foreach ($row in $failed) {
        Write-Host "Failed checks for $($row.Sample):"
        if ($null -ne $row.ProfileResult) {
            $row.ProfileResult.candidates | Where-Object { -not $_.matched } | ForEach-Object {
                $failedChecks = @($_.checks | Where-Object { -not $_.matched } | ForEach-Object name) -join ", "
                Write-Host ("  {0}: {1}" -f $_.name, $failedChecks)
            }
        }
    }
}
if ($failed.Count -ne 0) { exit 1 }
