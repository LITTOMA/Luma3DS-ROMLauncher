[CmdletBinding()]
param(
    [string]$FirmwareRoot,
    [string]$VersionPrefix,
    [string]$OutputPath
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
if ([string]::IsNullOrWhiteSpace($FirmwareRoot)) {
    $FirmwareRoot = Join-Path $repoRoot "analysis\firmware"
}

function ConvertFrom-HexString {
    param([Parameter(Mandatory)][string]$Hex)
    $bytes = [byte[]]::new($Hex.Length / 2)
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($Hex.Substring($index * 2, 2), 16)
    }
    return $bytes
}

function Find-BytePattern {
    param(
        [Parameter(Mandatory)][byte[]]$Data,
        [Parameter(Mandatory)][byte[]]$Pattern
    )
    $matches = [System.Collections.Generic.List[int]]::new()
    if ($Pattern.Length -eq 0 -or $Pattern.Length -gt $Data.Length) {
        return @()
    }
    for ($offset = 0; $offset -le $Data.Length - $Pattern.Length; $offset++) {
        $matched = $true
        for ($index = 0; $index -lt $Pattern.Length; $index++) {
            if ($Data[$offset + $index] -ne $Pattern[$index]) {
                $matched = $false
                break
            }
        }
        if ($matched) { $matches.Add($offset) }
    }
    return @($matches)
}

$patternGroups = [ordered]@{
    allocator = @(
        @{ variant = "legacy-2x"; hex = "30402DE90050A0E144009FE50CD04DE2004090E508008DE2581084E2040B00FA" },
        @{ variant = "legacy"; hex = "0000A0E101C08FE21CFF2FE110B50249" }
    )
    noopRelease = @(
        @{ variant = "legacy-2x"; hex = "7047002010B5" },
        @{ variant = "legacy"; hex = "7047FFFF04210160" }
    )
    openCapture = @(
        @{ variant = "legacy-2x"; hex = "0028089001D1184C0BE00200E16806A8" },
        @{ variant = "pre9"; hex = "0028039028D06520C000391806A80291" },
        @{ variant = "9x"; hex = "0028039026D04D20C000391806A80291" }
    )
    # The BL encodings immediately after these invariant prefixes move between builds.
    statePostInit = @(
        @{ variant = "legacy-2x"; hex = "071E0ADA0FA8" },
        @{ variant = "legacy"; hex = "051E13DA08A8" }
    )
    stateContinuation = @(
        @{ variant = "legacy-2x"; hex = "20680F9A3B990092020038AB0DA80196" },
        @{ variant = "legacy"; hex = "2268089C0A996D46D0C516A8" }
    )
    contentSizeCompare = @(
        @{ variant = "legacy-2x"; hex = "5040084300D01C4C0298002807D00168" },
        @{ variant = "early-r5"; hex = "4A40104300D0194C0299002903D0686A" },
        @{ variant = "late-r4"; hex = "7140084300D01A4F0299002903D0606A" }
    )
    contentCheck = @(
        # The stable function prefix begins six bytes before the two Thumb
        # instructions replaced by the runtime hook.
        @{ variant = "legacy-2x"; addressDelta = 6; hex = "FEB504001A480D00814201D91948FEBD" },
        @{ variant = "4x"; hex = "1C498D4201D91C48FEBD2830060003C8" },
        @{ variant = "9x"; hex = "19498D4201D919487CBD2830060003C8" }
    )
    digestHelper = @(
        @{ variant = "legacy-2x-single-mode"; hex = "F0B500278FB00D97456A416B040002A8" },
        @{ variant = "4x-single-mode"; hex = "F0B5002595B00395446A416B06000FA8" },
        @{ variant = "pre6"; hex = "F3B5002595B00395446A416B06000FA8" },
        @{ variant = "early"; hex = "F3B50600006897B0026F300004A99047" },
        @{ variant = "late"; hex = "F0B5040000680D00026F93B0200004A9" }
    )
    digestMode1 = @(
        @{ variant = "pre6"; hex = "FFF7B1FF10BDFFFF30B5406A87B00022" },
        @{ variant = "early"; hex = "FFF7A2FF10BDF0B50D00012191B02970" },
        @{ variant = "late"; hex = "FFF7A6FF10BDF0B50D0089B001212970" }
    )
    digestMode0 = @(
        @{ variant = "pre6"; hex = "FFF731FF10BD10B500F004F83C21EBF7" },
        @{ variant = "early"; hex = "FFF7E6FE10BD10B500F004F83C21EBF7" },
        @{ variant = "late"; hex = "FFF7F4FE10BD10B500F004F83C21EBF7" }
    )
}
$commandVariants = @(
    @{
        variant = "legacy-2x-15C-plus-shared"
        command46Delta = 0x244
        command45 = "34029FE5001094E5010050E16FF4FF1A"
        sharedOffset = 0x15C
        shared = "800018004001190040011A0080001B00"
        command46 = "74049FE5001094E5"
    },
    @{
        variant = "4x-1A0"
        span = 0x1A0
        command45 = "30089FE5001094E50080A0E3010050E1"
        command46 = "9C069FE5001094E504A0A0E3010050E1"
    },
    @{
        variant = "5x-8x-1A0"
        span = 0x1A0
        command45 = "38089FE5001094E50080A0E3010050E1"
        command46 = "A4069FE5001094E504A0A0E3010050E1"
    },
    @{
        variant = "early-1A8"
        span = 0x1A8
        command45 = "30189FE5002094E50080A0E3020051E1"
        command46 = "94069FE5001094E50470A0E3010050E1"
    },
    @{
        variant = "late-1A0"
        span = 0x1A0
        command45 = "F0089FE5001094E50080A0E3010050E1"
        command46 = "5C079FE5001094E50490A0E3010050E1"
    }
)
$backendPrefix = ConvertFrom-HexString "0202020240000000"
$backendSuffix = ConvertFrom-HexString "1C00000043000000"

$samples = Get-ChildItem -LiteralPath $FirmwareRoot -Directory | Where-Object {
    [string]::IsNullOrWhiteSpace($VersionPrefix) -or $_.Name.StartsWith($VersionPrefix)
} | ForEach-Object {
    $codePath = Join-Path $_.FullName "process9.bin"
    $reportPath = Join-Path $_.FullName "report.json"
    if (Test-Path -LiteralPath $codePath) {
        $baseAddress = [uint64]0x08028000
        if (Test-Path -LiteralPath $reportPath) {
            $report = Get-Content -Raw -LiteralPath $reportPath | ConvertFrom-Json
            if ($null -ne $report.artifacts.process9Code.baseAddress) {
                $baseAddress = [Convert]::ToUInt64(
                    ([string]$report.artifacts.process9Code.baseAddress).Replace("0x", ""), 16)
            }
        }
        [pscustomobject]@{
            Name = $_.Name
            CodePath = $codePath
            BaseAddress = $baseAddress
            Sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $codePath).Hash
        }
    }
}

$results = [System.Collections.Generic.List[object]]::new()
foreach ($family in ($samples | Group-Object Sha256 | Sort-Object Name)) {
    $representative = $family.Group[0]
    $data = [System.IO.File]::ReadAllBytes($representative.CodePath)
    $candidateMap = [ordered]@{}
    $variantMap = [ordered]@{}
    foreach ($entry in $patternGroups.GetEnumerator()) {
        $addresses = [System.Collections.Generic.List[string]]::new()
        $variants = [System.Collections.Generic.List[string]]::new()
        foreach ($pattern in $entry.Value) {
            foreach ($offset in (Find-BytePattern $data (ConvertFrom-HexString $pattern.hex))) {
                $addressDelta = if ($pattern.ContainsKey("addressDelta")) {
                    [int]$pattern.addressDelta
                } else {
                    0
                }
                $addresses.Add("0x$(($representative.BaseAddress + $offset + $addressDelta).ToString('X8'))")
                $variants.Add([string]$pattern.variant)
            }
        }
        $candidateMap[$entry.Key] = @($addresses)
        $variantMap[$entry.Key] = @($variants)
    }

    # Process9 4.x predates the shared helper plus two tiny mode wrappers used
    # by 5.x and later.  Its backend vtable points directly at a single helper
    # which hard-codes mode 1.  Derive that vtable cell from the unique helper
    # target rather than pretending that a second call site exists.
    $digestVtableAddresses = [System.Collections.Generic.List[string]]::new()
    foreach ($helperAddressText in @($candidateMap.digestHelper)) {
        $helperAddress = [Convert]::ToUInt32(
            ([string]$helperAddressText).Replace("0x", ""), 16)
        $thumbPointer = [BitConverter]::GetBytes([uint32]($helperAddress -bor 1))
        foreach ($offset in (Find-BytePattern $data $thumbPointer)) {
            $digestVtableAddresses.Add(
                "0x$(($representative.BaseAddress + $offset).ToString('X8'))")
        }
    }
    $candidateMap.digestVtableMode1 = @($digestVtableAddresses)
    $variantMap.digestVtableMode1 = @($digestVtableAddresses | ForEach-Object {
        "direct-helper-pointer"
    })

    $commandAddresses = [System.Collections.Generic.List[string]]::new()
    $commandKinds = [System.Collections.Generic.List[string]]::new()
    foreach ($commandVariant in $commandVariants) {
        $command45Start = ConvertFrom-HexString $commandVariant.command45
        $command46Start = ConvertFrom-HexString $commandVariant.command46
        foreach ($offset in (Find-BytePattern $data $command45Start)) {
            $command46Delta = if ($commandVariant.ContainsKey("command46Delta")) {
                [int]$commandVariant.command46Delta
            } else {
                [int]$commandVariant.span
            }
            $command46Offset = $offset + $command46Delta
            if ($command46Offset + $command46Start.Length -gt $data.Length) { continue }
            $sharedMatches = $true
            if ($commandVariant.ContainsKey("shared")) {
                $shared = ConvertFrom-HexString $commandVariant.shared
                $sharedOffset = $offset + [int]$commandVariant.sharedOffset
                $sharedMatches =
                    $sharedOffset + $shared.Length -le $data.Length -and
                    [System.Linq.Enumerable]::SequenceEqual(
                        [byte[]]$data[$sharedOffset..($sharedOffset + $shared.Length - 1)],
                        [byte[]]$shared)
            }
            if ($sharedMatches -and
                [System.Linq.Enumerable]::SequenceEqual(
                    [byte[]]$data[$command46Offset..($command46Offset + $command46Start.Length - 1)],
                    [byte[]]$command46Start)) {
                $commandAddresses.Add("0x$(($representative.BaseAddress + $offset).ToString('X8'))")
                $commandKinds.Add([string]$commandVariant.variant)
            }
        }
    }
    $candidateMap.command45 = @($commandAddresses)
    $variantMap.command45 = @($commandKinds)

    $backendCandidates = [System.Collections.Generic.List[string]]::new()
    foreach ($prefixOffset in (Find-BytePattern $data $backendPrefix)) {
        $zeroOffset = $prefixOffset + $backendPrefix.Length
        $suffixOffset = $zeroOffset + 0x80
        if ($suffixOffset + $backendSuffix.Length -gt $data.Length) { continue }
        $allZero = $true
        for ($index = 0; $index -lt 0x80; $index++) {
            if ($data[$zeroOffset + $index] -ne 0) { $allZero = $false; break }
        }
        if ($allZero -and [System.Linq.Enumerable]::SequenceEqual(
            [byte[]]$data[$suffixOffset..($suffixOffset + $backendSuffix.Length - 1)],
            [byte[]]$backendSuffix)) {
            $backendCandidates.Add("0x$(($representative.BaseAddress + $zeroOffset).ToString('X8'))")
        }
    }
    $candidateMap.backend = @($backendCandidates)
    $variantMap.backend = @($backendCandidates | ForEach-Object { "zero-80" })

    $commonKeys = @(
        "allocator", "noopRelease", "openCapture", "statePostInit",
        "stateContinuation", "contentSizeCompare", "contentCheck",
        "digestHelper", "command45", "backend"
    )
    $commonUnique = $true
    foreach ($key in $commonKeys) {
        if (@($candidateMap[$key]).Count -ne 1) {
            $commonUnique = $false
            break
        }
    }
    $standardDigest =
        @($candidateMap.digestMode1).Count -eq 1 -and
        @($candidateMap.digestMode0).Count -eq 1 -and
        @($candidateMap.digestVtableMode1).Count -eq 0
    $singleVtableDigest =
        @($candidateMap.digestMode1).Count -eq 0 -and
        @($candidateMap.digestMode0).Count -eq 0 -and
        @($candidateMap.digestVtableMode1).Count -eq 1
    $profileShape = if ($commonUnique -and $standardDigest) {
        "shared-helper-two-call-sites"
    } elseif ($commonUnique -and $singleVtableDigest) {
        "single-vtable-helper"
    } else {
        "partial-or-ambiguous"
    }
    $unique = $profileShape -ne "partial-or-ambiguous"
    $results.Add([pscustomobject]@{
        sha256 = $family.Name
        size = $data.Length
        samples = @($family.Group.Name | Sort-Object)
        representative = $representative.Name
        baseAddress = "0x$($representative.BaseAddress.ToString('X8'))"
        allCandidatesUnique = $unique
        profileShape = $profileShape
        candidates = [pscustomobject]$candidateMap
        variants = [pscustomobject]$variantMap
    })
}

foreach ($result in $results) {
    Write-Host ""
    Write-Host "$($result.representative)  $($result.sha256)  unique=$($result.allCandidatesUnique)"
    foreach ($property in $result.candidates.psobject.Properties) {
        $variant = @($result.variants.($property.Name)) -join ", "
        Write-Host ("  {0,-22} {1} [{2}]" -f $property.Name, (@($property.Value) -join ", "), $variant)
    }
}

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $absoluteOutput = [System.IO.Path]::GetFullPath($OutputPath)
    $parent = Split-Path -Parent $absoluteOutput
    if (-not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent | Out-Null
    }
    $results | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $absoluteOutput -Encoding utf8
    Write-Host ""
    Write-Host "Wrote $absoluteOutput"
}
