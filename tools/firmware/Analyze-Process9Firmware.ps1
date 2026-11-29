[CmdletBinding()]
param(
    [string]$Version = "11.17.0-50",
    [string]$ReleaseTag,
    [ValidateSet("E", "U", "J", "K", "T", "C")]
    [string]$Region = "E",
    [ValidateSet("OLD", "NEW")]
    [string]$Model = "OLD",
    [string]$Repository = "THZoria/3DS_Firmware",
    [string]$AssetName,
    [string]$AssetUrl,
    [string]$FirmwareZip,
    [string]$GameCardRom,
    [string]$ThreeDsTool,
    [Nullable[uint16]]$CdnTitleVersion,
    [string]$ExpectedCdnTmdSha256,
    [string]$OutputRoot,
    [string]$ToolCache,
    [string]$DockerImage = "luma3ds-build:rawimg-trace",
    [switch]$RunGhidra,
    [string]$GhidraHome,
    [switch]$KeepWork,
    [switch]$KeepIntermediateArtifacts,
    [switch]$RequireProfileMatch
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

$script:UserAgent = "Luma3DS-Process9-Firmware-Analyzer/1.0"
$script:CtrToolTag = "ctrtool-v1.3.0"
$script:CtrToolAsset = "ctrtool-v1.3.0-win_x64.zip"
$script:CtrToolArchiveSha256 = "8031DFF3BE72D0ADB250FAE1F969F27627E12A89EBC6DD074A15A75F87DDC949"
$script:CtrToolExeSha256 = "79021F283B2199950EB22CF3C459806B9C8AAAF68F65C80100107D3454A1C224"
$script:Process9BaseDefault = [uint64]0x08028000
$script:KnownNativeFirmCdnTmdSha256 = @{
    # OLD NATIVE_FIRM v5647, system 3.0.0.  Pin the signed TMD because the
    # historical Nintendo CDN is reachable only over unauthenticated HTTP.
    "0004013800000002:5647" = "7A5C3B8DB6F603DBD04A0CC4AA204797AE314E3C055501609851D28B40E30971"
}
$script:KnownCdnProcess9Equivalents = @{
    # Initial retail SAFE_MODE_FIRM revisions are byte-identical to the
    # matching NATIVE_FIRM except for FIRM core-version fields.  Nintendo's
    # CDN no longer serves NATIVE_FIRM content 00000018, while the signed
    # SAFE_MODE_FIRM v5632 content remains available.  Process9 is therefore
    # extracted from the pinned equivalent container, with both signed TMD
    # identities retained in report.json.
    "0004013800000002:5647" = @{
        SourceTitleId = "0004013800000003"
        SourceTitleVersion = [uint16]5632
        SourceTmdSha256 = "0014A046B533B41E13E51962D871CFA29756E9BB3B135431220118F48213478E"
        Relation = "initial SAFE_MODE_FIRM differs from NATIVE_FIRM only in FIRM core-version fields"
    }
}

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
Import-Module (Join-Path $PSScriptRoot "Process9ProfileMatrix.psm1") -Force
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path $repoRoot "analysis\firmware"
}
if ([string]::IsNullOrWhiteSpace($ReleaseTag)) {
    $ReleaseTag = $Version
}
if ([string]::IsNullOrWhiteSpace($ToolCache)) {
    $ToolCache = Join-Path $env:LOCALAPPDATA "Luma3DS-FirmwareTools"
}
if ([string]::IsNullOrWhiteSpace($AssetName)) {
    $AssetName = "$Version$Region-$Model.zip"
}
if ([string]::IsNullOrWhiteSpace($GhidraHome)) {
    if (-not [string]::IsNullOrWhiteSpace($env:GHIDRA_HOME)) {
        $GhidraHome = $env:GHIDRA_HOME
    }
}

function Write-Step {
    param([Parameter(Mandatory)][string]$Message)
    Write-Host "[process9] $Message"
}

function Get-Sha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Get-GameCardUpdateIdentity {
    param([Parameter(Mandatory)][string]$Path)

    $stream = [System.IO.File]::Open(
        $Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite)
    try {
        if ($stream.Length -lt 0x330) {
            throw "Game-card image is shorter than the NCSD card-info header"
        }
        $header = [byte[]]::new(0x330)
        if ($stream.Read($header, 0, $header.Length) -ne $header.Length -or
            [System.Text.Encoding]::ASCII.GetString($header, 0x100, 4) -ne "NCSD") {
            throw "Game-card image has no valid NCSD header"
        }

        $titleId = [BitConverter]::ToUInt64($header, 0x320)
        $titleIdText = "{0:X16}" -f $titleId
        $titleVersion = [BitConverter]::ToUInt16($header, 0x328)
        $major = ($titleVersion -shr 10) -band 0x3F
        $minor = ($titleVersion -shr 4) -band 0x3F
        $micro = $titleVersion -band 0x0F
        $regions = @{
            "000400DB00017102" = "E"
            "000400DB00017202" = "J"
            "000400DB00017302" = "U"
            "000400DB00017402" = "C"
            "000400DB00017502" = "K"
            "000400DB00017602" = "T"
        }
        if (-not $regions.ContainsKey($titleIdText)) {
            throw "Unsupported or missing card-update CVer title ID: $titleIdText"
        }
        return [pscustomobject]@{
            cverTitleId = $titleIdText
            cverTitleVersion = [uint16]$titleVersion
            cverDecodedTmd = "$major.$minor.$micro"
            cverDisplayCore = "$major.$minor.0"
            region = $regions[$titleIdText]
        }
    } finally {
        $stream.Dispose()
    }
}

function Get-CiaTmdTitleVersion {
    param([Parameter(Mandatory)][string]$Path)

    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $reader = [System.IO.BinaryReader]::new($stream)
        if ($stream.Length -lt 0x20) { throw "CIA header is truncated: $Path" }
        $headerSize = [uint64]$reader.ReadUInt32()
        [void]$reader.ReadUInt32()
        $certificateSize = [uint64]$reader.ReadUInt32()
        $ticketSize = [uint64]$reader.ReadUInt32()
        $tmdSize = [uint64]$reader.ReadUInt32()
        function Align-CiaSection([uint64]$Value) {
            return [uint64]([Math]::Ceiling($Value / 64.0) * 64)
        }
        $certificateOffset = Align-CiaSection $headerSize
        $ticketOffset = Align-CiaSection ($certificateOffset + $certificateSize)
        $tmdOffset = Align-CiaSection ($ticketOffset + $ticketSize)
        if ($tmdSize -lt 0xA0 -or $tmdOffset + $tmdSize -gt [uint64]$stream.Length) {
            throw "CIA TMD range is invalid: $Path"
        }
        $stream.Position = $tmdOffset
        $signatureBytes = [byte[]]::new(4)
        if ($stream.Read($signatureBytes, 0, 4) -ne 4) { throw "CIA TMD signature is truncated" }
        $signatureType =
            ([uint32]$signatureBytes[0] -shl 24) -bor
            ([uint32]$signatureBytes[1] -shl 16) -bor
            ([uint32]$signatureBytes[2] -shl 8) -bor
            [uint32]$signatureBytes[3]
        $signatureBlockSize = switch ($signatureType) {
            0x00010003 { [uint64]0x240 }
            0x00010004 { [uint64]0x140 }
            0x00010005 { [uint64]0x80 }
            default { throw ("Unsupported TMD signature type 0x{0:X8}" -f $signatureType) }
        }
        $versionOffset = $tmdOffset + $signatureBlockSize + 0x9C
        if ($versionOffset + 2 -gt [uint64]$stream.Length) { throw "CIA TMD title version is truncated" }
        $stream.Position = $versionOffset
        $versionBytes = [byte[]]::new(2)
        [void]$stream.Read($versionBytes, 0, 2)
        return [uint16](([uint16]$versionBytes[0] -shl 8) -bor [uint16]$versionBytes[1])
    } finally {
        $stream.Dispose()
    }
}

function Read-BigEndianUInt16 {
    param([Parameter(Mandatory)][byte[]]$Data, [Parameter(Mandatory)][int]$Offset)
    if ($Offset -lt 0 -or $Offset + 2 -gt $Data.Length) { throw "Big-endian UInt16 is out of range" }
    return [uint16](([uint16]$Data[$Offset] -shl 8) -bor [uint16]$Data[$Offset + 1])
}

function Read-BigEndianUInt32 {
    param([Parameter(Mandatory)][byte[]]$Data, [Parameter(Mandatory)][int]$Offset)
    if ($Offset -lt 0 -or $Offset + 4 -gt $Data.Length) { throw "Big-endian UInt32 is out of range" }
    return [uint32](
        ([uint32]$Data[$Offset] -shl 24) -bor
        ([uint32]$Data[$Offset + 1] -shl 16) -bor
        ([uint32]$Data[$Offset + 2] -shl 8) -bor
        [uint32]$Data[$Offset + 3])
}

function Get-HexSlice {
    param(
        [Parameter(Mandatory)][byte[]]$Data,
        [Parameter(Mandatory)][int]$Offset,
        [Parameter(Mandatory)][int]$Length
    )
    if ($Offset -lt 0 -or $Length -lt 0 -or $Offset + $Length -gt $Data.Length) {
        throw "Hex slice is out of range"
    }
    return -join ($Data[$Offset..($Offset + $Length - 1)] | ForEach-Object { $_.ToString("X2") })
}

function Get-TmdMetadata {
    param([Parameter(Mandatory)][string]$Path)

    $data = [System.IO.File]::ReadAllBytes($Path)
    if ($data.Length -lt 4) { throw "TMD is truncated: $Path" }
    $signatureType = Read-BigEndianUInt32 -Data $data -Offset 0
    $signatureBlockSize = switch ($signatureType) {
        0x00010003 { 0x240 }
        0x00010004 { 0x140 }
        0x00010005 { 0x80 }
        default { throw ("Unsupported TMD signature type 0x{0:X8}" -f $signatureType) }
    }
    $body = $signatureBlockSize
    $titleId = Get-HexSlice -Data $data -Offset ($body + 0x4C) -Length 8
    $titleVersion = Read-BigEndianUInt16 -Data $data -Offset ($body + 0x9C)
    $contentCount = Read-BigEndianUInt16 -Data $data -Offset ($body + 0x9E)
    if ($contentCount -eq 0 -or $contentCount -gt 64) {
        throw "TMD content count is invalid: $contentCount"
    }
    $recordsOffset = $body + 0xC4 + 64 * 0x24
    $contents = @(
        for ($index = 0; $index -lt $contentCount; $index++) {
            $offset = $recordsOffset + $index * 0x30
            if ($offset + 0x30 -gt $data.Length) { throw "TMD content records are truncated" }
            $sizeHigh = [uint64](Read-BigEndianUInt32 -Data $data -Offset ($offset + 8))
            $sizeLow = [uint64](Read-BigEndianUInt32 -Data $data -Offset ($offset + 12))
            [pscustomobject]@{
                id = Read-BigEndianUInt32 -Data $data -Offset $offset
                index = Read-BigEndianUInt16 -Data $data -Offset ($offset + 4)
                type = Read-BigEndianUInt16 -Data $data -Offset ($offset + 6)
                size = ($sizeHigh -shl 32) -bor $sizeLow
                sha256 = Get-HexSlice -Data $data -Offset ($offset + 16) -Length 32
            }
        }
    )
    return [pscustomobject]@{
        titleId = $titleId
        titleVersion = $titleVersion
        contentCount = $contentCount
        contents = $contents
    }
}

function Get-TicketTitleKey {
    param(
        [Parameter(Mandatory)][string]$CtrTool,
        [Parameter(Mandatory)][string]$TicketPath,
        [Parameter(Mandatory)][string]$ExpectedTitleId
    )
    $output = & $CtrTool -t tik $TicketPath 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "ctrtool could not parse CDN ticket" }
    $titleIdMatch = [regex]::Match($output, "(?m)^\|- TitleId:\s+([0-9A-Fa-f]{16})\s*$")
    $keyMatch = [regex]::Match($output, "decrypted:\s*([0-9A-Fa-f]{32})")
    if (-not $titleIdMatch.Success -or
        $titleIdMatch.Groups[1].Value.ToUpperInvariant() -ne $ExpectedTitleId) {
        throw "CDN ticket TitleID does not match $ExpectedTitleId"
    }
    if (-not $keyMatch.Success) { throw "ctrtool did not expose a decrypted CDN title key" }
    return Convert-HexBytes -Hex $keyMatch.Groups[1].Value
}

function ConvertFrom-CdnContentEncryption {
    param(
        [Parameter(Mandatory)][string]$InputPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][byte[]]$TitleKey,
        [Parameter(Mandatory)][uint16]$ContentIndex
    )
    $encrypted = [System.IO.File]::ReadAllBytes($InputPath)
    if (($encrypted.Length -band 0xF) -ne 0) { throw "CDN content size is not AES-block aligned" }
    $iv = [byte[]]::new(16)
    $iv[0] = [byte]($ContentIndex -shr 8)
    $iv[1] = [byte]($ContentIndex -band 0xFF)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.KeySize = 128
        $aes.BlockSize = 128
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aes.Key = $TitleKey
        $aes.IV = $iv
        $decryptor = $aes.CreateDecryptor()
        try {
            $decrypted = $decryptor.TransformFinalBlock($encrypted, 0, $encrypted.Length)
            [System.IO.File]::WriteAllBytes($OutputPath, $decrypted)
        } finally {
            $decryptor.Dispose()
        }
    } finally {
        $aes.Dispose()
    }
}

function Invoke-NativeTool {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(Mandatory)][string[]]$Arguments,
        [string]$WorkingDirectory
    )

    $oldLocation = Get-Location
    try {
        if (-not [string]::IsNullOrWhiteSpace($WorkingDirectory)) {
            Set-Location -LiteralPath $WorkingDirectory
        }
        & $FilePath @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "Command failed with exit code ${LASTEXITCODE}: $FilePath $($Arguments -join ' ')"
        }
    } finally {
        Set-Location -LiteralPath $oldLocation.Path
    }
}

function Get-ByteArrayFromStream {
    param([Parameter(Mandatory)][System.IO.Stream]$Stream)
    $memory = [System.IO.MemoryStream]::new()
    try {
        $Stream.CopyTo($memory)
        return $memory.ToArray()
    } finally {
        $memory.Dispose()
    }
}

function Get-Crc32 {
    param([Parameter(Mandatory)][byte[]]$Data)
    [long]$crc = 0xFFFFFFFFL
    foreach ($octet in $Data) {
        $crc = ($crc -bxor [long]$octet) -band 0xFFFFFFFFL
        for ($bit = 0; $bit -lt 8; $bit++) {
            if (($crc -band 1) -ne 0) {
                $crc = (($crc -shr 1) -bxor 0xEDB88320L) -band 0xFFFFFFFFL
            } else {
                $crc = ($crc -shr 1) -band 0xFFFFFFFFL
            }
        }
    }
    return [uint32](($crc -bxor 0xFFFFFFFFL) -band 0xFFFFFFFFL)
}

function New-AnalyzerHttpClient {
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $true
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd($script:UserAgent)
    $client.Timeout = [TimeSpan]::FromMinutes(5)
    return $client
}

function Save-HttpFileWithRetry {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$Destination,
        [int]$Attempts = 4
    )
    $temporary = "$Destination.partial"
    $lastError = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        $client = New-AnalyzerHttpClient
        try {
            if (Test-Path -LiteralPath $temporary) {
                Remove-Item -LiteralPath $temporary -Force
            }
            $response = $client.GetAsync($Uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try {
                if (-not $response.IsSuccessStatusCode) {
                    throw "HTTP $([int]$response.StatusCode)"
                }
                $input = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                $output = [System.IO.File]::Create($temporary)
                try {
                    $input.CopyTo($output)
                    $output.Flush()
                } finally {
                    $output.Dispose()
                    $input.Dispose()
                }
            } finally {
                $response.Dispose()
            }
            Move-Item -LiteralPath $temporary -Destination $Destination -Force
            return
        } catch {
            $lastError = $_
            if ($attempt -lt $Attempts) {
                Start-Sleep -Seconds $attempt
            }
        } finally {
            $client.Dispose()
        }
    }
    if (Test-Path -LiteralPath $temporary) {
        Remove-Item -LiteralPath $temporary -Force
    }
    throw "Failed to download $Uri after $Attempts attempts: $lastError"
}

function Invoke-RestJsonWithRetry {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$Attempts = 4
    )
    $lastError = $null
    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        try {
            return Invoke-RestMethod -Uri $Uri -Headers @{ "User-Agent" = $script:UserAgent }
        } catch {
            $lastError = $_
            if ($attempt -lt $Attempts) {
                Start-Sleep -Seconds $attempt
            }
        }
    }
    throw "Failed to request $Uri after $Attempts attempts: $lastError"
}

function Get-RemoteFileLength {
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Uri
    )
    $lastError = $null
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Head, $Uri)
        try {
            $response = $Client.SendAsync($request).GetAwaiter().GetResult()
            try {
                if (-not $response.IsSuccessStatusCode) {
                    throw "HEAD failed for ${Uri}: HTTP $([int]$response.StatusCode)"
                }
                $contentLength = $response.Content.Headers.ContentLength
                if ($null -eq $contentLength) {
                    throw "Server did not return Content-Length for $Uri"
                }
                return [int64]$contentLength
            } finally {
                $response.Dispose()
            }
        } catch {
            $lastError = $_
            if ($attempt -lt 4) {
                Start-Sleep -Seconds $attempt
            }
        } finally {
            $request.Dispose()
        }
    }
    throw "Failed to determine remote file length after 4 attempts: $lastError"
}

function Get-RemoteRange {
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][int64]$Start,
        [Parameter(Mandatory)][int64]$End
    )
    if ($Start -lt 0 -or $End -lt $Start) {
        throw "Invalid HTTP byte range $Start-$End"
    }

    $lastError = $null
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $Uri)
        $request.Headers.Range = [System.Net.Http.Headers.RangeHeaderValue]::new(
            [Nullable[int64]]$Start,
            [Nullable[int64]]$End)
        try {
            $response = $Client.SendAsync($request).GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -ne 206) {
                    throw "Server did not honor Range $Start-$End for $Uri (HTTP $([int]$response.StatusCode))"
                }
                $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                $expected = $End - $Start + 1
                if ($bytes.LongLength -ne $expected) {
                    throw "Range $Start-$End returned $($bytes.LongLength) bytes instead of $expected"
                }
                return $bytes
            } finally {
                $response.Dispose()
            }
        } catch {
            $lastError = $_
            if ($attempt -lt 4) {
                Start-Sleep -Seconds $attempt
            }
        } finally {
            $request.Dispose()
        }
    }
    throw "Failed to read Range $Start-$End after 4 attempts: $lastError"
}

function Find-ZipEocdOffset {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    for ($offset = $Bytes.Length - 22; $offset -ge 0; $offset--) {
        if ($Bytes[$offset] -eq 0x50 -and $Bytes[$offset + 1] -eq 0x4B -and
            $Bytes[$offset + 2] -eq 0x05 -and $Bytes[$offset + 3] -eq 0x06) {
            return $offset
        }
    }
    throw "ZIP end-of-central-directory record was not found"
}

function Get-ZipString {
    param(
        [Parameter(Mandatory)][byte[]]$Bytes,
        [Parameter(Mandatory)][int]$Offset,
        [Parameter(Mandatory)][int]$Length,
        [Parameter(Mandatory)][bool]$Utf8
    )
    $encoding = if ($Utf8) { [System.Text.Encoding]::UTF8 } else { [System.Text.Encoding]::ASCII }
    return $encoding.GetString($Bytes, $Offset, $Length)
}

function Test-CiaMemberTitleId {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$TitleId
    )

    # Update archives use several filename conventions.  Recent sets usually
    # store "<titleId>.cia", while early legit-CIA sets append product-code,
    # content-ID, and signature markers.  Match the complete 16-hex title ID
    # at the start of the basename, then require a CIA suffix; never use a
    # substring match that could select another title accidentally.
    $fileName = [System.IO.Path]::GetFileName($Name.Replace("/", "\"))
    $pattern = "(?i)^$([regex]::Escape($TitleId))(?:\.cia|[ .(].*\.cia)$"
    return [regex]::IsMatch($fileName, $pattern)
}

function Get-RemoteZipEntries {
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][int64]$Length
    )
    $tailLength = [Math]::Min([int64]131072, $Length)
    $tailStart = $Length - $tailLength
    $tail = Get-RemoteRange -Client $Client -Uri $Uri -Start $tailStart -End ($Length - 1)
    $eocd = Find-ZipEocdOffset -Bytes $tail
    $entryCount = [BitConverter]::ToUInt16($tail, $eocd + 10)
    $centralSize = [BitConverter]::ToUInt32($tail, $eocd + 12)
    $centralOffset = [BitConverter]::ToUInt32($tail, $eocd + 16)
    if ($entryCount -eq 0xFFFF -or $centralSize -eq 0xFFFFFFFF -or $centralOffset -eq 0xFFFFFFFF) {
        throw "Zip64 firmware archives are not supported"
    }
    if ([int64]$centralOffset + [int64]$centralSize -gt $Length) {
        throw "ZIP central directory lies outside the remote file"
    }

    $central = Get-RemoteRange -Client $Client -Uri $Uri -Start $centralOffset -End ([int64]$centralOffset + $centralSize - 1)
    $entries = [System.Collections.Generic.List[object]]::new()
    $cursor = 0
    while ($cursor -lt $central.Length) {
        if ($cursor + 46 -gt $central.Length -or [BitConverter]::ToUInt32($central, $cursor) -ne 0x02014B50) {
            throw "Malformed ZIP central directory at offset $cursor"
        }
        $flags = [BitConverter]::ToUInt16($central, $cursor + 8)
        $method = [BitConverter]::ToUInt16($central, $cursor + 10)
        $crc = [BitConverter]::ToUInt32($central, $cursor + 16)
        $compressedSize = [BitConverter]::ToUInt32($central, $cursor + 20)
        $uncompressedSize = [BitConverter]::ToUInt32($central, $cursor + 24)
        $nameLength = [BitConverter]::ToUInt16($central, $cursor + 28)
        $extraLength = [BitConverter]::ToUInt16($central, $cursor + 30)
        $commentLength = [BitConverter]::ToUInt16($central, $cursor + 32)
        $localOffset = [BitConverter]::ToUInt32($central, $cursor + 42)
        $recordLength = 46 + $nameLength + $extraLength + $commentLength
        if ($cursor + $recordLength -gt $central.Length) {
            throw "Truncated ZIP central directory record at offset $cursor"
        }
        $name = Get-ZipString -Bytes $central -Offset ($cursor + 46) -Length $nameLength -Utf8 (($flags -band 0x0800) -ne 0)
        $entries.Add([pscustomobject]@{
            Name = $name
            Flags = [uint16]$flags
            Method = [uint16]$method
            Crc32 = [uint32]$crc
            CompressedSize = [uint32]$compressedSize
            UncompressedSize = [uint32]$uncompressedSize
            LocalHeaderOffset = [uint32]$localOffset
        })
        $cursor += $recordLength
    }
    if ($entries.Count -ne $entryCount) {
        throw "ZIP contains $($entries.Count) central records, expected $entryCount"
    }
    return $entries
}

function Expand-RemoteZipEntry {
    param(
        [Parameter(Mandatory)][System.Net.Http.HttpClient]$Client,
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)]$Entry,
        [Parameter(Mandatory)][string]$Destination
    )
    if (($Entry.Flags -band 1) -ne 0) {
        throw "Encrypted ZIP members are not supported: $($Entry.Name)"
    }
    if ($Entry.Method -notin 0, 8) {
        throw "Unsupported ZIP compression method $($Entry.Method): $($Entry.Name)"
    }

    $localPrefix = Get-RemoteRange -Client $Client -Uri $Uri -Start $Entry.LocalHeaderOffset -End ([int64]$Entry.LocalHeaderOffset + 29)
    if ([BitConverter]::ToUInt32($localPrefix, 0) -ne 0x04034B50) {
        throw "Invalid local ZIP header for $($Entry.Name)"
    }
    $nameLength = [BitConverter]::ToUInt16($localPrefix, 26)
    $extraLength = [BitConverter]::ToUInt16($localPrefix, 28)
    $dataStart = [int64]$Entry.LocalHeaderOffset + 30 + $nameLength + $extraLength
    if ($Entry.CompressedSize -eq 0) {
        $compressed = [byte[]]::new(0)
    } else {
        $compressed = Get-RemoteRange -Client $Client -Uri $Uri -Start $dataStart -End ($dataStart + $Entry.CompressedSize - 1)
    }

    if ($Entry.Method -eq 0) {
        $uncompressed = $compressed
    } else {
        $input = [System.IO.MemoryStream]::new($compressed, $false)
        $deflate = [System.IO.Compression.DeflateStream]::new($input, [System.IO.Compression.CompressionMode]::Decompress)
        try {
            $uncompressed = Get-ByteArrayFromStream -Stream $deflate
        } finally {
            $deflate.Dispose()
            $input.Dispose()
        }
    }
    if ($uncompressed.LongLength -ne $Entry.UncompressedSize) {
        throw "Expanded $($Entry.Name) to $($uncompressed.LongLength) bytes, expected $($Entry.UncompressedSize)"
    }
    $actualCrc = Get-Crc32 -Data $uncompressed
    if ($actualCrc -ne $Entry.Crc32) {
        throw ("CRC32 mismatch for {0}: {1:X8} != {2:X8}" -f $Entry.Name, $actualCrc, $Entry.Crc32)
    }
    [System.IO.File]::WriteAllBytes($Destination, $uncompressed)
}

function Expand-LocalZipMember {
    param(
        [Parameter(Mandatory)][string]$ZipPath,
        [Parameter(Mandatory)][string]$MemberTitleId,
        [Parameter(Mandatory)][string]$Destination
    )
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $matches = @($archive.Entries | Where-Object {
            Test-CiaMemberTitleId -Name $_.FullName -TitleId $MemberTitleId
        })
        if ($matches.Count -ne 1) {
            throw "Expected one CIA member for title $MemberTitleId; found $($matches.Count)"
        }
        $input = $matches[0].Open()
        $output = [System.IO.File]::Create($Destination)
        try {
            $input.CopyTo($output)
        } finally {
            $output.Dispose()
            $input.Dispose()
        }
        return $matches[0].FullName
    } finally {
        $archive.Dispose()
    }
}

function Get-CtrTool {
    param([Parameter(Mandatory)][string]$CacheRoot)
    $toolRoot = Join-Path $CacheRoot "ctrtool-1.3.0"
    $exePath = Join-Path $toolRoot "ctrtool.exe"
    if (Test-Path -LiteralPath $exePath) {
        $hash = Get-Sha256 -Path $exePath
        if ($hash -eq $script:CtrToolExeSha256) {
            return $exePath
        }
        throw "Existing ctrtool failed the pinned SHA256 check: $exePath ($hash)"
    }

    New-Item -ItemType Directory -Force -Path $toolRoot | Out-Null
    $releaseUri = "https://api.github.com/repos/3DSGuy/Project_CTR/releases/tags/$($script:CtrToolTag)"
    Write-Step "Downloading and verifying ctrtool $($script:CtrToolTag)"
    $release = Invoke-RestJsonWithRetry -Uri $releaseUri
    $asset = @($release.assets | Where-Object { $_.name -eq $script:CtrToolAsset })
    if ($asset.Count -ne 1) {
        throw "Could not find $($script:CtrToolAsset) in $releaseUri"
    }
    $download = Join-Path $toolRoot $script:CtrToolAsset
    Save-HttpFileWithRetry -Uri $asset[0].browser_download_url -Destination $download
    $archiveHash = Get-Sha256 -Path $download
    if ($archiveHash -ne $script:CtrToolArchiveSha256) {
        throw "ctrtool archive SHA256 mismatch: $archiveHash"
    }
    Expand-Archive -LiteralPath $download -DestinationPath $toolRoot -Force
    $found = @(Get-ChildItem -LiteralPath $toolRoot -Filter ctrtool.exe -Recurse -File)
    if ($found.Count -ne 1) {
        throw "Expected one ctrtool.exe after extraction; found $($found.Count)"
    }
    if ($found[0].FullName -ne $exePath) {
        Copy-Item -LiteralPath $found[0].FullName -Destination $exePath -Force
    }
    $exeHash = Get-Sha256 -Path $exePath
    if ($exeHash -ne $script:CtrToolExeSha256) {
        throw "ctrtool executable SHA256 mismatch: $exeHash"
    }
    return $exePath
}

function Test-Magic {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][int64]$Offset,
        [Parameter(Mandatory)][string]$Ascii
    )
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        if ($Offset + $Ascii.Length -gt $stream.Length) { return $false }
        $stream.Position = $Offset
        $buffer = [byte[]]::new($Ascii.Length)
        if ($stream.Read($buffer, 0, $buffer.Length) -ne $buffer.Length) { return $false }
        return [System.Text.Encoding]::ASCII.GetString($buffer) -eq $Ascii
    } finally {
        $stream.Dispose()
    }
}

function Find-OneFileByMagic {
    param(
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][int64]$Offset,
        [Parameter(Mandatory)][string]$Ascii
    )
    $matches = @(Get-ChildItem -LiteralPath $Directory -Recurse -File | Where-Object {
        Test-Magic -Path $_.FullName -Offset $Offset -Ascii $Ascii
    })
    if ($matches.Count -ne 1) {
        throw "Expected one '$Ascii' file at offset 0x$($Offset.ToString('X')) under $Directory; found $($matches.Count)"
    }
    return $matches[0].FullName
}

function Convert-HexBytes {
    param([Parameter(Mandatory)][string]$Hex)
    $normalized = $Hex.Replace(" ", "")
    if (($normalized.Length -band 1) -ne 0) { throw "Odd-length hex byte string: $Hex" }
    $bytes = [byte[]]::new($normalized.Length / 2)
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($normalized.Substring($index * 2, 2), 16)
    }
    return $bytes
}

function Test-LegacyProcess9Profile {
    param(
        [Parameter(Mandatory)][byte[]]$Code,
        [Parameter(Mandatory)][uint64]$BaseAddress,
        [Parameter(Mandatory)][string]$RequestedVersion,
        [Parameter(Mandatory)][string]$RequestedModel
    )

    $commonChecks = @(
        @{ Name = "allocator-veneer"; Address = [uint64]0x0802B0CC; Bytes = "0000A0E101C08FE21CFF2FE1" },
        @{ Name = "factory-noop-release"; Address = [uint64]0x08028938; Bytes = "7047FFFF" },
        @{ Name = "open-capture"; Address = [uint64]0x08078F52; Bytes = "00280390" },
        @{ Name = "state-post-init"; Address = [uint64]0x0805EC8A; Bytes = "051E13DA" },
        @{ Name = "state-continuation"; Address = [uint64]0x0805ECB6; Bytes = "2268089C0A996D46D0C516A805ABD1F7" },
        @{ Name = "size-compare"; Address = [uint64]0x0806E7CA; Bytes = "71400843" },
        @{ Name = "content-check"; Address = [uint64]0x0806E6D8; Bytes = "19498D42" },
        @{ Name = "digest-helper"; Address = [uint64]0x0806E84C; Bytes = "F0B5040000680D00026F93B0200004A9" },
        @{ Name = "digest-mode-1"; Address = [uint64]0x0806E8FC; Bytes = "FFF7A6FF" },
        @{ Name = "digest-mode-0"; Address = [uint64]0x0806EA60; Bytes = "FFF7F4FE" }
    )
    $profiles = @(
        [ordered]@{
            Name = "retail-o3ds-11.8-plus-layout-v1"
            Model = "OLD"
            BaseAddress = [uint64]0x08028000
            ObservedVersionRange = "11.8.0-41 through 11.17.0-50"
            RuntimePatchImplemented = $true
            Checks = $commonChecks + @(
                @{ Name = "command-45"; Address = [uint64]0x08089880; Bytes = "F0089FE5001094E5" },
                @{ Name = "command-46-boundary"; Address = [uint64]0x08089A20; Bytes = "5C079FE5001094E5" },
                @{ Name = "backend-prefix"; Address = [uint64]0x080940D0; Bytes = "0202020240000000" },
                @{ Name = "backend-zero-gap"; Address = [uint64]0x080940D8; ZeroLength = 0x80 },
                @{ Name = "backend-suffix"; Address = [uint64]0x08094158; Bytes = "1C00000043000000" }
            )
        },
        [ordered]@{
            Name = "retail-n3ds-11.8-plus-layout-v1"
            Model = "NEW"
            BaseAddress = [uint64]0x08028000
            ObservedVersionRange = "11.8.0-41 through 11.17.0-50"
            RuntimePatchImplemented = $true
            Checks = $commonChecks + @(
                @{ Name = "command-45"; Address = [uint64]0x080898FC; Bytes = "F0089FE5001094E5" },
                @{ Name = "command-46-boundary"; Address = [uint64]0x08089A9C; Bytes = "5C079FE5001094E5" },
                @{ Name = "backend-prefix"; Address = [uint64]0x0809414C; Bytes = "0202020240000000" },
                @{ Name = "backend-zero-gap"; Address = [uint64]0x08094154; ZeroLength = 0x80 },
                @{ Name = "backend-suffix"; Address = [uint64]0x080941D4; Bytes = "1C00000043000000" }
            )
        }
    )
    $profile = @($profiles | Where-Object { $_.Model -eq $RequestedModel })[0]
    $checks = $profile.Checks

    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($check in $checks) {
        [int64]$offset = [int64]($check.Address - $BaseAddress)
        $expected = if ($check.ContainsKey("Bytes")) { Convert-HexBytes -Hex $check.Bytes } else { [byte[]]::new([int]$check.ZeroLength) }
        $inRange = $offset -ge 0 -and $offset + $expected.Length -le $Code.LongLength
        $matched = $inRange
        $actual = [byte[]]::new($expected.Length)
        if ($inRange) {
            [Array]::Copy($Code, $offset, $actual, 0, $actual.Length)
            for ($index = 0; $index -lt $expected.Length; $index++) {
                if ($actual[$index] -ne $expected[$index]) {
                    $matched = $false
                    break
                }
            }
        }
        $results.Add([pscustomobject]@{
            name = $check.Name
            address = "0x$($check.Address.ToString('X8'))"
            offset = if ($offset -ge 0) { "0x$($offset.ToString('X'))" } else { $offset }
            expected = [Convert]::ToHexString($expected)
            actual = if ($inRange) { [Convert]::ToHexString($actual) } else { $null }
            matched = $matched
        })
    }

    $identityMatched = $RequestedModel -eq $profile.Model -and $BaseAddress -eq $profile.BaseAddress
    $anchorsMatched = @($results | Where-Object { -not $_.matched }).Count -eq 0
    return [pscustomobject]@{
        name = $profile.Name
        observedVersionRange = $profile.ObservedVersionRange
        expectedModel = $profile.Model
        identityMatched = $identityMatched
        anchorsMatched = $anchorsMatched
        matched = $identityMatched -and $anchorsMatched
        runtimePatchImplemented = $profile.RuntimePatchImplemented
        runtimePatchAvailable = $profile.RuntimePatchImplemented -and $identityMatched -and $anchorsMatched
        ghidraSurveyCompatible = $RequestedVersion -eq "11.17.0-50" -and $RequestedModel -eq "OLD" -and $anchorsMatched
        checks = $results
    }
}

function Invoke-GhidraProcess9Analysis {
    param(
        [Parameter(Mandatory)][string]$GhidraDirectory,
        [Parameter(Mandatory)][string]$Process9Path,
        [Parameter(Mandatory)][uint64]$BaseAddress,
        [Parameter(Mandatory)][string]$WorkDirectory,
        [Parameter(Mandatory)][string]$OutputDirectory
    )
    $headless = Join-Path $GhidraDirectory "support\analyzeHeadless.bat"
    if (-not (Test-Path -LiteralPath $headless)) {
        throw "Ghidra analyzeHeadless.bat was not found under $GhidraDirectory"
    }
    $javaHome = $env:JAVA_HOME
    if ([string]::IsNullOrWhiteSpace($javaHome) -or
        -not (Test-Path -LiteralPath (Join-Path $javaHome "bin\java.exe"))) {
        throw "Ghidra 12 requires Java 21; set JAVA_HOME to a compatible JDK"
    }
    $projectRoot = Join-Path $WorkDirectory "GhidraProjects"
    New-Item -ItemType Directory -Force -Path $projectRoot | Out-Null
    $surveyPath = Join-Path $OutputDirectory "ghidra-survey.txt"
    $cavePath = Join-Path $OutputDirectory "ghidra-cave-audit.txt"
    $scriptPath = Join-Path $repoRoot "tools\ghidra"
    $projectName = "Process9-$([Guid]::NewGuid().ToString('N'))"
    $oldJavaHome = $env:JAVA_HOME
    $oldPath = $env:PATH
    try {
        $env:JAVA_HOME = $javaHome
        $env:PATH = "$(Join-Path $javaHome 'bin');$oldPath"
        $arguments = @(
            $projectRoot,
            $projectName,
            "-import", $Process9Path,
            "-overwrite",
            "-loader", "BinaryLoader",
            "-loader-baseAddr", ("0x{0:X8}" -f $BaseAddress),
            "-processor", "ARM:LE:32:v5t",
            "-cspec", "default",
            "-scriptPath", $scriptPath,
            "-preScript", "Process9SeedSymbols.java",
            "-postScript", "Process9Survey.java", $surveyPath,
            "-postScript", "Process9CaveAudit.java", $cavePath,
            "-analysisTimeoutPerFile", "900",
            "-deleteProject"
        )
        Invoke-NativeTool -FilePath $headless -Arguments $arguments
    } finally {
        $env:JAVA_HOME = $oldJavaHome
        $env:PATH = $oldPath
    }
    return [pscustomobject]@{
        survey = $surveyPath
        caveAudit = $cavePath
        ghidraHome = $GhidraDirectory
    }
}

$workRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("Luma3DS-Process9-" + [Guid]::NewGuid().ToString("N"))
$resultDirectory = Join-Path ([System.IO.Path]::GetFullPath($OutputRoot)) "$Version-$Region-$Model"
$client = $null
$sourceMetadata = $null
$threeDsToolMetadata = $null
$gameCardIdentity = $null
$cdnArtifactMetadata = $null
$nativeNcch = $null
$nativeCiaTitleVersion = $null

$explicitSourceCount =
    [int](-not [string]::IsNullOrWhiteSpace($FirmwareZip)) +
    [int](-not [string]::IsNullOrWhiteSpace($GameCardRom)) +
    [int]($null -ne $CdnTitleVersion)
if ($explicitSourceCount -gt 1) {
    throw "FirmwareZip, GameCardRom, and CdnTitleVersion are mutually exclusive"
}

if (-not [string]::IsNullOrWhiteSpace($GameCardRom)) {
    $localRom = [System.IO.Path]::GetFullPath($GameCardRom)
    if (-not (Test-Path -LiteralPath $localRom -PathType Leaf)) {
        throw "Game-card ROM does not exist: $localRom"
    }
    $gameCardIdentity = Get-GameCardUpdateIdentity -Path $localRom
    $requestedCoreMatch = [regex]::Match($Version, "^(\d+\.\d+\.\d+)-")
    if (-not $requestedCoreMatch.Success) {
        throw "Game-card Version must be <major>.<minor>.<micro>-<network>: $Version"
    }
    if ($requestedCoreMatch.Groups[1].Value -ne $gameCardIdentity.cverDisplayCore) {
        throw "Game-card CVer is $($gameCardIdentity.cverDisplayCore) " +
              "(TMD $($gameCardIdentity.cverDecodedTmd)), not requested $Version"
    }
    if ($Region -ne $gameCardIdentity.region) {
        throw "Game-card CVer region is $($gameCardIdentity.region), not requested $Region"
    }
}

try {
    New-Item -ItemType Directory -Force -Path $workRoot, $resultDirectory | Out-Null
    $ctrtool = Get-CtrTool -CacheRoot ([System.IO.Path]::GetFullPath($ToolCache))
    $nativeTitleId = if ($Model -eq "OLD") { "0004013800000002" } else { "0004013820000002" }
    # Archive directory layouts and filenames differ across release
    # generations. Match the exact title ID in the CIA basename instead of
    # assuming /updates/<titleId>.cia.
    $nativeCia = Join-Path $workRoot "$nativeTitleId.cia"

    if (-not [string]::IsNullOrWhiteSpace($GameCardRom)) {
        if ([string]::IsNullOrWhiteSpace($ThreeDsTool)) {
            $command = Get-Command "3dstool" -CommandType Application -ErrorAction SilentlyContinue
            if ($null -eq $command) {
                throw "GameCardRom requires ThreeDsTool or a 3dstool executable on PATH"
            }
            $ThreeDsTool = $command.Source
        }
        $threeDsToolPath = [System.IO.Path]::GetFullPath($ThreeDsTool)
        if (-not (Test-Path -LiteralPath $threeDsToolPath -PathType Leaf)) {
            throw "3dstool executable does not exist: $threeDsToolPath"
        }

        # Retail CCI reserves partition 7 for the Old 3DS update and partition
        # 6 for the New 3DS update.  Extract only that small partition; never
        # duplicate the complete game-card image in the work directory.
        $partitionIndex = if ($Model -eq "OLD") { 7 } else { 6 }
        $partitionOption = "-$partitionIndex"
        $updateCfa = Join-Path $workRoot "card-update-$partitionIndex.cfa"
        $updateRomfs = Join-Path $workRoot "card-update-$partitionIndex.romfs"
        $updateDirectory = Join-Path $workRoot "card-update-$partitionIndex"
        New-Item -ItemType Directory -Force -Path $updateDirectory | Out-Null

        Write-Step "Extracting $Model update partition $partitionIndex from game-card ROM"
        Invoke-NativeTool -FilePath $threeDsToolPath -Arguments @(
            "-x", "-t", "cci", "-f", $localRom, $partitionOption, $updateCfa
        )
        if (-not (Test-Path -LiteralPath $updateCfa -PathType Leaf)) {
            throw "3dstool did not produce game-card update partition $partitionIndex"
        }
        Invoke-NativeTool -FilePath $threeDsToolPath -Arguments @(
            "-x", "-t", "cfa", "-f", $updateCfa, "--romfs", $updateRomfs
        )
        Invoke-NativeTool -FilePath $threeDsToolPath -Arguments @(
            "-x", "-t", "romfs", "-f", $updateRomfs,
            "--romfs-dir", $updateDirectory
        )
        $cardFirmCandidates = @(Get-ChildItem -LiteralPath $updateDirectory -Recurse -File |
            Where-Object { Test-CiaMemberTitleId -Name $_.Name -TitleId $nativeTitleId })
        if ($cardFirmCandidates.Count -ne 1) {
            $availableFirm = @(Get-ChildItem -LiteralPath $updateDirectory -Recurse -File |
                Where-Object {
                    [regex]::IsMatch($_.Name, '(?i)^00040138[0-9a-f]{8}(?:\.cia|[ .(].*\.cia)$')
                } |
                ForEach-Object Name)
            $available = if ($availableFirm.Count -eq 0) { "none" } else { $availableFirm -join ", " }
            throw "Expected one CIA for title $nativeTitleId in game-card update partition; found $($cardFirmCandidates.Count). FIRM-like CIA files: $available"
        }
        Copy-Item -LiteralPath $cardFirmCandidates[0].FullName -Destination $nativeCia -Force
        $threeDsToolMetadata = [ordered]@{
            path = $threeDsToolPath
            sha256 = Get-Sha256 -Path $threeDsToolPath
        }
        $sourceMetadata = [ordered]@{
            kind = "gamecard-update"
            path = $localRom
            romSize = (Get-Item -LiteralPath $localRom).Length
            romSha256 = Get-Sha256 -Path $localRom
            updatePartition = $partitionIndex
            nativeFirmMember = $cardFirmCandidates[0].Name
            cverTitleId = $gameCardIdentity.cverTitleId
            cverTitleVersion = $gameCardIdentity.cverTitleVersion
            cverDecodedTmd = $gameCardIdentity.cverDecodedTmd
            cverDisplayCore = $gameCardIdentity.cverDisplayCore
        }
        # The generic CIA pipeline deliberately requires exactly one NCCH in
        # the work tree.  Discard the update CFA/RomFS and all unrelated CIAs
        # immediately after copying NATIVE_FIRM so they cannot become false
        # candidates, and so peak retained disk use stays bounded.
        Remove-Item -LiteralPath $updateDirectory -Recurse -Force
        Remove-Item -LiteralPath $updateCfa, $updateRomfs -Force
    } elseif ($null -ne $CdnTitleVersion) {
        $cdnVersion = [uint16]$CdnTitleVersion
        $manifestKey = "${nativeTitleId}:$cdnVersion"
        $pinnedTmdSha256 = if (-not [string]::IsNullOrWhiteSpace($ExpectedCdnTmdSha256)) {
            $ExpectedCdnTmdSha256.ToUpperInvariant()
        } elseif ($script:KnownNativeFirmCdnTmdSha256.ContainsKey($manifestKey)) {
            $script:KnownNativeFirmCdnTmdSha256[$manifestKey]
        } else {
            throw "CDN NATIVE_FIRM $manifestKey has no pinned TMD SHA-256"
        }
        if ($pinnedTmdSha256 -notmatch '^[0-9A-F]{64}$') {
            throw "ExpectedCdnTmdSha256 must be 64 hexadecimal characters"
        }

        $requestedCdnBase = "http://nus.cdn.c.shop.nintendowifi.net/ccs/download/$nativeTitleId"
        $requestedTmdPath = Join-Path $workRoot "requested-tmd.$cdnVersion"
        Write-Step "Downloading pinned NATIVE_FIRM v$cdnVersion metadata from Nintendo CDN"
        Save-HttpFileWithRetry -Uri "$requestedCdnBase/tmd.$cdnVersion" -Destination $requestedTmdPath
        $requestedActualTmdSha256 = Get-Sha256 -Path $requestedTmdPath
        if ($requestedActualTmdSha256 -ne $pinnedTmdSha256) {
            throw "CDN NATIVE_FIRM TMD SHA-256 mismatch: expected $pinnedTmdSha256, got $requestedActualTmdSha256"
        }
        $requestedTmd = Get-TmdMetadata -Path $requestedTmdPath
        if ($requestedTmd.titleId -ne $nativeTitleId -or
            $requestedTmd.titleVersion -ne $cdnVersion) {
            throw "CDN NATIVE_FIRM TMD identity does not match $manifestKey"
        }
        if ($requestedTmd.contentCount -ne 1) {
            throw "NATIVE_FIRM CDN TMD must contain exactly one content record"
        }

        $equivalent = if ($script:KnownCdnProcess9Equivalents.ContainsKey($manifestKey)) {
            $script:KnownCdnProcess9Equivalents[$manifestKey]
        } else { $null }
        $sourceTitleId = if ($null -ne $equivalent) {
            [string]$equivalent.SourceTitleId
        } else { $nativeTitleId }
        $sourceTitleVersion = if ($null -ne $equivalent) {
            [uint16]$equivalent.SourceTitleVersion
        } else { $cdnVersion }
        $sourcePinnedTmdSha256 = if ($null -ne $equivalent) {
            [string]$equivalent.SourceTmdSha256
        } else { $pinnedTmdSha256 }
        $cdnBase = "http://nus.cdn.c.shop.nintendowifi.net/ccs/download/$sourceTitleId"
        $tmdPath = if ($null -ne $equivalent) {
            Join-Path $workRoot "source-tmd.$sourceTitleVersion"
        } else { $requestedTmdPath }
        $ticketPath = Join-Path $workRoot "cetk"
        if ($null -ne $equivalent) {
            Write-Step "Using pinned SAFE_MODE_FIRM v$sourceTitleVersion Process9 equivalent"
            Save-HttpFileWithRetry -Uri "$cdnBase/tmd.$sourceTitleVersion" -Destination $tmdPath
        }
        $actualTmdSha256 = Get-Sha256 -Path $tmdPath
        if ($actualTmdSha256 -ne $sourcePinnedTmdSha256) {
            throw "CDN source TMD SHA-256 mismatch: expected $sourcePinnedTmdSha256, got $actualTmdSha256"
        }
        $tmd = Get-TmdMetadata -Path $tmdPath
        if ($tmd.titleId -ne $sourceTitleId -or
            $tmd.titleVersion -ne $sourceTitleVersion) {
            throw "CDN source TMD identity does not match ${sourceTitleId}:$sourceTitleVersion"
        }
        if ($tmd.contentCount -ne 1) {
            throw "NATIVE_FIRM CDN TMD must contain exactly one content record"
        }
        $content = $tmd.contents[0]
        if (($content.type -band 1) -eq 0 -or $content.size -eq 0 -or
            $content.size -gt 0x4000000 -or ($content.size -band 0xF) -ne 0) {
            throw "NATIVE_FIRM CDN content flags or size are invalid"
        }

        Save-HttpFileWithRetry -Uri "$cdnBase/cetk" -Destination $ticketPath
        $titleKey = Get-TicketTitleKey -CtrTool $ctrtool -TicketPath $ticketPath -ExpectedTitleId $sourceTitleId
        $contentIdText = "{0:X8}" -f $content.id
        $encryptedContent = Join-Path $workRoot "$contentIdText.encrypted"
        $nativeNcch = Join-Path $workRoot "$contentIdText.ncch"
        Write-Step "Downloading and verifying FIRM content $contentIdText"
        Save-HttpFileWithRetry -Uri "$cdnBase/$contentIdText" -Destination $encryptedContent
        if ((Get-Item -LiteralPath $encryptedContent).Length -ne $content.size) {
            throw "CDN content size does not match the signed TMD"
        }
        ConvertFrom-CdnContentEncryption -InputPath $encryptedContent -OutputPath $nativeNcch -TitleKey $titleKey -ContentIndex $content.index
        $decryptedSha256 = Get-Sha256 -Path $nativeNcch
        if ($decryptedSha256 -ne $content.sha256) {
            throw "Decrypted CDN content SHA-256 does not match the signed TMD"
        }
        if (-not (Test-Magic -Path $nativeNcch -Offset 0x100 -Ascii "NCCH")) {
            throw "Decrypted CDN NATIVE_FIRM content is not NCCH"
        }
        $nativeCiaTitleVersion = $cdnVersion
        $sourceMetadata = [ordered]@{
            kind = if ($null -ne $equivalent) { "nintendo-cdn-process9-equivalent" } else { "nintendo-cdn" }
            baseUri = $cdnBase
            requestedTitleId = $nativeTitleId
            requestedTitleVersion = $cdnVersion
            requestedTmdSha256 = $requestedActualTmdSha256
            requestedPinnedTmdSha256 = $pinnedTmdSha256
            sourceTitleId = $sourceTitleId
            sourceTitleVersion = $sourceTitleVersion
            tmdSha256 = $actualTmdSha256
            pinnedTmdSha256 = $sourcePinnedTmdSha256
            equivalence = if ($null -ne $equivalent) { [string]$equivalent.Relation } else { $null }
        }
        $cdnArtifactMetadata = [ordered]@{
            requestedContentId = "{0:X8}" -f $requestedTmd.contents[0].id
            requestedSignedContentSha256 = $requestedTmd.contents[0].sha256
            ticketSha256 = Get-Sha256 -Path $ticketPath
            contentId = $contentIdText
            contentIndex = $content.index
            contentType = $content.type
            size = $content.size
            encryptedSha256 = Get-Sha256 -Path $encryptedContent
            decryptedSha256 = $decryptedSha256
            signedContentSha256 = $content.sha256
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($FirmwareZip)) {
        $localZip = [System.IO.Path]::GetFullPath($FirmwareZip)
        if (-not (Test-Path -LiteralPath $localZip)) { throw "Firmware ZIP does not exist: $localZip" }
        Write-Step "Extracting NATIVE_FIRM CIA from local archive"
        $memberName = Expand-LocalZipMember -ZipPath $localZip -MemberTitleId $nativeTitleId -Destination $nativeCia
        $sourceMetadata = [ordered]@{
            kind = "local-zip"
            path = $localZip
            zipSha256 = Get-Sha256 -Path $localZip
            member = $memberName
        }
    } else {
        Write-Step "Resolving firmware asset $AssetName"
        if ([string]::IsNullOrWhiteSpace($AssetUrl)) {
            $releaseApi = "https://api.github.com/repos/$Repository/releases/tags/$ReleaseTag"
            $release = Invoke-RestJsonWithRetry -Uri $releaseApi
            $assets = @($release.assets | Where-Object { $_.name -eq $AssetName })
            if ($assets.Count -ne 1) {
                throw "Expected one GitHub release asset named '$AssetName'; found $($assets.Count)"
            }
            $asset = $assets[0]
        } else {
            $asset = [pscustomobject]@{
                id = $null
                browser_download_url = $AssetUrl
            }
        }
        $client = New-AnalyzerHttpClient
        $remoteLength = Get-RemoteFileLength -Client $client -Uri $asset.browser_download_url
        Write-Step "Reading ZIP directory and downloading only NATIVE_FIRM title $nativeTitleId"
        $entries = Get-RemoteZipEntries -Client $client -Uri $asset.browser_download_url -Length $remoteLength
        $matches = @($entries | Where-Object {
            Test-CiaMemberTitleId -Name $_.Name -TitleId $nativeTitleId
        })
        if ($matches.Count -ne 1) {
            $firmCandidates = @($entries | Where-Object {
                $fileName = [System.IO.Path]::GetFileName($_.Name.Replace("/", "\"))
                [regex]::IsMatch($fileName, '(?i)^00040138[0-9a-f]{8}(?:\.cia|[ .(].*\.cia)$')
            } | ForEach-Object { $_.Name })
            $available = if ($firmCandidates.Count -eq 0) { "none" } else { $firmCandidates -join ", " }
            throw "Expected one remote CIA member for title $nativeTitleId; found $($matches.Count). FIRM-like CIA members: $available"
        }
        Expand-RemoteZipEntry -Client $client -Uri $asset.browser_download_url -Entry $matches[0] -Destination $nativeCia
        $sourceMetadata = [ordered]@{
            kind = "github-release"
            repository = $Repository
            releaseTag = $ReleaseTag
            asset = $AssetName
            assetId = $asset.id
            assetSize = $remoteLength
            url = $asset.browser_download_url
            member = $matches[0].Name
            memberCompressedSize = $matches[0].CompressedSize
            memberUncompressedSize = $matches[0].UncompressedSize
            memberCrc32 = ("{0:X8}" -f $matches[0].Crc32)
        }
    }

    if ($null -eq $nativeNcch) {
        $nativeCiaTitleVersion = Get-CiaTmdTitleVersion -Path $nativeCia
        Write-Step "Decrypting NATIVE_FIRM CIA and extracting FIRM"
        $nativeContentPrefix = Join-Path $workRoot "native-content"
        Invoke-NativeTool -FilePath $ctrtool -Arguments @("-q", "--contents=$nativeContentPrefix", $nativeCia)
        $nativeNcch = Find-OneFileByMagic -Directory $workRoot -Offset 0x100 -Ascii "NCCH"
    } else {
        Write-Step "Extracting FIRM from verified CDN NATIVE_FIRM content"
    }
    $nativeExefs = Join-Path $workRoot "native.exefs"
    $nativeExefsDir = Join-Path $workRoot "native-exefs"
    New-Item -ItemType Directory -Force -Path $nativeExefsDir | Out-Null
    Invoke-NativeTool -FilePath $ctrtool -Arguments @("-q", "--exefs=$nativeExefs", $nativeNcch)
    Invoke-NativeTool -FilePath $ctrtool -Arguments @("-q", "-t", "exefs", "--exefsdir=$nativeExefsDir", $nativeExefs)
    $firmPath = Find-OneFileByMagic -Directory $nativeExefsDir -Offset 0 -Ascii "FIRM"

    Write-Step "Extracting Process9.cxi with firmtool in Docker"
    $firmExtract = Join-Path $workRoot "firm-extract"
    New-Item -ItemType Directory -Force -Path $firmExtract | Out-Null
    $mount = "$workRoot`:/analysis"
    Invoke-NativeTool -FilePath "docker" -Arguments @(
        "run", "--rm", "-v", $mount,
        "-w", "/analysis/firm-extract", $DockerImage,
        "firmtool", "extract", "-m", "/analysis/native-exefs/$([System.IO.Path]::GetFileName($firmPath))"
    )
    $process9CxiCandidates = @(Get-ChildItem -LiteralPath $firmExtract -Recurse -File -Filter "Process9.cxi")
    if ($process9CxiCandidates.Count -ne 1) {
        throw "Expected one Process9.cxi after FIRM extraction; found $($process9CxiCandidates.Count)"
    }
    $process9Cxi = $process9CxiCandidates[0].FullName

    Write-Step "Extracting Process9 code and exheader"
    $process9Exheader = Join-Path $workRoot "process9.exheader"
    $process9Exefs = Join-Path $workRoot "process9.exefs"
    $process9ExefsDir = Join-Path $workRoot "process9-exefs"
    New-Item -ItemType Directory -Force -Path $process9ExefsDir | Out-Null
    Invoke-NativeTool -FilePath $ctrtool -Arguments @("-q", "--exheader=$process9Exheader", "--exefs=$process9Exefs", $process9Cxi)
    Invoke-NativeTool -FilePath $ctrtool -Arguments @("-q", "-t", "exefs", "--exefsdir=$process9ExefsDir", $process9Exefs)
    $codeCandidates = @(Get-ChildItem -LiteralPath $process9ExefsDir -Recurse -File | Where-Object { $_.Name -ieq "code.bin" })
    if ($codeCandidates.Count -ne 1) {
        throw "Expected one Process9 code.bin; found $($codeCandidates.Count)"
    }
    $process9Code = $codeCandidates[0].FullName
    $exheaderBytes = [System.IO.File]::ReadAllBytes($process9Exheader)
    if ($exheaderBytes.Length -lt 0x40) { throw "Process9 exheader is too short" }
    $baseAddress = [uint64][BitConverter]::ToUInt32($exheaderBytes, 0x10)
    $textPages = [BitConverter]::ToUInt32($exheaderBytes, 0x14)
    $textSize = [BitConverter]::ToUInt32($exheaderBytes, 0x18)
    $rodataAddress = [uint64][BitConverter]::ToUInt32($exheaderBytes, 0x20)
    $rodataPages = [BitConverter]::ToUInt32($exheaderBytes, 0x24)
    $rodataSize = [BitConverter]::ToUInt32($exheaderBytes, 0x28)
    $dataAddress = [uint64][BitConverter]::ToUInt32($exheaderBytes, 0x30)
    $dataPages = [BitConverter]::ToUInt32($exheaderBytes, 0x34)
    $dataSize = [BitConverter]::ToUInt32($exheaderBytes, 0x38)
    $bssSize = [BitConverter]::ToUInt32($exheaderBytes, 0x3C)
    $codeBytes = [System.IO.File]::ReadAllBytes($process9Code)
    # Evaluate every descriptor before selecting one.  A zero- or multi-match
    # remains unavailable so unknown Process9 binaries fail closed.
    $profile = Test-Process9ProfileMatrix -Code $codeBytes -BaseAddress $baseAddress -RequestedVersion $Version -RequestedModel $Model
    if ($RequireProfileMatch -and -not $profile.runtimePatchAvailable) {
        throw "Extracted Process9 does not match an implemented runtime patch profile"
    }

    $finalCode = Join-Path $resultDirectory "process9.bin"
    $finalExheader = Join-Path $resultDirectory "process9.exheader"
    $finalCxi = Join-Path $resultDirectory "Process9.cxi"
    $finalFirm = Join-Path $resultDirectory "native_firm.bin"
    Copy-Item -LiteralPath $process9Code -Destination $finalCode -Force
    if ($KeepIntermediateArtifacts) {
        Copy-Item -LiteralPath $process9Exheader -Destination $finalExheader -Force
        Copy-Item -LiteralPath $process9Cxi -Destination $finalCxi -Force
        Copy-Item -LiteralPath $firmPath -Destination $finalFirm -Force
    }

    $ghidraResult = $null
    if ($RunGhidra) {
        if (-not $profile.ghidraSurveyCompatible) {
            throw "The existing Ghidra seed/survey scripts are restricted to the reviewed 11.17 Old 3DS layout"
        }
        if ([string]::IsNullOrWhiteSpace($GhidraHome)) {
            throw "-RunGhidra requires -GhidraHome or GHIDRA_HOME"
        }
        Write-Step "Running Ghidra headless analysis"
        $ghidraResult = Invoke-GhidraProcess9Analysis -GhidraDirectory ([System.IO.Path]::GetFullPath($GhidraHome)) -Process9Path $finalCode -BaseAddress $baseAddress -WorkDirectory $workRoot -OutputDirectory $resultDirectory
    }

    $report = [ordered]@{
        schemaVersion = 6
        createdUtc = [DateTime]::UtcNow.ToString("o")
        request = [ordered]@{
            version = $Version
            region = $Region
            model = $Model
            nativeFirmTitleId = $nativeTitleId
            keptIntermediateArtifacts = [bool]$KeepIntermediateArtifacts
        }
        source = $sourceMetadata
        tools = [ordered]@{
            ctrtool = [ordered]@{
                tag = $script:CtrToolTag
                path = $ctrtool
                sha256 = Get-Sha256 -Path $ctrtool
            }
            threeDsTool = $threeDsToolMetadata
            firmtool = [ordered]@{
                dockerImage = $DockerImage
            }
            ghidra = $ghidraResult
        }
        artifacts = [ordered]@{
            nativeCia = if (Test-Path -LiteralPath $nativeCia) {
                [ordered]@{
                    sha256 = Get-Sha256 -Path $nativeCia
                    size = (Get-Item -LiteralPath $nativeCia).Length
                    titleVersion = $nativeCiaTitleVersion
                }
            } else { $null }
            cdnContent = $cdnArtifactMetadata
            nativeFirm = [ordered]@{
                path = if ($KeepIntermediateArtifacts) { $finalFirm } else { $null }
                retained = [bool]$KeepIntermediateArtifacts
                sha256 = Get-Sha256 -Path $firmPath
                size = (Get-Item -LiteralPath $firmPath).Length
            }
            process9Cxi = [ordered]@{
                path = if ($KeepIntermediateArtifacts) { $finalCxi } else { $null }
                retained = [bool]$KeepIntermediateArtifacts
                sha256 = Get-Sha256 -Path $process9Cxi
                size = (Get-Item -LiteralPath $process9Cxi).Length
            }
            process9Exheader = [ordered]@{
                path = if ($KeepIntermediateArtifacts) { $finalExheader } else { $null }
                retained = [bool]$KeepIntermediateArtifacts
                sha256 = Get-Sha256 -Path $process9Exheader
                size = (Get-Item -LiteralPath $process9Exheader).Length
            }
            process9Code = [ordered]@{
                path = $finalCode
                sha256 = Get-Sha256 -Path $finalCode
                size = (Get-Item -LiteralPath $finalCode).Length
                baseAddress = ("0x{0:X8}" -f $baseAddress)
                textPages = $textPages
                textSize = $textSize
                rodataAddress = ("0x{0:X8}" -f $rodataAddress)
                rodataPages = $rodataPages
                rodataSize = $rodataSize
                dataAddress = ("0x{0:X8}" -f $dataAddress)
                dataPages = $dataPages
                dataSize = $dataSize
                bssSize = $bssSize
            }
        }
        profile = $profile
    }
    $reportPath = Join-Path $resultDirectory "report.json"
    $report | ConvertTo-Json -Depth 16 | Set-Content -LiteralPath $reportPath -Encoding utf8

    Write-Step "Complete"
    Write-Host "Process9: $finalCode"
    Write-Host "SHA256:   $($report.artifacts.process9Code.sha256)"
    Write-Host "Profile:  $($profile.name) matches=$($profile.matchCount) layoutMatched=$($profile.matched) runtimeAvailable=$($profile.runtimePatchAvailable)"
    Write-Host "Report:   $reportPath"
    if (-not $KeepIntermediateArtifacts) {
        Write-Host "Intermediate FIRM/CXI/exheader artifacts discarded (use -KeepIntermediateArtifacts to retain them)"
    }
} finally {
    if ($null -ne $client) { $client.Dispose() }
    if ($KeepWork) {
        Write-Host "Work directory retained: $workRoot"
    } elseif (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force
    }
}
