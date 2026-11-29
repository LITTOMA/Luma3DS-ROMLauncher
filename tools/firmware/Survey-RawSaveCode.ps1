[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$CodePath,

    [Parameter(Mandatory = $true)]
    [uint32]$TextSize,

    [uint32]$PayloadSize = 0
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = "Stop"

$CodePath = [IO.Path]::GetFullPath($CodePath)
if (-not (Test-Path -LiteralPath $CodePath -PathType Leaf)) {
    throw "Code file does not exist: $CodePath"
}

$bytes = [IO.File]::ReadAllBytes($CodePath)
if ($TextSize -eq 0 -or $TextSize -gt $bytes.Length) {
    throw "TextSize must be inside the supplied code image"
}

$wordCount = [int](($TextSize + 3) / 4)
$script:words = [uint32[]]::new($wordCount)
[Buffer]::BlockCopy($bytes, 0, $script:words, 0, [int]$TextSize)

function Hex32([string]$value) {
    return [Convert]::ToUInt32($value, 16)
}

function Find-FunctionStart([int]$index) {
    for ($at = $index; $at -ge 1; $at--) {
        if (($script:words[$at - 1] -shr 16) -eq 0xE92D) {
            return [uint32](($at - 1) * 4)
        }
    }
    return [uint32]::MaxValue
}

function Format-Offset([uint32]$value) {
    if ($value -eq [uint32]::MaxValue) { return "missing" }
    return "0x{0:X}" -f $value
}

function Make-BranchLink([uint32]$source, [uint32]$destination) {
    $deltaWords = ([int64]$destination - [int64]$source) / 4 - 2
    return [uint32]((Hex32 "EB000000") -bor ($deltaWords -band 0xFFFFFF))
}

$missing = [uint32]::MaxValue
$fsMountArchive = $missing
$fsTryOpenFile = $missing
$fsTryOpenDirectory = $missing
$fsTryCreateFile = $missing
$fsTryDeleteFile = $missing
$fsTryCreateDirectory = $missing
$fsTryDeleteDirectory = $missing
$fsCommitSaveData = $missing

$E5970010 = Hex32 "E5970010"
$E1CD20D8 = Hex32 "E1CD20D8"
$E24DD028 = Hex32 "E24DD028"
$E1A04000 = Hex32 "E1A04000"
$E59F60A8 = Hex32 "E59F60A8"
$E3A0C001 = Hex32 "E3A0C001"
$E351003A = Hex32 "E351003A"
$E350003A = Hex32 "E350003A"
$E590C000 = Hex32 "E590C000"
$E590C018 = Hex32 "E590C018"
$E5903004 = Hex32 "E5903004"
$E5902008 = Hex32 "E5902008"
$E590201C = Hex32 "E590201C"
$E5902010 = Hex32 "E5902010"
$E12FFF3C = Hex32 "E12FFF3C"
$E12FFF33 = Hex32 "E12FFF33"
$E12FFF32 = Hex32 "E12FFF32"
$E92D4010 = Hex32 "E92D4010"
$E24DD020 = Hex32 "E24DD020"
$E3500000 = Hex32 "E3500000"
$L059F003C = Hex32 "059F003C"
$L0A00000C = Hex32 "0A00000C"
$E59F0030 = Hex32 "E59F0030"
$E3A04000 = Hex32 "E3A04000"
$E5901010 = Hex32 "E5901010"
$E28DD020 = Hex32 "E28DD020"
$E8BD8010 = Hex32 "E8BD8010"
$E92D43F0 = Hex32 "E92D43F0"
$E24DD024 = Hex32 "E24DD024"
$E3A07000 = Hex32 "E3A07000"
$E1A03007 = Hex32 "E1A03007"
$E1A06007 = Hex32 "E1A06007"
$E1A01007 = Hex32 "E1A01007"
$E19020D1 = Hex32 "E19020D1"
$E352003A = Hex32 "E352003A"
$E3A03001 = Hex32 "E3A03001"
$E28DD024 = Hex32 "E28DD024"
$E8BD83F0 = Hex32 "E8BD83F0"
$FF000000 = Hex32 "FF000000"
$EB000000 = Hex32 "EB000000"

$count = $script:words.Length
for ($i = 0; $i -lt $count; $i++) {
    $word = $script:words[$i]

    if ($fsMountArchive -eq $missing) {
        $first = $i + 2 -lt $count -and
                 $word -eq $E5970010 -and
                 $script:words[$i + 1] -eq $E1CD20D8 -and
                 ($script:words[$i + 2] -band 0xFFFFFF) -eq 0x8D0000
        $second = $i + 3 -lt $count -and
                  $word -eq $E24DD028 -and
                  $script:words[$i + 1] -eq $E1A04000 -and
                  $script:words[$i + 2] -eq $E59F60A8 -and
                  $script:words[$i + 3] -eq $E3A0C001
        if ($first -or $second) {
            $fsMountArchive = Find-FunctionStart $i
        }
    }

    if (($word -eq $E351003A -or $word -eq $E350003A) -and
        $i + 15 -lt $count) {
        if ($fsTryOpenFile -eq $missing -and
            $word -eq $E351003A -and
            $script:words[$i + 1] -eq 0x1AFFFFFC -and
            $script:words[$i + 13] -eq $E590C000 -and
            $script:words[$i + 15] -eq $E12FFF3C) {
            $fsTryOpenFile = Find-FunctionStart $i
        }
        if ($fsTryOpenDirectory -eq $missing -and
            $script:words[$i + 1] -eq 0x1AFFFFFC -and
            $script:words[$i + 12] -eq $E5903004 -and
            $script:words[$i + 14] -eq $E12FFF33) {
            $fsTryOpenDirectory = Find-FunctionStart $i
        }
        if ($fsTryCreateFile -eq $missing -and
            $word -eq $E351003A -and
            $script:words[$i + 1] -eq 0x1AFFFFFC -and
            $script:words[$i + 13] -eq $E590C018 -and
            $script:words[$i + 15] -eq $E12FFF3C) {
            $fsTryCreateFile = Find-FunctionStart $i
        }
        if ($fsTryDeleteFile -eq $missing -and
            $word -eq $E350003A -and
            $script:words[$i + 1] -eq 0x1AFFFFFC -and
            $script:words[$i + 11] -eq $E5902008 -and
            $script:words[$i + 13] -eq $E12FFF32) {
            $fsTryDeleteFile = Find-FunctionStart $i
        }
        if ($fsTryCreateDirectory -eq $missing -and
            $word -eq $E350003A -and
            $script:words[$i + 1] -eq 0x1AFFFFFC -and
            $script:words[$i + 11] -eq $E590201C -and
            $script:words[$i + 13] -eq $E12FFF32) {
            $fsTryCreateDirectory = Find-FunctionStart $i
        }
        if ($fsTryDeleteDirectory -eq $missing -and
            $word -eq $E350003A -and
            $script:words[$i + 1] -eq 0x1AFFFFFC -and
            $script:words[$i + 11] -eq $E5902010 -and
            $script:words[$i + 13] -eq $E12FFF32) {
            $fsTryDeleteDirectory = Find-FunctionStart $i
        }
    }

    if ($fsCommitSaveData -eq $missing) {
        $current = $i + 20 -lt $count -and
                   $word -eq $E92D4010 -and
                   $script:words[$i + 1] -eq $E24DD020 -and
                   ($script:words[$i + 2] -band $FF000000) -eq $EB000000 -and
                   $script:words[$i + 3] -eq $E3500000 -and
                   $script:words[$i + 4] -eq $L059F003C -and
                   $script:words[$i + 5] -eq $L0A00000C -and
                   $script:words[$i + 8] -eq $E59F0030 -and
                   $script:words[$i + 9] -eq $E3A04000 -and
                   $script:words[$i + 10] -eq $E5901010 -and
                   $script:words[$i + 19] -eq $E28DD020 -and
                   $script:words[$i + 20] -eq $E8BD8010

        $old = $i + 68 -lt $count -and
               $word -eq $E92D43F0 -and
               $script:words[$i + 1] -eq $E24DD024 -and
               $script:words[$i + 2] -eq $E3A07000 -and
               $script:words[$i + 3] -eq $E1A03007 -and
               $script:words[$i + 4] -eq $E1A06007 -and
               $script:words[$i + 5] -eq $E1A01007 -and
               $script:words[$i + 6] -eq $E19020D1 -and
               $script:words[$i + 7] -eq $E352003A -and
               $script:words[$i + 53] -eq $E3A03001 -and
               ($script:words[$i + 66] -band $FF000000) -eq $EB000000 -and
               $script:words[$i + 67] -eq $E28DD024 -and
               $script:words[$i + 68] -eq $E8BD83F0

        if ($current -or $old) {
            $fsCommitSaveData = [uint32]($i * 4)
        }
    }
}

$saveMountId = $missing
if ($fsMountArchive -ne $missing) {
    for ($i = 2; $i -lt $count; $i++) {
        $address = [uint32]($i * 4)
        if ($script:words[$i] -eq (Make-BranchLink $address $fsMountArchive) -and
            $script:words[$i - 2] -eq (Hex32 "E3A01004") -and
            $script:words[$i - 1] -eq (Hex32 "E1A0000D")) {
            $saveMountId = $address - 8
            break
        }
    }
}

$payloadOffset = $missing
if ($PayloadSize -ne 0) {
    $roundedTextSize = ($TextSize + 4095) -band 0xFFFFF000
    $firstOffset = ($TextSize + 3) -band 0xFFFFFFFC
    if ($firstOffset -le $roundedTextSize -and
        $PayloadSize -le $roundedTextSize - $firstOffset) {
        for ($offset = $firstOffset;
             $offset -le $roundedTextSize - $PayloadSize;
             $offset += 4) {
            $length = 0
            while ($length -lt $PayloadSize -and
                   $bytes[$offset + $length] -eq 0) {
                $length++
            }
            if ($length -eq $PayloadSize) {
                $payloadOffset = $offset
                break
            }
        }
    }
}

[pscustomobject]@{
    CodePath = $CodePath
    TextSize = "0x{0:X}" -f $TextSize
    FsMountArchive = Format-Offset $fsMountArchive
    FsTryOpenFile = Format-Offset $fsTryOpenFile
    FsTryOpenDirectory = Format-Offset $fsTryOpenDirectory
    FsTryCreateFile = Format-Offset $fsTryCreateFile
    FsTryDeleteFile = Format-Offset $fsTryDeleteFile
    FsTryCreateDirectory = Format-Offset $fsTryCreateDirectory
    FsTryDeleteDirectory = Format-Offset $fsTryDeleteDirectory
    FsCommitSaveData = Format-Offset $fsCommitSaveData
    SaveMountId = Format-Offset $saveMountId
    PayloadSize = if ($PayloadSize -eq 0) { "not checked" } else { "0x{0:X}" -f $PayloadSize }
    PayloadOffset = if ($PayloadSize -eq 0) { "not checked" } else { Format-Offset $payloadOffset }
    Compatible = $fsMountArchive -ne $missing -and
                 $fsTryOpenFile -ne $missing -and
                 $fsCommitSaveData -ne $missing -and
                 $saveMountId -ne $missing -and
                 ($PayloadSize -eq 0 -or $payloadOffset -ne $missing)
}
