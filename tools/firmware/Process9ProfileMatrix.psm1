Set-StrictMode -Version 3.0

$script:Process9BaseAddress = [uint64]0x08028000
$script:Command45Capacity = 0x1A0
$script:BackendCapacity = 0x80

function ConvertTo-Process9Bytes {
    param([Parameter(Mandatory)][string]$Hex)
    $normalized = $Hex.Replace(" ", "")
    if (($normalized.Length -band 1) -ne 0) { throw "Odd-length hex byte string: $Hex" }
    $bytes = [byte[]]::new($normalized.Length / 2)
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($normalized.Substring($index * 2, 2), 16)
    }
    return $bytes
}

function New-Process9ProfileDescriptor {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Model,
        [Parameter(Mandatory)][string]$ObservedVersionRange,
        [Parameter(Mandatory)][uint64]$Command45Address,
        [Parameter(Mandatory)][uint64]$BackendAddress,
        [Parameter(Mandatory)][uint64]$AllocatorAddress,
        [Parameter(Mandatory)][uint64]$NoopReleaseAddress,
        [Parameter(Mandatory)][uint64]$OpenCaptureAddress,
        [Parameter(Mandatory)][uint64]$StatePostInitAddress,
        [Parameter(Mandatory)][uint64]$StateContinuationAddress,
        [Parameter(Mandatory)][uint64]$ContentSizeCompareAddress,
        [Parameter(Mandatory)][uint64]$ContentCheckAddress,
        [Parameter(Mandatory)][uint64]$DigestHelperAddress,
        [Parameter(Mandatory)][uint64]$DigestMode1Address,
        [Parameter(Mandatory)][uint64]$DigestMode0Address
    )

    $checks = @(
        @{ Name = "allocator-veneer"; Address = $AllocatorAddress; Bytes = "0000A0E101C08FE21CFF2FE1" },
        @{ Name = "factory-noop-release"; Address = $NoopReleaseAddress; Bytes = "7047FFFF" },
        @{ Name = "open-capture"; Address = $OpenCaptureAddress; Bytes = "00280390" },
        @{ Name = "state-post-init"; Address = $StatePostInitAddress; Bytes = "051E13DA" },
        # The following relative BL differs between otherwise compatible
        # layouts.  Match the complete invariant prefix used by the runtime
        # installer and leave the layout-specific displacement out.
        @{ Name = "state-continuation"; Address = $StateContinuationAddress; Bytes = "2268089C0A996D46D0C516A805AB" },
        @{ Name = "size-compare"; Address = $ContentSizeCompareAddress; Bytes = "71400843" },
        @{ Name = "content-check"; Address = $ContentCheckAddress; Bytes = "19498D42" },
        @{ Name = "digest-helper"; Address = $DigestHelperAddress; Bytes = "F0B5040000680D00026F93B0200004A9" },
        @{ Name = "digest-mode-1"; Address = $DigestMode1Address; Bytes = "FFF7A6FF" },
        @{ Name = "digest-mode-0"; Address = $DigestMode0Address; Bytes = "FFF7F4FE" },
        @{ Name = "command-45"; Address = $Command45Address; Bytes = "F0089FE5001094E5" },
        @{ Name = "command-46-boundary"; Address = $Command45Address + $script:Command45Capacity; Bytes = "5C079FE5001094E5" },
        @{ Name = "backend-prefix"; Address = $BackendAddress - 8; Bytes = "0202020240000000" },
        @{ Name = "backend-zero-gap"; Address = $BackendAddress; ZeroLength = $script:BackendCapacity },
        @{ Name = "backend-suffix"; Address = $BackendAddress + $script:BackendCapacity; Bytes = "1C00000043000000" }
    )
    return [pscustomobject]@{
        Name = $Name
        Model = $Model
        BaseAddress = $script:Process9BaseAddress
        ObservedVersionRange = $ObservedVersionRange
        RuntimePatchImplemented = $true
        Checks = $checks
    }
}

function New-Process9HistoricalProfileDescriptor {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Model,
        [Parameter(Mandatory)][string]$ObservedVersionRange,
        [Parameter(Mandatory)][ValidateSet("4x", "pre6", "pre9", "early9", "late")][string]$Variant,
        [Parameter(Mandatory)][uint64]$Command45Address,
        [Parameter(Mandatory)][uint64]$BackendAddress,
        [Parameter(Mandatory)][uint64]$AllocatorAddress,
        [Parameter(Mandatory)][uint64]$NoopReleaseAddress,
        [Parameter(Mandatory)][uint64]$OpenCaptureAddress,
        [Parameter(Mandatory)][uint64]$StatePostInitAddress,
        [Parameter(Mandatory)][uint64]$StateContinuationAddress,
        [Parameter(Mandatory)][uint64]$ContentSizeCompareAddress,
        [Parameter(Mandatory)][uint64]$ContentCheckAddress,
        [Parameter(Mandatory)][uint64]$DigestHelperAddress,
        [Parameter(Mandatory)][uint64]$DigestMode1Address,
        [uint64]$DigestMode0Address = 0
    )

    $earlyR5 = $Variant -ne "late"
    $singleVtableDigest = $Variant -eq "4x"
    $contentCheck = if ($Variant -eq "4x") { "1C498D42" } else { "19498D42" }
    $sizeCompare = if ($earlyR5) { "4A401043" } else { "71400843" }
    $digestHelper = switch ($Variant) {
        "4x"    { "F0B5002595B00395446A416B06000FA8" }
        "pre6"  { "F3B5002595B00395446A416B06000FA8" }
        "pre9"  { "F3B50600006897B0026F300004A99047" }
        "early9" { "F3B50600006897B0026F300004A99047" }
        "late"  { "F0B5040000680D00026F93B0200004A9" }
    }
    $mode1Call = switch ($Variant) {
        "pre6"  { "FFF7B1FF" }
        "pre9"  { "FFF7A2FF" }
        "early9" { "FFF7A2FF" }
        "late"  { "FFF7A6FF" }
        default { $null }
    }
    $mode0Call = switch ($Variant) {
        "pre6"  { "FFF731FF" }
        "pre9"  { "FFF7E6FE" }
        "early9" { "FFF7E6FE" }
        "late"  { "FFF7F4FE" }
        default { $null }
    }
    $command45 = switch ($Variant) {
        "4x"    { "30089FE5001094E5" }
        "pre6"  { "38089FE5001094E5" }
        "pre9"  { "38089FE5001094E5" }
        "early9" { "30189FE5002094E5" }
        "late"  { "F0089FE5001094E5" }
    }
    $command46 = switch ($Variant) {
        "4x"    { "9C069FE5001094E5" }
        "pre6"  { "A4069FE5001094E5" }
        "pre9"  { "A4069FE5001094E5" }
        "early9" { "94069FE5001094E5" }
        "late"  { "5C079FE5001094E5" }
    }
    [uint64]$command46Address = $Command45Address + $(if ($Variant -eq "early9") { 0x1A8 } else { $script:Command45Capacity })

    $checks = [System.Collections.Generic.List[hashtable]]::new()
    $checks.Add(@{ Name = "allocator-veneer"; Address = $AllocatorAddress; Bytes = "0000A0E101C08FE21CFF2FE1" })
    $checks.Add(@{ Name = "factory-noop-release"; Address = $NoopReleaseAddress; Bytes = "7047FFFF" })
    $checks.Add(@{ Name = "open-capture"; Address = $OpenCaptureAddress; Bytes = "00280390" })
    $checks.Add(@{ Name = "state-post-init"; Address = $StatePostInitAddress; Bytes = "051E13DA" })
    $checks.Add(@{ Name = "state-continuation"; Address = $StateContinuationAddress; Bytes = "2268089C0A996D46D0C516A805AB" })
    $checks.Add(@{ Name = "size-compare"; Address = $ContentSizeCompareAddress; Bytes = $sizeCompare })
    $checks.Add(@{ Name = "content-check"; Address = $ContentCheckAddress; Bytes = $contentCheck })
    $checks.Add(@{ Name = "digest-helper"; Address = $DigestHelperAddress; Bytes = $digestHelper })
    if ($singleVtableDigest) {
        $digestPointer = [BitConverter]::GetBytes([uint32]($DigestHelperAddress -bor 1))
        $checks.Add(@{ Name = "digest-vtable-mode-1"; Address = $DigestMode1Address; Bytes = [Convert]::ToHexString($digestPointer) })
    } else {
        if ($DigestMode0Address -eq 0) { throw "$Name has no digest mode-0 call address" }
        $checks.Add(@{ Name = "digest-mode-1"; Address = $DigestMode1Address; Bytes = $mode1Call })
        $checks.Add(@{ Name = "digest-mode-0"; Address = $DigestMode0Address; Bytes = $mode0Call })
    }
    $checks.Add(@{ Name = "command-45"; Address = $Command45Address; Bytes = $command45 })
    if ($Variant -eq "early9") {
        $checks.Add(@{ Name = "command-45-tail"; Address = $Command45Address + $script:Command45Capacity; Bytes = "5FDF8DE2F08FBDE8" })
    }
    $checks.Add(@{ Name = "command-46-boundary"; Address = $command46Address; Bytes = $command46 })
    $checks.Add(@{ Name = "backend-prefix"; Address = $BackendAddress - 8; Bytes = "0202020240000000" })
    $checks.Add(@{ Name = "backend-zero-gap"; Address = $BackendAddress; ZeroLength = $script:BackendCapacity })
    $checks.Add(@{ Name = "backend-suffix"; Address = $BackendAddress + $script:BackendCapacity; Bytes = "1C00000043000000" })

    return [pscustomobject]@{
        Name = $Name
        Model = $Model
        BaseAddress = $script:Process9BaseAddress
        ObservedVersionRange = $ObservedVersionRange
        RuntimePatchImplemented = $true
        Checks = @($checks)
    }
}

function New-Process9Legacy1ProfileDescriptor {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$ObservedVersionRange,
        [Parameter(Mandatory)][int64]$ExpectedSize,
        [Parameter(Mandatory)][uint64[]]$SegmentAddresses,
        [Parameter(Mandatory)][uint64]$AllocatorAddress,
        [Parameter(Mandatory)][uint64]$DispatcherAddress,
        [Parameter(Mandatory)][int32]$DispatcherArgumentMove,
        [Parameter(Mandatory)][uint64]$OpenCaptureAddress,
        [Parameter(Mandatory)][uint64]$InstalledStateAddress,
        [Parameter(Mandatory)][uint64]$InstalledStateVtableAddress,
        [Parameter(Mandatory)][uint64]$InstalledStateVtableThird
    )

    $segmentNames = @(
        "primary", "config-validate", "config-alloc", "config-init",
        "config-publish", "state", "read", "bounds", "dispatch",
        "capture", "build-archive", "build-file", "build-clone",
        "methods", "get-size"
    )
    $segmentCapacities = @(0x80, 0x30, 0x30, 0x30, 0x20, 0x40, 0x30,
                           0x10, 0x20, 0x20, 0x30, 0x30, 0x30, 0x20, 0x10)
    if ($SegmentAddresses.Count -ne $segmentNames.Count) {
        throw "Legacy1 profile $Name has $($SegmentAddresses.Count) segments; expected $($segmentNames.Count)"
    }

    $vtablePrefixHex = (@(
        [uint32]0x080455C1,
        [uint32]0x080455B1,
        [uint32]$InstalledStateVtableThird,
        [uint32]0x080455A9
    ) | ForEach-Object {
        [Convert]::ToHexString([BitConverter]::GetBytes($_))
    }) -join ""

    $checks = [System.Collections.Generic.List[object]]::new()
    $checks.Add(@{ Name = "allocator"; Address = $AllocatorAddress; Bytes = "30402DE90050A0E144009FE50CD04DE2" })
    $checks.Add(@{ Name = "dispatcher-prefix"; Address = $DispatcherAddress; Bytes = "F04F2DE90040A0E1000090E57CD04DE22008A0E1430050E3" })
    $checks.Add(@{ Name = "dispatcher-argument-move"; Address = $DispatcherAddress + 0x18; Bytes = [Convert]::ToHexString([BitConverter]::GetBytes($DispatcherArgumentMove)) })
    $checks.Add(@{ Name = "dispatcher-jump"; Address = $DispatcherAddress + 0x1C; Bytes = "00F19F37" })
    $checks.Add(@{ Name = "open-capture"; Address = $OpenCaptureAddress; Bytes = "04992960FAE770B5" })
    $checks.Add(@{ Name = "installed-state-hook"; Address = $InstalledStateAddress; Bytes = "0B994161383001F0" })
    $checks.Add(@{ Name = "installed-state-vtable-prefix"; Address = $InstalledStateVtableAddress; Bytes = $vtablePrefixHex })
    $checks.Add(@{ Name = "installed-state-vtable-tail"; Address = $InstalledStateVtableAddress + 0x68; Bytes = "654804080147040829520408" })
    for ($index = 0; $index -lt $segmentNames.Count; $index++) {
        $checks.Add(@{
            Name = "payload-zero-$($segmentNames[$index])"
            Address = $SegmentAddresses[$index]
            ZeroLength = $segmentCapacities[$index]
        })
    }

    return [pscustomobject]@{
        Name = $Name
        Model = "OLD"
        BaseAddress = [uint64]0x08030000
        ExpectedSize = $ExpectedSize
        ObservedVersionRange = $ObservedVersionRange
        RuntimePatchImplemented = $true
        Checks = @($checks)
    }
}

function New-Process9Legacy2ProfileDescriptor {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$ObservedVersionRange,
        [Parameter(Mandatory)][uint64]$Command45Address,
        [Parameter(Mandatory)][uint64]$BackendAddress,
        [Parameter(Mandatory)][uint64]$AllocatorAddress,
        [Parameter(Mandatory)][uint64]$NoopAddress,
        [Parameter(Mandatory)][uint64]$OpenCaptureAddress,
        [Parameter(Mandatory)][uint64]$StatePostInitAddress,
        [Parameter(Mandatory)][uint64]$StateContinuationAddress,
        [Parameter(Mandatory)][uint64]$ContentCheckAddress,
        [Parameter(Mandatory)][uint64]$ContentSizeCompareAddress,
        [Parameter(Mandatory)][uint64]$DigestHelperAddress,
        [Parameter(Mandatory)][uint64]$DigestVtableAddress
    )

    $digestPointerBytes = [BitConverter]::GetBytes([uint32]($DigestHelperAddress -bor 1))
    $checks = @(
        @{ Name = "allocator"; Address = $AllocatorAddress; Bytes = "30402DE90050A0E144009FE50CD04DE2" },
        @{ Name = "noop"; Address = $NoopAddress; Bytes = "70470020" },
        @{ Name = "open-capture"; Address = $OpenCaptureAddress; Bytes = "00280890" },
        @{ Name = "state-post-init"; Address = $StatePostInitAddress; Bytes = "071E0ADA" },
        @{ Name = "state-continuation"; Address = $StateContinuationAddress; Bytes = "20680F9A3B990092020038AB0DA80196" },
        @{ Name = "content-check"; Address = $ContentCheckAddress; Bytes = "0D008142" },
        @{ Name = "size-compare"; Address = $ContentSizeCompareAddress; Bytes = "50400843" },
        @{ Name = "digest-helper"; Address = $DigestHelperAddress; Bytes = "F0B500278FB00D97456A416B040002A8" },
        @{ Name = "digest-vtable"; Address = $DigestVtableAddress; Bytes = [Convert]::ToHexString($digestPointerBytes) },
        @{ Name = "command-return"; Address = $Command45Address - 8; Bytes = "61DF8DE2F08FBDE8" },
        @{ Name = "command-45-safe-prefix"; Address = $Command45Address; Bytes = "34029FE5001094E5" },
        @{ Name = "command-shared-literals"; Address = $Command45Address + 0x15C; Bytes = "800018004001190040011A0080001B00" },
        @{ Name = "command-46-boundary"; Address = $Command45Address + 0x244; Bytes = "74049FE5001094E5" },
        @{ Name = "backend-prefix"; Address = $BackendAddress - 8; Bytes = "0202020240000000" },
        @{ Name = "backend-zero-gap"; Address = $BackendAddress; ZeroLength = 0x80 },
        @{ Name = "backend-suffix"; Address = $BackendAddress + 0x80; Bytes = "1C00000043000000" }
    )
    return [pscustomobject]@{
        Name = $Name
        Model = "OLD"
        BaseAddress = [uint64]0x08030000
        ObservedVersionRange = $ObservedVersionRange
        RuntimePatchImplemented = $true
        Checks = $checks
    }
}

function Get-Process9ProfileDescriptors {
    # Keep this table aligned with RawImgProcess9Profile in arm9/source/patches.c.
    return @(
        (New-Process9Legacy1ProfileDescriptor -Name "retail-o3ds-1.0-layout-v1" -ObservedVersionRange "1.0.0-0" -ExpectedSize 370408 -SegmentAddresses @(0x08088D40, 0x08084F8C, 0x08084FEC, 0x08086550, 0x08086584, 0x0808A320, 0x08085138, 0x080862B8, 0x0808A3B4, 0x08085260, 0x08085394, 0x08085198, 0x08085518, 0x0808545C, 0x08085640) -AllocatorAddress 0x080639E8 -DispatcherAddress 0x0807E318 -DispatcherArgumentMove 0xE1A06001 -OpenCaptureAddress 0x08043D2C -InstalledStateAddress 0x08060268 -InstalledStateVtableAddress 0x08087A00 -InstalledStateVtableThird 0x08068221),
        (New-Process9Legacy1ProfileDescriptor -Name "retail-o3ds-1.1-layout-v1" -ObservedVersionRange "1.1.0-1" -ExpectedSize 370504 -SegmentAddresses @(0x08088D3C, 0x08084F88, 0x08084FE8, 0x0808654C, 0x08086580, 0x0808A380, 0x08085134, 0x080862B4, 0x0808A414, 0x0808525C, 0x08085390, 0x08085194, 0x08085514, 0x08085458, 0x0808563C) -AllocatorAddress 0x08063F98 -DispatcherAddress 0x0807E31C -DispatcherArgumentMove 0xE1A05001 -OpenCaptureAddress 0x08043D2C -InstalledStateAddress 0x08060ABC -InstalledStateVtableAddress 0x080879FC -InstalledStateVtableThird 0x08068221),
        (New-Process9Legacy1ProfileDescriptor -Name "retail-o3ds-3.0-layout-v1" -ObservedVersionRange "3.0.0-5 through 3.1.0-6 (NATIVE_FIRM v5647)" -ExpectedSize 370344 -SegmentAddresses @(0x08088CA0, 0x08084EEC, 0x08084F4C, 0x080864B0, 0x080864E4, 0x0808A2E0, 0x08085098, 0x08086218, 0x0808A3E4, 0x080851C0, 0x080852F4, 0x080850F8, 0x08085478, 0x080853BC, 0x080855A0) -AllocatorAddress 0x08063F0C -DispatcherAddress 0x0807E308 -DispatcherArgumentMove 0xE1A05001 -OpenCaptureAddress 0x08043D2C -InstalledStateAddress 0x08060A30 -InstalledStateVtableAddress 0x08087960 -InstalledStateVtableThird 0x080681D9),
        (New-Process9Legacy2ProfileDescriptor "retail-o3ds-2.0-layout-v1" "2.0.0-2" 0x08089650 0x08092958 0x08068C00 0x08055460 0x080752C8 0x08064F6E 0x08064F88 0x0804930A 0x08049434 0x080494CA 0x08091540),
        (New-Process9Legacy2ProfileDescriptor "retail-o3ds-2.1-layout-v1" "2.1.0-3/4" 0x0808973C 0x08092A44 0x08068BF8 0x080554F8 0x08075374 0x08064EE6 0x08064F00 0x0804931E 0x08049448 0x080494DE 0x0809162C),
        (New-Process9Legacy2ProfileDescriptor "retail-o3ds-2.2-layout-v1" "2.2.0-4" 0x08089814 0x08092B1C 0x08068DAC 0x080555A8 0x0807541C 0x08065012 0x0806502C 0x08049412 0x0804953C 0x080495D2 0x08091704),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-4.0-4.5-layout-v1" "OLD" "4.0.0-7 through 4.5.0-10" "4x" 0x0808CCC4 0x08096DB0 0x0802AD34 0x080286F8 0x08079B5A 0x08061906 0x08061932 0x0806F43E 0x0806F300 0x0806F4CA 0x08095694),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-5.0-layout-v1" "OLD" "5.0.0-11" "pre6" 0x08089F78 0x08093AF4 0x0802B18C 0x08028780 0x0807929A 0x0805FB22 0x0805FB4E 0x0806ED9E 0x0806EC98 0x0806EE1A 0x0806EEB4 0x0806EFB4),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-5.1-layout-v1" "OLD" "5.1.0-11" "pre6" 0x0808A008 0x08093B88 0x0802B18C 0x08028780 0x08079302 0x0805FB1E 0x0805FB4A 0x0806ED9A 0x0806EC94 0x0806EE16 0x0806EEB0 0x0806EFB0),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-6.0-6.3-layout-v1" "OLD" "6.0.0-11 through 6.3.0-12" "pre9" 0x08089DD8 0x08093888 0x0802B1D0 0x08028A10 0x08079366 0x0805F8C6 0x0805F8F2 0x0806EDC2 0x0806ECBC 0x0806EE40 0x0806EEF8 0x0806F070),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-7.0-7.1-layout-v1" "OLD" "7.0.0-13 through 7.1.0-16" "pre9" 0x08089F58 0x08093A08 0x0802B0F0 0x08028978 0x080793AE 0x0805F756 0x0805F782 0x0806EB22 0x0806EA1C 0x0806EBA0 0x0806EC58 0x0806EDD0),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-7.2-layout-v1" "OLD" "7.2.0-17" "pre9" 0x08089F5C 0x08093A0C 0x0802B0F0 0x08028978 0x080793B2 0x0805F75A 0x0805F786 0x0806EB26 0x0806EA20 0x0806EBA4 0x0806EC5C 0x0806EDD4),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-8.0-8.1-layout-v1" "OLD" "8.0.0-18 through 8.1.0-19" "pre9" 0x0808A23C 0x08093D04 0x0802B0F0 0x08028978 0x08079632 0x0805F162 0x0805F18E 0x0806ED22 0x0806EC1C 0x0806EDA0 0x0806EE58 0x0806EFD0),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-9.0-9.2-layout-v1" "OLD" "9.0.0-20 through 9.2.0-20" "early9" 0x0808A328 0x08093B60 0x0802B140 0x08028978 0x080796C6 0x0805F8EE 0x0805F91A 0x0806EDAA 0x0806ECA4 0x0806EE28 0x0806EEE0 0x0806F058),
        (New-Process9HistoricalProfileDescriptor "retail-n3ds-9.0-9.2-layout-v1" "NEW" "9.0.0-20 through 9.2.0-20" "early9" 0x0808B280 0x08094D5C 0x0802B140 0x08028978 0x08079F7A 0x080607AE 0x080607DA 0x0806F6AE 0x0806F5A8 0x0806F72C 0x0806F7E4 0x0806F95C),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-9.3-9.5-layout-v1" "OLD" "9.3.0-21 through 9.5.0-23" "early9" 0x0808A400 0x08093C58 0x0802B140 0x08028978 0x0807971E 0x0805F93E 0x0805F96A 0x0806EE02 0x0806ECFC 0x0806EE80 0x0806EF38 0x0806F0B0),
        (New-Process9HistoricalProfileDescriptor "retail-n3ds-9.3-9.5-layout-v1" "NEW" "9.3.0-21 through 9.5.0-23" "early9" 0x0808A464 0x08093CBC 0x0802B140 0x08028978 0x0807971E 0x0805F93E 0x0805F96A 0x0806EE02 0x0806ECFC 0x0806EE80 0x0806EF38 0x0806F0B0),
        (New-Process9HistoricalProfileDescriptor "retail-o3ds-9.6-9.9-layout-v1" "OLD" "9.6.0-24 through 9.9.0-26" "late" 0x0808A478 0x08093DB4 0x0802B12C 0x08028978 0x080797CE 0x0805F2AA 0x0805F2D6 0x0806EDEA 0x0806ECF8 0x0806EE6C 0x0806EF1C 0x0806F080),
        (New-Process9HistoricalProfileDescriptor "retail-n3ds-9.6-9.9-layout-v1" "NEW" "9.6.0-24 through 9.9.0-26" "late" 0x0808A4E8 0x08093E24 0x0802B12C 0x08028978 0x080797CE 0x0805F2AA 0x0805F2D6 0x0806EDEA 0x0806ECF8 0x0806EE6C 0x0806EF1C 0x0806F080),
        (New-Process9ProfileDescriptor "retail-o3ds-10.0-10.3-layout-v1" "OLD" "10.0.0-27 through 10.3.0-28" 0x08089400 0x08092D10 0x0802B134 0x080289A0 0x08078B52 0x0805E97A 0x0805E9A6 0x0806E3E2 0x0806E2F0 0x0806E464 0x0806E514 0x0806E678),
        (New-Process9ProfileDescriptor "retail-o3ds-10.4-10.7-layout-v1" "OLD" "10.4.0-29 through 10.7.0-32" 0x0808941C 0x08092D2C 0x0802B134 0x080289A0 0x08078B6E 0x0805E97E 0x0805E9AA 0x0806E3E6 0x0806E2F4 0x0806E468 0x0806E518 0x0806E67C),
        (New-Process9ProfileDescriptor "retail-o3ds-11.0-11.1-layout-v1" "OLD" "11.0.0-33 through 11.1.0-34" 0x080894D8 0x08093A28 0x0802B134 0x080289A0 0x08078C02 0x0805E992 0x0805E9BE 0x0806E47A 0x0806E388 0x0806E4FC 0x0806E5AC 0x0806E710),
        (New-Process9ProfileDescriptor "retail-o3ds-11.2-layout-v1" "OLD" "11.2.0-35" 0x08089524 0x08093A74 0x0802B134 0x080289A0 0x08078C42 0x0805E97A 0x0805E9A6 0x0806E4BA 0x0806E3C8 0x0806E53C 0x0806E5EC 0x0806E750),
        (New-Process9ProfileDescriptor "retail-o3ds-11.3-layout-v1" "OLD" "11.3.0-36" 0x08089560 0x08093B50 0x0802B134 0x080289A0 0x08078C46 0x0805EA56 0x0805EA82 0x0806E4BE 0x0806E3CC 0x0806E540 0x0806E5F0 0x0806E754),
        (New-Process9ProfileDescriptor "retail-o3ds-11.4-11.7-layout-v1" "OLD" "11.4.0-37 through 11.7.0-40" 0x08089590 0x08093B80 0x0802B134 0x080289A0 0x08078C5A 0x0805EA6A 0x0805EA96 0x0806E4D2 0x0806E3E0 0x0806E554 0x0806E604 0x0806E768),
        (New-Process9ProfileDescriptor "retail-n3ds-10.0-10.3-layout-v1" "NEW" "10.0.0-27 through 10.3.0-28" 0x08089470 0x08092D80 0x0802B134 0x080289A0 0x08078B52 0x0805E97A 0x0805E9A6 0x0806E3E2 0x0806E2F0 0x0806E464 0x0806E514 0x0806E678),
        (New-Process9ProfileDescriptor "retail-n3ds-10.4-10.7-layout-v1" "NEW" "10.4.0-29 through 10.7.0-32" 0x0808948C 0x08092D9C 0x0802B134 0x080289A0 0x08078B6E 0x0805E97E 0x0805E9AA 0x0806E3E6 0x0806E2F4 0x0806E468 0x0806E518 0x0806E67C),
        (New-Process9ProfileDescriptor "retail-n3ds-11.0-11.1-layout-v1" "NEW" "11.0.0-33 through 11.1.0-34" 0x08089544 0x08093A94 0x0802B134 0x080289A0 0x08078BFE 0x0805E98E 0x0805E9BA 0x0806E476 0x0806E384 0x0806E4F8 0x0806E5A8 0x0806E70C),
        (New-Process9ProfileDescriptor "retail-n3ds-11.2-layout-v1" "NEW" "11.2.0-35" 0x08089594 0x08093AE4 0x0802B134 0x080289A0 0x08078C42 0x0805E9D2 0x0805E9FE 0x0806E4BA 0x0806E3C8 0x0806E53C 0x0806E5EC 0x0806E750),
        (New-Process9ProfileDescriptor "retail-n3ds-11.3-layout-v1" "NEW" "11.3.0-36" 0x080895D0 0x08093BC0 0x0802B134 0x080289A0 0x08078C42 0x0805EA52 0x0805EA7E 0x0806E4BA 0x0806E3C8 0x0806E53C 0x0806E5EC 0x0806E750),
        (New-Process9ProfileDescriptor "retail-n3ds-11.4-11.7-layout-v1" "NEW" "11.4.0-37 through 11.7.0-40" 0x08089608 0x08093BF8 0x0802B134 0x080289A0 0x08078C56 0x0805EA66 0x0805EA92 0x0806E4CE 0x0806E3DC 0x0806E550 0x0806E600 0x0806E764),
        (New-Process9ProfileDescriptor "retail-o3ds-11.8-plus-layout-v1" "OLD" "11.8.0-41 through 11.17.0-50" 0x08089880 0x080940D8 0x0802B0CC 0x08028938 0x08078F52 0x0805EC8A 0x0805ECB6 0x0806E7CA 0x0806E6D8 0x0806E84C 0x0806E8FC 0x0806EA60),
        (New-Process9ProfileDescriptor "retail-n3ds-11.8-plus-layout-v1" "NEW" "11.8.0-41 through 11.17.0-50" 0x080898FC 0x08094154 0x0802B0CC 0x08028938 0x08078F52 0x0805EC8A 0x0805ECB6 0x0806E7CA 0x0806E6D8 0x0806E84C 0x0806E8FC 0x0806EA60)
    )
}

function Test-Process9ProfileMatrix {
    param(
        [Parameter(Mandatory)][byte[]]$Code,
        [Parameter(Mandatory)][uint64]$BaseAddress,
        [string]$RequestedVersion,
        [ValidateSet("OLD", "NEW")][string]$RequestedModel
    )

    $candidateResults = [System.Collections.Generic.List[object]]::new()
    foreach ($descriptor in Get-Process9ProfileDescriptors) {
        $checkResults = [System.Collections.Generic.List[object]]::new()
        foreach ($check in $descriptor.Checks) {
            [int64]$offset = [int64]($check.Address - $BaseAddress)
            $expected = if ($check.ContainsKey("Bytes")) { ConvertTo-Process9Bytes $check.Bytes } else { [byte[]]::new([int]$check.ZeroLength) }
            $inRange = $offset -ge 0 -and $offset + $expected.Length -le $Code.LongLength
            $actual = [byte[]]::new($expected.Length)
            $matched = $inRange
            if ($inRange) {
                [Array]::Copy($Code, $offset, $actual, 0, $actual.Length)
                for ($index = 0; $index -lt $expected.Length; $index++) {
                    if ($actual[$index] -ne $expected[$index]) { $matched = $false; break }
                }
            }
            $checkResults.Add([pscustomobject]@{
                name = $check.Name
                address = "0x$($check.Address.ToString('X8'))"
                offset = if ($offset -ge 0) { "0x$($offset.ToString('X'))" } else { $offset }
                expected = [Convert]::ToHexString($expected)
                actual = if ($inRange) { [Convert]::ToHexString($actual) } else { $null }
                matched = $matched
            })
        }
        $anchorsMatched = @($checkResults | Where-Object { -not $_.matched }).Count -eq 0
        $expectedSizeProperty = $descriptor.PSObject.Properties["ExpectedSize"]
        $sizeMatched = $null -eq $expectedSizeProperty -or $Code.LongLength -eq [int64]$expectedSizeProperty.Value
        $candidateResults.Add([pscustomobject]@{
            name = $descriptor.Name
            observedVersionRange = $descriptor.ObservedVersionRange
            expectedModel = $descriptor.Model
            expectedBaseAddress = "0x$($descriptor.BaseAddress.ToString('X8'))"
            expectedSize = if ($null -ne $expectedSizeProperty) { [int64]$expectedSizeProperty.Value } else { $null }
            baseAddressMatched = $BaseAddress -eq $descriptor.BaseAddress
            sizeMatched = $sizeMatched
            anchorsMatched = $anchorsMatched
            matched = $BaseAddress -eq $descriptor.BaseAddress -and $sizeMatched -and $anchorsMatched
            runtimePatchImplemented = $descriptor.RuntimePatchImplemented
            checks = $checkResults
        })
    }

    $matches = @($candidateResults | Where-Object matched)
    $selected = if ($matches.Count -eq 1) { $matches[0] } else { $null }
    $identityMatched = $null -ne $selected -and ([string]::IsNullOrWhiteSpace($RequestedModel) -or $selected.expectedModel -eq $RequestedModel)
    return [pscustomobject]@{
        matchCount = $matches.Count
        matchedProfiles = @($matches | ForEach-Object name)
        uniqueMatch = $matches.Count -eq 1
        failClosed = $matches.Count -eq 1
        name = if ($null -ne $selected) { $selected.name } else { $null }
        observedVersionRange = if ($null -ne $selected) { $selected.observedVersionRange } else { $null }
        expectedModel = if ($null -ne $selected) { $selected.expectedModel } else { $null }
        identityMatched = $identityMatched
        anchorsMatched = $null -ne $selected -and $selected.anchorsMatched
        matched = $matches.Count -eq 1
        runtimePatchImplemented = $null -ne $selected -and $selected.runtimePatchImplemented
        runtimePatchAvailable = $null -ne $selected -and $selected.runtimePatchImplemented -and $identityMatched
        ghidraSurveyCompatible = $null -ne $selected -and $RequestedVersion -eq "11.17.0-50" -and $RequestedModel -eq "OLD" -and $selected.name -eq "retail-o3ds-11.8-plus-layout-v1"
        candidates = $candidateResults
    }
}

Export-ModuleMember -Function Get-Process9ProfileDescriptors, Test-Process9ProfileMatrix
