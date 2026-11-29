# Process9 firmware analyzer

`Analyze-Process9Firmware.ps1` automates the reproducible path from a Nintendo
3DS system-update ZIP to the decrypted `Process9` code used for ARM9 patch
compatibility work.

The default source is the matching release asset from
`THZoria/3DS_Firmware`. The script reads the ZIP central directory with HTTP
Range requests and downloads only the NATIVE_FIRM CIA member, rather than the
entire firmware archive. It then:

1. downloads a pinned official `ctrtool` build and verifies both archive and
   executable SHA-256 hashes;
2. decrypts the NATIVE_FIRM CIA and extracts `firm.bin`;
3. runs `firmtool` inside the existing `luma3ds-build:rawimg-trace` Docker image;
4. extracts `Process9.cxi`, its exheader, and `process9.bin`;
5. validates the binary against known patch anchors and injection ranges;
6. writes the artifacts and a machine-readable `report.json`;
7. optionally runs the existing profile-specific Ghidra headless surveys.

Profile recognition is a matrix operation: every descriptor is evaluated, and
the sample is accepted only when **exactly one** descriptor matches. A zero or
multiple match is fail-closed, including when `-RequireProfileMatch` is used.

## Requirements

- PowerShell 7
- Docker with the `luma3ds-build:rawimg-trace` image
- Internet access for GitHub mode
- Ghidra 12.1.2 and Java 21 only when `-RunGhidra` is used

The raw binary is imported as `ARM:LE:32:v5t` with the `default` compiler
specification and the load address read from the extracted Process9 exheader.

## Examples

Analyze the 11.17 European Old 3DS firmware:

```powershell
pwsh -NoProfile -File tools\firmware\Analyze-Process9Firmware.ps1 `
  -Version 11.17.0-50 -Region E -Model OLD
```

Require the binary to match an already implemented ARM9 runtime profile:

```powershell
pwsh -NoProfile -File tools\firmware\Analyze-Process9Firmware.ps1 `
  -Version 11.17.0-50 -Region E -Model OLD -RequireProfileMatch
```

Run the existing Ghidra surveys after profile validation:

```powershell
pwsh -NoProfile -File tools\firmware\Analyze-Process9Firmware.ps1 `
  -Version 11.17.0-50 -Region E -Model OLD -RunGhidra `
  -GhidraHome <path-to-ghidra-12.1.2>
```

Analyze a complete update ZIP downloaded from another source such as
Darthsternie:

```powershell
pwsh -NoProfile -File tools\firmware\Analyze-Process9Firmware.ps1 `
  -Version 11.17.0-50 -Region E -Model OLD `
  -FirmwareZip <path-to-firmware-zip>
```

Early update archives sometimes omit NATIVE_FIRM even though a contemporary
retail game card contains the complete system-update set.  The analyzer can
read the appropriate update partition directly from a local CCI/`.3ds` image.
Old 3DS uses partition 7 and New 3DS uses partition 6; only that partition is
copied to the temporary work tree, and it is deleted after Process9 extraction:

```powershell
pwsh -NoProfile -File tools\firmware\Analyze-Process9Firmware.ps1 `
  -Version 2.2.0-4 -Region J -Model OLD `
  -GameCardRom <path-to-gamecard-rom> `
  -ThreeDsTool <path-to-3dstool>
```

The report records the complete source-ROM SHA-256, size, selected update
partition, card-header CVer TitleID/version, decoded display core, NATIVE_FIRM
member/TMD title version, and 3dstool executable SHA-256. `-Version` and
`-Region` must agree with the card-header CVer or the analyzer fails before
extracting anything. The ROM itself,
update CFA, RomFS, and the other update CIAs are never retained by the analyzer.

When a repository's release tag differs from the actual system version, keep
the version used for the report/output path and pass the repository tag
separately.  For example, the Japanese launch New 3DS firmware is version
`8.1.0-0`, but its archive release tag is `8.1.0-0New`:

```powershell
pwsh -NoProfile -File tools\firmware\Analyze-Process9Firmware.ps1 `
  -Version 8.1.0-0 -ReleaseTag 8.1.0-0New -Region J -Model NEW `
  -AssetName 8.1.0-0J.zip
```

If the GitHub API is rate-limited but the exact release asset URL is already
known, `-AssetUrl` bypasses only the metadata API.  The analyzer still uses
HTTP ranges and downloads just the matching NATIVE_FIRM CIA member:

```powershell
pwsh -NoProfile -File tools\firmware\Analyze-Process9Firmware.ps1 `
  -Version 2.2.0-1 -Region E -Model OLD -AssetName 2.2.0-1E-OLD.zip `
  -AssetUrl https://github.com/THZoria/3DS_Firmware/releases/download/2.2.0-1/2.2.0-1E-OLD.zip
```

The default output directory is:

```text
analysis/firmware/<version>-<region>-<model>/
```

By default the analyzer retains only `process9.bin` and `report.json`.  The
larger `native_firm.bin`, `Process9.cxi`, and `process9.exheader` intermediates
are hashed into the report and then discarded with the temporary work tree.
Pass `-KeepIntermediateArtifacts` only when those files are needed for a
separate investigation.

`report.json` records the source, tool digest, artifact digests, Process9 load
address, every descriptor candidate and check, the unique-match count, and
optional Ghidra output paths. A full-file hash is retained for provenance, but
compatibility is decided by exact code anchors and cave boundaries rather than
by SHA-256 alone, because regional builds can differ in unrelated data tables.

## Recheck an extracted sample matrix

`Verify-Process9ProfileMatrix.ps1` is read-only. It reopens each
`process9.bin` and its base address from `process9.exheader` or `report.json`, evaluates
the complete descriptor matrix, prints one concise row per sample, a profile
count summary, and exits nonzero on any missing artifact, unknown sample, or
ambiguous match.

```powershell
pwsh -NoProfile -File tools\firmware\Verify-Process9ProfileMatrix.ps1
```

Use a different extracted-artifact root when needed:

```powershell
pwsh -NoProfile -File tools\firmware\Verify-Process9ProfileMatrix.ps1 `
  -FirmwareRoot <path-to-firmware-analysis>
```

## Current profile coverage

`Process9ProfileMatrix.psm1` currently contains all 33 runtime descriptors for
which an extracted Process9 family has been verified: two dedicated Old 3DS
1.0/1.1 descriptors, three dedicated Old 3DS 2.0/2.1/2.2 descriptors, one
Old 3DS 3.0 descriptor, and 27 retail 4.x–11.x OLD/NEW descriptors. The 1.x
and 3.0 descriptors use load base
`0x08030000`, require an exact Process9 file size, and check the private
dispatcher hook, old IFile/state ABI, official installed-state vtable, and all
15 fragmented payload zero ranges. The 2.x
descriptors use load base `0x08030000` and check
the exact `0x15C` safe command prefix, untouched shared literal pool, command
46 boundary, old IFile/state/content/digest anchors, and the `0x80` backend.
The historical descriptor builder separately models the 4.x direct-vtable
digest path, 5.x pre-6 digest wrappers, 6.x–8.x early-r5/pre-9 command shape,
9.0–9.5 early-r5 command handlers with a real `0x1A8` span, and the 9.6+
late-r4 ABI. Every descriptor checks the allocator/no-op and all relevant
hook/helper signatures, the exact command boundary, and the backend prefix,
complete `0x80`-byte zero range, and suffix. The 9.0–9.5 profiles additionally
check the final eight bytes of the original handler before checking command 46
at `start + 0x1A8`.

The checked-in sample set currently yields 88/88 unique matches over 1.0–11.17.
The 2.2 sample is Japanese and came from a game-card update partition. The 3.0
sample is the Process9-equivalent initial SAFE_MODE_FIRM image downloaded from
Nintendo CDN with both requested and source signed TMD hashes pinned and the
content hash verified. Most other early samples are European. Empty failed
download-attempt directories are removed and are not counted as samples.
Unseen regional binaries and system revisions remain fail-closed until their
actual Process9 images pass the same evidence requirements.

The reusable range-boundary and profile survey scripts cover the reviewed
10.x layouts. Other symbol/survey scripts may still be restricted to the
specific Process9 build for which their function addresses were derived.
