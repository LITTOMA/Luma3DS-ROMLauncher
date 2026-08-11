# Process9 reverse-engineering notes (11.17 O3DS)

This directory contains a target-oriented Ghidra analysis of the decrypted
Process9 image dumped before Luma patches are applied.

## Import facts

- Binary: `process9.bin`
- Load address: `0x08028000`
- Size: `0x0006DA00`
- Address range: `0x08028000..0x080959FF`
- Ghidra language: `ARM:LE:32:v5t:default`
- Current recovered function count after vtable seeding: 3932

The persistent Ghidra project is `analysis/ghidra/Process9_11_17.gpr`.

## Responsibility boundary

Process9 is not the entire title launcher. It is the ARM9-side trusted content
and storage backend. In the relevant paths it:

- selects NAND/SD installed content or GameCard content;
- consumes ticket/TMD/NCCH metadata;
- creates archive and file objects;
- performs or configures trusted verification/decryption;
- exposes the results to ARM11 through PxiPM, PxiFS and PxiAM9 requests.

Other components still have distinct responsibilities:

- HOME Menu / NS enumerate and select titles;
- AM exposes title installation/enumeration APIs;
- PM coordinates launch and process registration;
- Loader fetches the exheader and ExeFS `.code`, creates the CodeSet/process,
  and applies Luma loader/LayeredFS patches;
- the ARM11 kernel creates and runs the process.

An installed CIA is not launched as a CIA. Installation produces ticket/TMD
state and one or more `.app` NCCH files. Runtime content access uses those
installed objects.

## Confirmed official content path

### Physical source selection

`SelectCardOrInstalledContentPath` at `0x0803EF6C` is a unified selector:

- a zero title/program identity produces `card:%d`;
- an installed title resolves its content ID through the TMD and produces
  `nand:/title/%08x/%08x/content/%08x.app` (or the TWL equivalent).

`OpenCardOrInstalledNcch` at `0x0806EE40` opens that path, initializes an NCCH
parser at object offset `+0x28`, and constructs the higher-level content state.

### Installed-media archive path

```text
OpenArchive_MediaDispatcher            0x08060374
  -> OpenArchive_InstalledMediaFrontend 0x0802CF90
  -> GetOrCreateTitleMediaArchiveState  0x0805EA70
  -> vtable + 0x6C                      0x0806C4FC
  -> NcchFactoryOpenOrGet               0x0806E068
  -> NcchObjectAttachBackingFile        0x08059210
  -> NcchParserInitialize               0x0806FDCC
  -> NcchArchiveOpenFile                0x08076C1C
```

Evidence for the indirect edge is explicit: vtable address `0x08091D24` plus
`0x6C` is slot `0x08091D90`, which contains Thumb pointer `0x0806C4FD`.

`NcchArchiveOpenFile` is the official archive-side dispatcher used for NCCH
members such as ExeFS `.code`, icon, banner and logo, and for the RomFS-facing
objects. Reusing this layer avoids separate icon/banner-specific hooks.

## Important recovered structures

### NCCH backing factory

The factory consumed by `0x0806E068` is at least `0x1C` bytes:

```c
struct NcchBackingFactory {
    void **vtable;          // +0x00
    uint32_t field04;       // +0x04
    uint32_t field08;       // +0x08
    void *cachedNcch;       // +0x0C
    RecursiveLock lock;     // +0x10..+0x1B
};
```

The official constructor is `0x0806E170`. The factory vtable is at
`0x08091ED4`; its Open slot is `+0x08`. The official adapter method at
`0x0806F840` delegates to an inner source object's `vtable+0x08`.

### NCCH object

`0x0806E068` allocates a `0x1A0`-byte object and initializes it through
`0x08059210 -> 0x0806FDCC`. The fields at `+0x190..+0x19C` are cache identity,
not a file-size tuple:

- `+0x190`: media/type/index byte;
- `+0x194/+0x198`: a two-word identity pair (very likely title/program ID);
- `+0x19C`: request/content discriminator.

The current experimental hook passes `ncchSize` as the final argument to
`0x0806E068`. Ghidra proves that interpretation is wrong: the value is stored
as the cache discriminator. No confirmed consumer uses these fields as
cryptographic key/CTR material.

### IFile Read

The official outer SD file vtable is at `0x08091FE0`; Read is the `+0x38` slot
at `0x08092018` and points to `0x0806475C`. `NcchReadExact` at `0x0805E1F0`
uses that interface and checks that the requested byte count was fully read.

## Recommended donorless design

Do not make a donor title or a global Read hook the production abstraction.
Create one shared `RawProgramRecord` keyed by virtual Title ID, for example:

```c
struct RawProgramRecord {
    uint64_t titleId;
    uint8_t mediaType;
    char romPath[];
    uint64_t ncchOffset;
    uint64_t ncchSize;
    uint32_t partitionIndex;
    RawNcchSource *source;
};
```

The same record must be visible to three paths:

1. PxiAM9 enumeration makes HOME Menu aware of the virtual title.
2. PxiPM registration/GetProgramInfo resolves its exheader and program identity.
3. PxiFS archive/file operations resolve ExeFS, icon/banner and RomFS from the
   same NCCH source.

The best content injection boundary is the existing source-factory/IFile layer
immediately before `0x0806E068`. A `RawNcchSource` should own or reference-count
the SD file and implement Read as:

```text
physicalOffset = selectedNcchOffset + logicalNcchOffset
```

It should then pass through the official chain
`0x0806E068 -> 0x08059210 -> 0x0806FDCC` and the official NCCH archive methods.
This preserves the system's NCCH parsing, ExeFS/RomFS objects and verification
logic while changing only the physical content source.

A path-only rewrite at `0x0803EF6C` is insufficient because a `.3ds` file starts
with NCSD while the downstream parser expects an NCCH header at logical offset
zero. An offset-aware source adapter is still required.

## Current experimental-path limitations

- The captured outer SD file object is borrowed; a production backend needs
  explicit lifetime/refcount ownership.
- The final `0x0806E068` parameter is not NCCH size.
- The experimental Prepare path is useful for ABI validation only. It is not a
  complete PxiPM/PxiFS program record and should not become the final route.
- HOME title enumeration alone cannot make Loader and FS resolve a virtual
  title; all three service paths must share one record.

## Generated analysis artifacts

- `survey.txt`: decompiled anchors and caller/callee sets.
- `string-xrefs.txt`: installed-content/GameCard path string references.
- `address-xrefs.txt`: selected vtable and data references.
- `pxipm.md`: recovered PxiPM command ABI, live-record layout and preferred
  RawProgramRecord insertion boundary.
- `pxipm-survey.txt`: PxiPM dispatcher and program-lifetime pseudocode.
- `tools/ghidra/Process9SeedSymbols.java`: repeatable symbols, Thumb functions,
  and vtable seeding.
- `tools/ghidra/Process9Survey.java`: target decompilation exporter.
- `tools/ghidra/Process9PxiPmSurvey.java`: PxiPM-specific decompilation exporter.
- `tools/ghidra/Process9StringXrefs.java`: content string cross-reference exporter.
- `tools/ghidra/Process9AddressXrefs.java`: selected address-reference exporter.

## Next reverse-engineering targets

1. Implement the raw-aware `ProgramContentFactory::Open` wrapper documented in
   `pxipm.md` while leaving official PxiPM handle management intact.
2. Type `0x0806C4FC`, `0x0806E068`, the `0x1A0` NCCH object and both source
   vtables in Ghidra so the decompiler propagates meaningful parameters.
3. Identify every consumer of `+0x190..+0x19C` before replacing cache identity.
4. Implement a reference-counted, offset-aware raw NCCH source.
5. Validate one virtual program through exheader, `.code`, icon/banner and RomFS
   before reconnecting HOME Menu enumeration.
