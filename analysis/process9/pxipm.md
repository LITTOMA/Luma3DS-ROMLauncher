# Process9 PxiPM registration path (11.17 O3DS)

This note records the recovered PxiPM command dispatcher, the program-handle
lifetime, and the boundary at which a donorless `RawProgramRecord` should be
introduced.  All addresses use the `process9.bin` load base `0x08028000`.

## Command dispatcher and wire ABI

The PxiPM dispatcher is ARM code at `0x0808A3B0`.  It dispatches on
`commandBuffer[0] >> 16` and has exactly three supported commands.

| Command | Request | Internal Thumb handler | Call site | Response |
|---|---:|---:|---:|---:|
| GetProgramInfo | `0x00010082` | `0x0803E76C` | `0x0808A458` | `0x00010041` |
| RegisterProgram | `0x00020200` | `0x0803E548` | `0x0808A504` | `0x000200C0` |
| UnregisterProgram | `0x00030080` | `0x0803E704` | `0x0808A580` | `0x00030040` |

The response/request constants physically present after the dispatcher are:

```text
0808A598 D900182F  unsupported command
0808A59C D9001830  malformed GetProgramInfo request
0808A5A0 00010082  exact GetProgramInfo request header
0808A5A4 00010041  GetProgramInfo response header
0808A5A8 000200C0  RegisterProgram response header
0808A5AC 00030040  UnregisterProgram response header
```

`GetProgramInfo` additionally requires `(commandBuffer[3] & 0xff) == 4`,
constructs a 0x400-byte output/static-buffer cursor around
`commandBuffer[4]`, and returns descriptor word `4` in response word 2.

The request layouts are therefore:

```c
// cmd 1, 0x00010082
struct PxiPmGetProgramInfoRequest {
    uint32_t header;
    uint64_t programHandle;
    uint32_t staticBufferDescriptor;
    void *output;
};

// cmd 2, 0x00020200
struct PxiPmRegisterProgramRequest {
    uint32_t header;
    FS_ProgramInfo title;   // 16 bytes
    FS_ProgramInfo update;  // 16 bytes
};

// cmd 3, 0x00030080
struct PxiPmUnregisterProgramRequest {
    uint32_t header;
    uint64_t programHandle;
};
```

## PxiPM manager and live record

The dispatcher receives its service state as argument 2 and passes it as
argument 1 to all three internal handlers.  The fields proven by the three
handlers are:

```c
struct PxiPmManager {
    PxiPmRecord *listHead;       // +0x00, circular intrusive list
    ProgramBackend *backend;     // +0x04
    RecursiveLock recordLock;    // +0x08 ...
};

struct PxiPmRecord {             // allocation size 0x28
    PxiPmRecord *next;            // +0x00
    PxiPmRecord *prev;            // +0x04
    uint64_t programHandle;       // +0x08
    uint8_t arm9AccessBits[0x10]; // +0x10, copied from exheader +0x3F0
    uint8_t usesGameCard;         // +0x20, either mediaType == 2
    uint8_t reserved[7];          // +0x21
};
```

`0x0803E548` allocates the record with a 0x28-byte allocation, links it into
the circular list, and copies the final 16 bytes of the verified 0x400-byte
exheader information into `record + 0x10`.  `0x0803EC74` increments the eight
global ARM9-access reference classes represented by that field.  The inverse
operation is `0x0803ECBC` during unregister.

The low-level backend used here is `manager->backend + 0x34C0`.  Its proven
handle-table portion is:

```c
struct ProgramHandleRegistry {
    void *root;                 // +0x00
    uint32_t unknown04;         // +0x04
    RecursiveLock lock;         // +0x08 ...
    uint64_t slots[64];         // +0x18
};
```

The 64-bit program handle is an opaque pair returned by the official
archive/program-content registration path.  `0x080514D4` is only its move
helper: it copies the pair and clears the source.  It is not a random-number
or handle generator.

## RegisterProgram

The confirmed call chain is:

```text
PxiPM dispatcher                    0808A3B0
  RegisterProgram                   0803E548
    build two 16-byte internal ProgramLocation values
    OpenAndRegisterProgram          08076B24
      OpenProgramAndAllocateSlot    080769FC
        OpenProgramContent          08076F9C
          OpenArchiveByMediaType    08060374
          ... official ProgramContent archive/factory path ...
        optionally validate first 0x400 bytes / marker
        reserve one of 64 handle slots at registry +0x18
    GetAndValidateProgramInfo        0803E7D0
    allocate/link 0x28 PxiPmRecord
```

`0x08076B24` converts each public `FS_ProgramInfo` into this internal value:

```c
struct ProgramLocation {
    uint64_t programId;   // +0x00
    uint32_t index;       // +0x08, zero for these PxiPM calls
    uint8_t mediaType;    // +0x0C
    uint8_t pad[3];
};
```

`0x08076F9C` first opens the NAND/SD/GameCard media archive with
`0x08060374`, then constructs and registers the title/update program-content
object.  On success `0x080769FC` transfers its opaque pair into both the
PxiPM reply and the first free slot of the 64-entry registry.

After that succeeds, `0x0803E548` deliberately calls the same validation path
as command 1 before publishing the PxiPM record.  A raw backend that returns a
normal compatible ProgramContent/NCCH object therefore receives the official
handle, validation, bookkeeping, and cleanup automatically.

## GetProgramInfo

The command-1 handler `0x0803E76C` locks the manager and calls
`0x0803E7D0`.  The latter caches one program handle and its verified metadata:

```text
cached handle         0x08094F58 (8 bytes)
exheader output       0x080DE718 (0x400 bytes; runtime/BSS address)
access descriptor     0x080DE318 (0x400 bytes; runtime/BSS address)
validation state      0x080DE918
```

For a cache miss, it performs:

```text
ReadProgramPart0  08076BBC
  -> common operation 08076BD0(part=0, size=0x400, programHandle)
ReadProgramPart1  08076F86
  -> common operation 08076BD0(part=1, size=0x400, programHandle)
ValidateExheaderAndAccessDescriptor 0803EA84
```

`0x08076BD0` resolves the opaque handle to the registered content object and
calls its virtual method at `vtable + 0x64`.  The first 0x400-byte result is
what Loader receives through `PXIPM_GetProgramInfo`; the second is the access
descriptor used to validate it.  The final copy into the ARM11 static buffer
is made by `0x0805BA6E`.

This is important for the raw-image design: bypassing command 1 by merely
copying an unverified exheader would discard an official security and
compatibility stage that can instead be reused.

## UnregisterProgram

`0x0803E704` executes these steps:

1. `0x08055F04` finds the handle in the 64-entry registry and removes the
   underlying archive/program mapping.
2. `0x0803E8A8` finds the matching 0x28-byte PxiPM record.
3. `0x0803ECBC` releases its ARM9-access reference classes.
4. `0x0808194A` unlinks it from the circular list.
5. A GameCard-specific reference is released when `record->usesGameCard` is
   set, then the 0x28-byte record is freed.

## RawProgramRecord insertion decision

The preferred production integration is **not** to manufacture a private
PxiPM handle in `0x0808A3B0`.

The narrower and more complete boundary already recovered in the official
path is the ProgramContent factory vtable:

```text
ProgramContentFactory vtable  0x080915E4
Open slot (+0x08)              0x080915EC
official Open target           0x0806A308 (Thumb pointer 0x0806A309)
```

Make that Open operation raw-aware:

```c
Result RawAwareProgramContentOpen(..., ProgramContentPath *path, ...)
{
    // The official path begins with '/' + 16 hexadecimal title-ID digits + '/'.
    uint64_t titleId = ParseProgramContentTitleId(path);
    RawProgramRecord *raw = FindRawProgram(titleId);
    if (raw != NULL)
        return OpenRawProgramContent(raw, ...); // compatible official object
    return OfficialProgramContentOpen_0806A308(...);
}
```

If the returned object implements the official ProgramContent/NCCH contracts,
the unchanged PxiPM code supplies all of the following for free:

- official opaque program handles and the 64-slot lifetime table;
- title/update selection;
- exheader plus access-descriptor reading and validation;
- the 0x28-byte live record and ARM9 access references;
- correct unregister cleanup;
- the same handle identity later consumed by Loader and PxiFS.

Hooking the whole dispatcher remains useful as an instrumented fallback.  If
that is required, the exact alternatives are entry `0x0808A3B0` or the three
call sites `0x0808A458`, `0x0808A504`, and `0x0808A580`.  A synthetic raw
handle at this level is incomplete unless every PxiFS/Loader handle resolver
is also taught the same handle and the duplicated lifetime state is kept in
sync.

## Artifacts

- `analysis/process9/pxipm-survey.txt` contains the Ghidra pseudocode and
  caller/callee evidence.
- `tools/ghidra/Process9PxiPmSurvey.java` regenerates that report from the
  persistent Ghidra project.
