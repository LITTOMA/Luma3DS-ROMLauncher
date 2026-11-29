# NEW 3DS 11.0–11.7 Process9 raw-image profile audit

## Scope and conclusion

This audit covers the European NEW 3DS `NATIVE_FIRM` Process9 binaries from
11.0.0-33 through 11.7.0-40.  The firmware automation extracted only each
`0004013820000002.cia` member; the representatives below were imported into
Ghidra 12.1.2 as `ARM:LE:32:v5t` at `0x08028000`.

The current raw-image payload can be shared unchanged by all of these NEW
layouts.  It must **not** share the 11.8+ fixed addresses: every profile needs
its own hook, cave, and injected-literal values.  No change to the payload's
calling convention, object layouts, result values, command frame, `0x1A0`
command cave capacity, or `0x80` backend capacity was found.

There are four relevant layouts.  11.0 and 11.1 have different full Process9
hashes but match every raw-image profile anchor, so they may safely use one
fail-closed profile rather than a hash-specific branch.

## Verified descriptors

All addresses in this table name the aligned instruction address.  `cont` and
`digest` are Thumb targets, so their injected literal-pointer form is the
address plus one.  `allocator` is an ARM target and remains even.

| Profile | Observed E-NEW versions | Process9 SHA-256 prefix | Command-45 cave | Backend zero area | Open capture | State post-init | State continuation | Size compare | Content check | Digest helper | Mode-1 call | Mode-0 call |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `n3ds-11.0-11.1-layout-v1` | 11.0, 11.1 | `E52894B6646AA0D8`, `41E2678368D2C2E0` | `0x08089544` | `0x08093A94` | `0x08078BFE` | `0x0805E98E` | `0x0805E9BA` | `0x0806E476` | `0x0806E384` | `0x0806E4F8` | `0x0806E5A8` | `0x0806E70C` |
| `n3ds-11.2-layout-v1` | 11.2 | `338C53D2807BD442` | `0x08089594` | `0x08093AE4` | `0x08078C42` | `0x0805E9D2` | `0x0805E9FE` | `0x0806E4BA` | `0x0806E3C8` | `0x0806E53C` | `0x0806E5EC` | `0x0806E750` |
| `n3ds-11.3-layout-v1` | 11.3 | `C9C3369EB67C40AA` | `0x080895D0` | `0x08093BC0` | `0x08078C42` | `0x0805EA52` | `0x0805EA7E` | `0x0806E4BA` | `0x0806E3C8` | `0x0806E53C` | `0x0806E5EC` | `0x0806E750` |
| `n3ds-11.4-11.7-layout-v1` | 11.4, 11.5, 11.6, 11.7 | `B77EC066EAA7E48C` | `0x08089608` | `0x08093BF8` | `0x08078C56` | `0x0805EA66` | `0x0805EA92` | `0x0806E4CE` | `0x0806E3DC` | `0x0806E550` | `0x0806E600` | `0x0806E764` |

Every profile also uses these common pre-11.8 targets:

| Purpose | Instruction address | Literal-pointer value |
| --- | ---: | ---: |
| Allocator veneer (ARM) | `0x0802B134` | `0x0802B134` |
| No-op release (Thumb) | `0x080289A0` | `0x080289A1` |

## Exact fail-closed checks

The following bytes are identical at the profile-specific addresses above.
The implementation may retain one shared expected-byte set and only vary
addresses per profile.

| Check | Expected bytes |
| --- | --- |
| allocator veneer | `00 00 A0 E1 01 C0 8F E2 1C FF 2F E1` |
| no-op release | `70 47 FF FF` |
| open capture | `00 28 03 90` |
| state post-init | `05 1E 13 DA` |
| state continuation | `22 68 08 9C 0A 99 6D 46 D0 C5 16 A8 05 AB D1 F7` |
| content-size compare | `71 40 08 43` |
| installed-content selector | `19 49 8D 42` |
| digest helper entry | `F0 B5 04 00 00 68 0D 00 02 6F 93 B0 20 00 04 A9` |
| digest mode 1 wrapper | `FF F7 A6 FF` |
| digest mode 0 wrapper | `FF F7 F4 FE` |
| Command-45 start | `F0 08 9F E5 00 10 94 E5` |
| Command-46 boundary at `command45 + 0x1A0` | `5C 07 9F E5 00 10 94 E5` |
| backend prefix at `backend - 8` | `02 02 02 02 40 00 00 00` |
| backend storage | exactly `0x80` zero bytes |
| backend suffix at `backend + 0x80` | `1C 00 00 00 43 00 00 00` |

The command cave is therefore exactly `[command45, command45 + 0x1A0)`.  The
backend cave is exactly `[backend, backend + 0x80)`.  The profile must verify
both adjacent handlers/data boundaries before overwriting either range.

## Payload literal relocation

The existing payload contains six literal slots that refer to official
Process9 code.  They collapse to four distinct targets, but all **six writes**
must be profile-initialized:

| Payload slot | Value to write |
| --- | --- |
| diagnostic patch `+0x170` (RawFactory vtable release) | `noop_release + 1` |
| diagnostic patch `+0x174` (RawFactory vtable release) | `noop_release + 1` |
| backend patch `+0x08` (RawFile vtable release) | `noop_release + 1` |
| diagnostic patch `+0x184` (allocator veneer) | `allocator` |
| diagnostic patch `+0x190` (state continuation) | `state_continuation + 1` |
| diagnostic patch `+0x19C` (digest helper) | `digest_helper + 1` |

For example, the first profile needs `0x080289A1` in each release slot,
`0x0802B134` for the allocator, `0x0805E9BB` for the continuation, and
`0x0806E4F9` for the digest helper.  The 11.4–11.7 profile instead needs
`0x080289A1`, `0x0802B134`, `0x0805EA93`, and `0x0806E551` respectively.

The three release slots do not permit a shortcut to an unaligned value: they
are vtable function pointers and must retain Thumb bit 0.

## Ghidra semantic results

The following reports provide the raw disassembly, function containment,
inbound references, and decompilation used for this conclusion:

- `analysis/firmware/11.0.0-33-E-NEW/ghidra-pre118-rawimg-survey.txt`
- `analysis/firmware/11.2.0-35-E-NEW/ghidra-pre118-rawimg-survey.txt`
- `analysis/firmware/11.3.0-36-E-NEW/ghidra-pre118-rawimg-survey.txt`
- `analysis/firmware/11.4.0-37-E-NEW/ghidra-pre118-rawimg-survey.txt`

In each representative:

1. The open hook immediately follows the official `0x0c` allocation and has
   the same `r0` result plus `[sp,#0x0c]` ownership slot used by the existing
   capture hook.
2. The state hook immediately follows `InstalledTitleStateInitialize`; it is
   the same `subs r5,r0,#0; bge success` error gate, and the continuation has
   the same state/stack layout (`state` at `[sp,#0x20]` and the original
   `r4/r6/r7` continuation sequence).
3. The size site is the same `eor r1,r6; orr r0,r1` comparison, consumed by
   the following conditional branch.  The content site is the same
   selector-validation prologue with the original `pop {r2-r6,pc}` path.
4. Both wrappers load mode `1` and mode `0`, respectively, then call the same
   digest helper.  The helper preserves the expected `NcchArchiveBackend`
   field offsets and IFile-based write sequence.
5. The command cave is an ARM PXI command handler with the same `0x17c` stack
   frame/return sequence immediately preceding it.  The backend storage has no
   decoded function or inbound reference and remains a zero-filled data gap.

This establishes ABI equivalence for the current payload, not merely a
similarity of isolated instruction bytes.

## Relationship with same-generation OLD layouts

There is no single model delta that can safely derive a NEW profile from an
OLD profile.

- 11.0–11.1: NEW functional sites are generally `-0x4` from OLD, while its
  command and backend caves are `+0x6C`.
- 11.2: the open/digest region is equal to OLD, the state continuation is
  `+0x58`, and the two caves are `+0x70`.
- 11.3: NEW functional sites are generally `-0x4`; the caves are `+0x70`.
- 11.4–11.7: NEW functional sites are generally `-0x4`; the caves are
  `+0x78`.

The pre-11.8 allocator/no-op entries happen to be common between the sampled
OLD and NEW binaries (`0x0802B134` / `0x080289A0`), but this coincidence is
not enough to derive the other fields.  The shared payload is valid; address
profiles must remain explicit and fail closed.

## Result constants and command framing

The raw payload's result values remain valid in every sampled binary:

- `0xC8804478` — the installed-state NotFound path;
- `0xC8804464` — factory-open failure;
- `0xD9004586` — range/bounds failure.

Each value occurs in the corresponding pre-11.8 Process9 error paths with the
same numeric value.  `0x00450040` is not an official Process9 code pointer or
data literal to relocate: it is the raw payload's PXI command-reply frame
word.  The command-45 handler preamble, frame size, and command boundary are
identical in all four layouts, so no profile-specific replacement is required.

## Implementation recommendation

Extend `RawImgProcess9Profile` with every address in the descriptor table and
write the six payload literals from that profile before copying either patch
section.  Keep the current shared byte checks, but resolve each check through
the selected profile rather than through function-static constants.  The
selection sequence should be:

1. resolve and validate every code target, its expected bytes, and both caves;
2. only after all checks pass, write the six profile-dependent literal slots;
3. copy the backend and command payloads;
4. install the six hook branches/calls.

Unknown regions or future system revisions must continue to refuse injection.
This audit proves E-NEW 11.0–11.7 layouts only; regional Process9 samples
still need the same exact checks before being classified as compatible.
