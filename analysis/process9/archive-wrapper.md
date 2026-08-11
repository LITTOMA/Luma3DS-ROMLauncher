# Process9 11.17 archive registration and the media=2 wrapper

This note is based on the decrypted retail 11.17 Process9 image loaded at
`0x08028000`.  The supporting instruction/decompiler dump is
`archive-wrapper-survey.txt`.

## Main conclusion

The object returned through the output parameter of `0x0806E068` does **not**
need the `0x28`-byte media=2 wrapper from `0x0802CA30`.  In the normal installed
media path, Process9 sends that `0x1A0`-byte NCCH state object directly to
`RegisterArchiveObject`:

```text
0802CF90 OpenArchive installed-media frontend
  -> backend vmethod +0x6C (0806C4FC)
  -> 0806E068 NcchFactoryOpenOrGet
       out = NcchState*                       // 0x1A0 bytes
  -> 0805FB0C RegisterArchiveObject(..., out, ...)
```

The archive registry provides the operation side of the type erasure.  The
first word in `NcchState` points only to its owner/deleter table; it is not the
large NCCH operation table.  Thus, constructing a second conventional archive
object around the returned pointer is unnecessary and, in the case of the
media=2 class, ABI-incompatible.

## Exact installed-media call sequence

At `0x0802CFE4..0x0802D026`, `0x0802CF90` performs the following operations:

1. Call the installed-media backend object's vmethod at `+0x6C`.  The seeded
   target is Thumb `0x0806C4FD`; the returned `Result` is in `r0` and the NCCH
   state pointer is written to the supplied output word.
2. Load the archive registry from `*frontend`.
3. Copy the two-word parent/owner handle from the local backend record.
4. Call Thumb `0x0805FB0D` with the NCCH state directly in `r2`.
5. Treat a nonzero output handle pair as success.  A zero pair maps to
   `0xD860465A`.

The register ABI is:

```c
// 0805FB0C (Thumb pointer 0805FB0D); returns no Result value.
void RegisterArchiveObject(
    uint32_t outHandle[2],        // r0; {0,0} means failure
    ArchiveRegistry *registry,    // r1; normal caller uses *frontend
    DeletableState *state,        // r2; ownership moves only on success
    uint32_t parentHandleLow,     // r3
    uint32_t parentHandleHigh);   // stack[0]
```

`parentHandleLow/High == 0/0` is an explicitly supported “no parent” value.
`0x08054B16` tests the pair by OR-like nonzero semantics.  A present pair links
the new 0x20-byte handle slot to existing slot(s), allowing recursive/cascade
cleanup.  An absent pair still permits explicit handle cleanup, but creates no
dependency link.  This is suitable only while the raw factory/backing source is
independently pinned; a future per-open source should use a real parent owner.

Internally, `0x0805F748` finds a free 0x20-byte slot and
`0x0804DFF0` stores `state` at slot `+0x08`.  If there is no free slot, it
writes `{0,0}` and never consumes or destroys `state`.

## `0x0806E068` ABI and output object

The call ABI recovered from `0x0806C4FC` and the callee prologue is:

```c
Result NcchFactoryOpenOrGet(       // code 0806E068, Thumb pointer 0806E069
    NcchBackingFactory *factory,   // r0
    NcchState **outState,          // r1
    RawSourceSelector source,      // r2; forwarded to factory vtable +0x08
    uint32_t mediaByte,            // r3; only the low byte is used
    uint32_t titleIdLow,           // stack[0]
    uint32_t titleIdHigh,          // stack[4]
    uint32_t discriminator);       // stack[8]
```

Important object facts:

- allocation size: `0x1A0` bytes;
- allocation-failure Result: `0xD8604659`;
- owner/deleter table pointer written at `+0x00`: `0x08091EC4`;
- deleter slot at table `+0x04`: Thumb `0x0806E165`;
- the deleter calls the Process9 free routine with size `0x1A0`;
- backing object pointer is installed at state `+0x08`;
- cache identity fields are `+0x190` media byte, `+0x194/+0x198` title ID,
  and `+0x19C` discriminator.

The deleter does not release the backing file/source.  Consequently the raw
source and its captured outer `IFile` must outlive every registered NCCH state.
The current reboot-lifetime pinned source satisfies this requirement.

The factory itself is `0x1C` bytes, is constructed by Thumb `0x0806E171`, and
uses vtable `0x08091ED4`.  Its source-open method is vtable `+0x08`.
The factory's non-deleting destructor is Thumb `0x08057135`; vtable `+0x04`
is the deleting destructor at Thumb `0x0806E191`, which calls the former and
then frees `0x1C` bytes.  The non-deleting destructor releases a cached state
held at factory `+0x0C`, if present, before tearing down the factory lock.

## Ownership and failure cleanup

Ownership has three distinct phases:

| Phase | Owner | Required cleanup |
|---|---|---|
| `0x0806E068` returns a negative Result | factory routine | It cleans its partial state; caller must not destroy an uninitialized output. |
| `0x0806E068` succeeds, before registration succeeds | caller | If registration yields `{0,0}`, call `state->ownerVtable[1](state)`. |
| registration yields a nonzero handle pair | archive handle table | Do not destroy the state.  Slot reset at `0x08033552` zeros slot `+0x08` and calls the object's `vtable+0x04` deleter. |

The output word passed to `0x0806E068` should be initialized to zero.  The
official media=2 path demonstrates the same transfer rule explicitly: it holds
the new object in an owning local, clears that local only after a nonzero handle
pair, and otherwise invokes `0x0802DFEE`, which calls `object->vtable+0x04`.

## Why `0x0802CA30` must not wrap `NcchState`

The `media == 2` branch at `0x080603AA` builds a different object:

- allocation size: `0x28` bytes;
- temporary/construction vtable: `0x08091930`;
- final vtable: `0x08091690`;
- initializer ABI:

```c
Result Media2ArchiveInit(
    Media2Archive *object,         // r0
    void *cardBackend,             // r1; stored at +0x24
    uint32_t titleIdLow,           // r2
    uint32_t titleIdHigh,          // r3
    uint8_t mode);                 // stack[0]
```

Recovered final layout:

```text
+0x00 final vtable 08091690
+0x04 recursive-lock state
+0x10 intrusive-list head
+0x14 mode byte
+0x18 title ID low
+0x1C title ID high
+0x20 unknown
+0x24 card/backend pointer
+0x28 end
```

Its final non-deleting destructor is Thumb `0x0806A8E5`; the deleting
destructor at vtable `+0x04` is Thumb `0x0806A8D5` and frees `0x28` bytes.
Vtable `+0x80/+0x84` are Thumb `0x0806A817/0x0806A821`, which call
`0x08069E40/0x08069F58` on field `+0x24` to acquire/release the card-side inner
object.  `0x0802CA30` then validates the title ID against fields `+0x28/+0x2C`
of that acquired inner object and builds media=2-specific state.

An `NcchState*` from `0x0806E068` has neither this size nor these methods or
fields, so using it as the `cardBackend` or copying this wrapper is invalid.

## Minimal encodable raw-NCCH path

```c
NcchState *state = NULL;
Result res = NcchFactoryOpenOrGet(
    rawFactory,
    &state,
    rawSourceSelector,
    ncchMediaByte,
    titleIdLow,
    titleIdHigh,
    discriminator);
if (R_FAILED(res))
    return res;

uint32_t handle[2] = {0, 0};
RegisterArchiveObject(
    handle,
    *archiveFrontend,
    state,
    parentHandleLow,       // zero is valid for a reboot-pinned V1 backend
    parentHandleHigh);

if ((handle[0] | handle[1]) == 0) {
    void **ownerVtable = *(void ***)state;
    ((void (*)(void *))ownerVtable[1])(state); // 0806E165 for this object
    return 0xD860465A;
}

outHandle[0] = handle[0];
outHandle[1] = handle[1];
return 0;
```

For the current fixed, reboot-lifetime backend, this is the smallest faithful
path: call the official NCCH factory/parser, register its returned state
directly in the same archive registry, check the handle pair, and destroy only
on registration failure.  Do not allocate or initialize the media=2 wrapper.
