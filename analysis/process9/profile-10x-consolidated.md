# Process9 10.x consolidated compatibility result

## Result

The complete European 10.0.0-27 through 10.7.0-32 archive contains four
relevant Process9 layouts: two OLD and two NEW.  Each layout covers four
byte-identical samples.  The existing raw-image payload ABI is reusable for
all four layouts; no object-layout, command framing, Result-code, or payload
size change was found.

This is a static compatibility result.  The four descriptors below are now
included in the ARM9 runtime table and host-side validation matrix, but have
not been tested on 10.x hardware.

## Implementable descriptors

All addresses below are aligned code/data addresses.  Consumers must set bit
0 for the Thumb no-op, state-continuation, and digest-helper function pointers,
exactly as the current 11.x implementation does.

```c
// OLD 10.0-10.3
{0x08089400, 0x08092D10, 0x0802B134, 0x080289A0,
 0x08078B52, 0x0805E97A, 0x0805E9A6, 0x0806E3E2,
 0x0806E2F0, 0x0806E464, 0x0806E514, 0x0806E678},

// OLD 10.4-10.7
{0x0808941C, 0x08092D2C, 0x0802B134, 0x080289A0,
 0x08078B6E, 0x0805E97E, 0x0805E9AA, 0x0806E3E6,
 0x0806E2F4, 0x0806E468, 0x0806E518, 0x0806E67C},

// NEW 10.0-10.3
{0x08089470, 0x08092D80, 0x0802B134, 0x080289A0,
 0x08078B52, 0x0805E97A, 0x0805E9A6, 0x0806E3E2,
 0x0806E2F0, 0x0806E464, 0x0806E514, 0x0806E678},

// NEW 10.4-10.7
{0x0808948C, 0x08092D9C, 0x0802B134, 0x080289A0,
 0x08078B6E, 0x0805E97E, 0x0805E9AA, 0x0806E3E6,
 0x0806E2F4, 0x0806E468, 0x0806E518, 0x0806E67C},
```

The field order is the current `RawImgProcess9Profile` order:

1. command-45 handler;
2. backend storage;
3. allocator veneer;
4. no-op Release;
5. SD outer allocation capture;
6. installed-state post-init site;
7. installed-state continuation;
8. content-size comparison site;
9. installed-content selector site;
10. digest helper;
11. digest mode-1 call;
12. digest mode-0 call.

## Evidence summary

- Sixteen local samples reduce to four exact SHA-256 families; there is no
  version-label-only inference.
- One Ghidra 12.1.2 representative per family was reviewed as
  `ARM:LE:32:v5t:default` at `0x08028000`.
- Allocator, outer-file owner, state owner, digest helper, mode wrappers, and
  all patched instruction contexts preserve the 11.x register and control-flow
  contracts.
- Within each 10.x generation, OLD and NEW allocator/open/state/digest
  function bodies are byte-identical.
- The size owner is byte-identical between matching OLD and NEW samples.  The
  content owner differs only in a model-specific callee target and one global
  pointer literal; the selector hook site and its fallback register/condition
  contract are identical.
- The no-op target is the exact Thumb instruction `bx lr`.  It intentionally
  has no official inbound reference; the payload uses it as a private static
  vtable target.
- Every command-45 range is exactly `0x1A0`.  Ghidra found ten internal branch
  references and two external references per range; both external references
  target only the handler start.  No external reference enters an interior
  address.
- Every backend range is exactly 128 zero bytes and has zero inbound
  references, zero defined instruction/data entries, and zero overlapping
  functions.  Prefix `0202020240000000` and suffix `1C00000043000000` match
  the existing fail-closed boundary checks.

Detailed per-model evidence is retained in `profile-10x-old.md` and
`profile-10x-new.md`.  Unknown or regional binaries must still match the full
descriptor matrix exactly; these European results must not be selected from a
version string alone.
