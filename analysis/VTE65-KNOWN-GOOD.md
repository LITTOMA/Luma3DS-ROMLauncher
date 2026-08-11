# VTE65 known-good baseline

VTE65 is the first end-to-end real-hardware baseline for one raw NCSD/CXI
image on SD.  The final `boot.firm` was built with the
`luma3ds-build:rawimg-trace` Docker image using a full `make clean all`.

- `boot.firm` size: `326144` bytes
- SHA-256: `A7DD6C846DA9B2382915974B87FC7D1EC5EE5C2A1A9DE0C1851342A5A859FB32`
- HOME Menu: Japanese v31 (`0004003000008202`)
- Test raw title: `000400000011F000`

Verified on hardware:

- HOME Menu enumerates the virtual title.
- Icon, title text, and banner are read from the raw image.
- The title launches and reads its ExeFS/RomFS content from the raw image.
- Directory-backed save data can be created, read, and written under
  `/luma/roms/saves/<TitleID>/`.
- Pressing HOME returns to HOME Menu normally.

The final HOME-button failure was caused by HOME Menu calling
`AM_CheckContentRights` for content index 0.  Process9 pxi:am9 command `0x56`
returned a successful Result with `hasRights == 0`; HOME Menu deliberately
raised `0xD8A083FA`.  VTE65 preserves Process9's Result and changes only the
low-byte rights result when all of these conditions match:

- pxi:am9 command `0x56`;
- the active raw TitleID;
- content index 0;
- a successful official Process9 reply.

This is not a global ticket bypass.  Other titles, content indexes, and
failed rights queries remain on the official path.

The next development baseline must remove the fixed-image assumptions while
preserving this commit as the single-image recovery point.
