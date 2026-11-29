# New 3DS 9.2J / EmuNAND 11.6J device audit

The device reports `11.6.0-39J` inside EmuNAND, while SysNAND is
`9.2.0-20J`.  These two version sources describe different components:

- HOME Menu is the Japanese EmuNAND title `0004003000008202`, version 15.
- NATIVE_FIRM and Process9 are supplied by the New 3DS SysNAND.

## Process9

- Load address: `0x08028000`
- Device dump size: `0x6F000`
- Device dump SHA-256:
  `35FF23FD529E62BF4A24040FAAC97DA66F362FE536F9A571173C6E0EA0B44A67`
- The first `454644` bytes are byte-for-byte identical to the checked-in
  `9.0.0-20-E-NEW` sample.  The remaining 12 bytes are zero padding.
- All profile checks uniquely match the existing New 3DS early-9.x layout.

This is direct device evidence that the Process9 profile previously labelled
only `9.0.0-20` also covers New 3DS `9.2.0-20`.  Its matrix name and observed
range are therefore `retail-n3ds-9.0-9.2-layout-v1` and
`9.0.0-20 through 9.2.0-20`.

## Japanese HOME Menu

- Title ID: `0004003000008202`
- Title version: 15
- Code size: `0x203000`
- Text size: `0x1C9F20`
- Code SHA-256:
  `4C7B73E79F17DFE3133F39C6FB299A04C7EFF417D50935B0DAC6E437E5F3DEFA`

The Loader's three HOME Menu checks all match this unpatched image:

- SMDH region-check byte pattern: one match at `0x101B33`
- Manual SMDH ARM context: one match at `0x175FD0`
- DS whitelist byte pattern: one match at `0x17F9E1`

The raw-image virtual-title path does not inject a version-specific patch into
HOME Menu.  Enumeration is augmented in the PXI/AM path, so no additional HOME
Menu address profile is required for this image.
