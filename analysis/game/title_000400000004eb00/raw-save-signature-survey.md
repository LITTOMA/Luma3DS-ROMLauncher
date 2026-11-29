# Mahjong Cub3D raw save signature survey

- Title ID: `000400000004EB00`
- Product code: `CTR-P-ASHE`
- Source archive SHA-256:
  `88447BC00E49F8C08EAD9B365D25912BBBD9A83D1B36C6A8DBF43B3F95DD9475`
- Decompressed code SHA-256:
  `48DCDBB38E6F944D3DB887AD5C83DAD47AE22A992F043687A4DA765804A49517`
- Text size: `0x149B20`
- Full decompressed code size: `0x1A0000`

The ARM11 crash is an intentional Loader `svcBreak` from the fail-closed
`patchCode()` path.  The Loader stack contains the target Title ID and the
exact text/ro/data dimensions from this image.  Register `r1` at the break is
`0x0011619C`, which also matches the located CommitSaveData wrapper after the
game text base is applied.

`tools/firmware/Survey-RawSaveCode.ps1` reproduces the Loader's signature
search on the decompressed image:

| Symbol | Offset |
| --- | --- |
| FsMountArchive | `0x548A0` |
| FsTryOpenFile | `0xD37AC` |
| FsTryOpenDirectory | absent |
| FsCommitSaveData | `0x11619C` |
| SaveData mount call | `0x53FB4` |
| Payload space | `0x149B20` |

The text contains only one SDK mount-name path resolver.  It dispatches
through vtable slot `+0`, identifying OpenFile.  No resolver dispatching
through slot `+4` exists, so OpenDirectory is not an alternate ABI in this
title; it was not linked at all.

The runtime fix keeps MountArchive, OpenFile, CommitSaveData, the SaveData
mount call and payload space mandatory.  OpenDirectory is now optional in the
same way as the already optional create/delete operations: it is hooked when
the operation-specific resolver exists and otherwise left absent.  With the
current `0x19C` payload, the survey reports `Compatible=True`.
