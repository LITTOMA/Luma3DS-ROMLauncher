#pragma once

#include <3ds.h>

/*
 * One authoritative description of the fixed raw program.  Every word is
 * explicit so this structure has the same ABI in Rosalina and the PXI proxy.
 * PXI keeps the official SD media identity.  Process9 matches the same title
 * at ProgramContent open and substitutes only the NCCH byte source.
 */
#define RAW_PROGRAM_MAGIC              0x47525052U /* "RPRG" */
#define RAW_PROGRAM_ABI_VERSION        1U
#define RAW_PROGRAM_FLAG_ENABLED       (1U << 0)
#define RAW_PROGRAM_FLAG_NCSD          (1U << 1)

#define RAW_PROGRAM_SOURCE_BOOT_3DS    1U
#define RAW_PROGRAM_SOURCE_BOOT_CXI    2U

#define RAW_PROGRAM_CMD_SET            0x103U
#define RAW_PROGRAM_CMD_GET            0x104U

typedef struct RawProgramRecord
{
    u32 magic;
    u32 abiVersion;
    u32 flags;
    u32 generation;
    u32 titleIdLow;
    u32 titleIdHigh;
    u32 mediaType;
    u32 partitionIndex;
    u32 sourceKind;
    u32 fileSizeLow;
    u32 fileSizeHigh;
    u32 ncchOffsetLow;
    u32 ncchOffsetHigh;
    u32 ncchSizeLow;
    u32 ncchSizeHigh;
    u32 titleType;
    u32 titleVersion;
    u32 contentDiscriminator;
} RawProgramRecord;

#define RAW_PROGRAM_RECORD_WORDS ((u32)(sizeof(RawProgramRecord) / sizeof(u32)))

void RawProgram_Init(void);
bool RawProgram_IsReady(void);
void RawProgram_Get(RawProgramRecord *record);
bool RawProgram_HandleLocalCommand(u32 *cmdbuf);
