#pragma once

#include <3ds.h>

/*
 * One catalog entry for a raw program.  Every word is explicit so this
 * structure has the same ABI in Rosalina and the PXI proxy.  PXI keeps the
 * official SD media identity; Process9 selects the matching NCCH byte source
 * by TitleID.
 */
#define RAW_PROGRAM_MAGIC              0x47525052U /* "RPRG" */
#define RAW_PROGRAM_ABI_VERSION        3U
#define RAW_PROGRAM_FLAG_ENABLED       (1U << 0)
#define RAW_PROGRAM_FLAG_NCSD          (1U << 1)
#define RAW_PROGRAM_FLAG_CIA           (1U << 2)
#define RAW_PROGRAM_FLAG_NCCH_FIXED_KEY (1U << 3)
#define RAW_PROGRAM_FLAG_NCCH_NO_CRYPTO (1U << 4)
#define RAW_PROGRAM_FLAG_NCCH_SEED      (1U << 5)

#define RAW_PROGRAM_SOURCE_NCSD        1U
#define RAW_PROGRAM_SOURCE_CXI         2U
#define RAW_PROGRAM_SOURCE_CIA         3U

#define RAW_PROGRAM_MAX_ENTRIES        32U

#define RAW_PROGRAM_CMD_BEGIN          0x103U
#define RAW_PROGRAM_CMD_ADD            0x104U
#define RAW_PROGRAM_CMD_COMMIT         0x105U
#define RAW_PROGRAM_CMD_GET            0x106U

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
u32 RawProgram_Count(void);
bool RawProgram_GetAt(u32 index, RawProgramRecord *record);
bool RawProgram_Find(u32 titleIdLow, u32 titleIdHigh,
                     RawProgramRecord *record);
bool RawProgram_HandleLocalCommand(u32 *cmdbuf);
