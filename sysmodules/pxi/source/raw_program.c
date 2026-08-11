#include <string.h>

#include "raw_program.h"

static RecursiveLock g_rawProgramLock;
static RawProgramRecord g_rawProgram;

static bool rawProgramRecordIsValid(const RawProgramRecord *record)
{
    u64 fileSize = ((u64)record->fileSizeHigh << 32) | record->fileSizeLow;
    u64 ncchOffset = ((u64)record->ncchOffsetHigh << 32) | record->ncchOffsetLow;
    u64 ncchSize = ((u64)record->ncchSizeHigh << 32) | record->ncchSizeLow;

    return record->magic == RAW_PROGRAM_MAGIC &&
           record->abiVersion == RAW_PROGRAM_ABI_VERSION &&
           (record->flags & RAW_PROGRAM_FLAG_ENABLED) != 0 &&
           (record->titleIdLow != 0 || record->titleIdHigh != 0) &&
           record->mediaType <= MEDIATYPE_GAME_CARD &&
           record->partitionIndex < 8 &&
           (record->sourceKind == RAW_PROGRAM_SOURCE_BOOT_3DS ||
            record->sourceKind == RAW_PROGRAM_SOURCE_BOOT_CXI) &&
           ncchSize >= 0x200 && ncchOffset <= fileSize &&
           ncchSize <= fileSize - ncchOffset;
}

void RawProgram_Init(void)
{
    memset(&g_rawProgram, 0, sizeof(g_rawProgram));
    RecursiveLock_Init(&g_rawProgramLock);
}

bool RawProgram_IsReady(void)
{
    RecursiveLock_Lock(&g_rawProgramLock);
    bool ready = rawProgramRecordIsValid(&g_rawProgram);
    RecursiveLock_Unlock(&g_rawProgramLock);
    return ready;
}

void RawProgram_Get(RawProgramRecord *record)
{
    RecursiveLock_Lock(&g_rawProgramLock);
    *record = g_rawProgram;
    RecursiveLock_Unlock(&g_rawProgramLock);
}

bool RawProgram_HandleLocalCommand(u32 *cmdbuf)
{
    u32 commandId = cmdbuf[0] >> 16;

    if(commandId == RAW_PROGRAM_CMD_SET)
    {
        if(cmdbuf[0] != IPC_MakeHeader(RAW_PROGRAM_CMD_SET,
                                       RAW_PROGRAM_RECORD_WORDS, 0))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_SET, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        RawProgramRecord next;
        memcpy(&next, cmdbuf + 1, sizeof(next));
        if(!rawProgramRecordIsValid(&next))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_SET, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        RecursiveLock_Lock(&g_rawProgramLock);
        next.generation = g_rawProgram.generation + 1;
        if(next.generation == 0)
            next.generation = 1;
        g_rawProgram = next;
        RecursiveLock_Unlock(&g_rawProgramLock);

        cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_SET, 2, 0);
        cmdbuf[1] = 0;
        cmdbuf[2] = next.generation;
        return true;
    }

    if(commandId == RAW_PROGRAM_CMD_GET)
    {
        if(cmdbuf[0] != IPC_MakeHeader(RAW_PROGRAM_CMD_GET, 0, 0))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_GET, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        RecursiveLock_Lock(&g_rawProgramLock);
        bool ready = rawProgramRecordIsValid(&g_rawProgram);
        cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_GET,
                                   1 + RAW_PROGRAM_RECORD_WORDS, 0);
        cmdbuf[1] = ready ? 0 : (Result)-1;
        memcpy(cmdbuf + 2, &g_rawProgram, sizeof(g_rawProgram));
        RecursiveLock_Unlock(&g_rawProgramLock);
        return true;
    }

    return false;
}
