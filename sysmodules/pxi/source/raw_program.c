#include <string.h>

#include "raw_program.h"

static RecursiveLock g_rawProgramLock;
static RawProgramRecord g_rawPrograms[RAW_PROGRAM_MAX_ENTRIES];
static u32 g_rawProgramStagedCount;
static u32 g_rawProgramPublishedCount;
static u32 g_rawProgramGeneration;
static bool g_rawProgramStaging;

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
           (record->sourceKind == RAW_PROGRAM_SOURCE_NCSD ||
            record->sourceKind == RAW_PROGRAM_SOURCE_CXI ||
            record->sourceKind == RAW_PROGRAM_SOURCE_CIA) &&
           ncchSize >= 0x200 && ncchOffset <= fileSize &&
           ncchSize <= fileSize - ncchOffset;
}

void RawProgram_Init(void)
{
    memset(g_rawPrograms, 0, sizeof(g_rawPrograms));
    g_rawProgramStagedCount = 0;
    g_rawProgramPublishedCount = 0;
    g_rawProgramGeneration = 0;
    g_rawProgramStaging = false;
    RecursiveLock_Init(&g_rawProgramLock);
}

bool RawProgram_IsReady(void)
{
    RecursiveLock_Lock(&g_rawProgramLock);
    bool ready = g_rawProgramPublishedCount != 0;
    RecursiveLock_Unlock(&g_rawProgramLock);
    return ready;
}

u32 RawProgram_Count(void)
{
    RecursiveLock_Lock(&g_rawProgramLock);
    u32 count = g_rawProgramPublishedCount;
    RecursiveLock_Unlock(&g_rawProgramLock);
    return count;
}

bool RawProgram_GetAt(u32 index, RawProgramRecord *record)
{
    RecursiveLock_Lock(&g_rawProgramLock);
    bool found = index < g_rawProgramPublishedCount;
    if(found && record != NULL)
        *record = g_rawPrograms[index];
    RecursiveLock_Unlock(&g_rawProgramLock);
    return found;
}

bool RawProgram_Find(u32 titleIdLow, u32 titleIdHigh,
                     RawProgramRecord *record)
{
    bool found = false;
    RecursiveLock_Lock(&g_rawProgramLock);
    for(u32 i = 0; i < g_rawProgramPublishedCount; i++)
    {
        if(g_rawPrograms[i].titleIdLow == titleIdLow &&
           g_rawPrograms[i].titleIdHigh == titleIdHigh)
        {
            if(record != NULL)
                *record = g_rawPrograms[i];
            found = true;
            break;
        }
    }
    RecursiveLock_Unlock(&g_rawProgramLock);
    return found;
}

bool RawProgram_HandleLocalCommand(u32 *cmdbuf)
{
    u32 commandId = cmdbuf[0] >> 16;

    if(commandId == RAW_PROGRAM_CMD_BEGIN)
    {
        if(cmdbuf[0] != IPC_MakeHeader(RAW_PROGRAM_CMD_BEGIN, 0, 0))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_BEGIN, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        RecursiveLock_Lock(&g_rawProgramLock);
        g_rawProgramGeneration++;
        if(g_rawProgramGeneration == 0)
            g_rawProgramGeneration = 1;
        g_rawProgramStagedCount = 0;
        g_rawProgramPublishedCount = 0;
        g_rawProgramStaging = true;
        memset(g_rawPrograms, 0, sizeof(g_rawPrograms));
        u32 generation = g_rawProgramGeneration;
        RecursiveLock_Unlock(&g_rawProgramLock);

        cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_BEGIN, 2, 0);
        cmdbuf[1] = 0;
        cmdbuf[2] = generation;
        return true;
    }

    if(commandId == RAW_PROGRAM_CMD_ADD)
    {
        if(cmdbuf[0] != IPC_MakeHeader(RAW_PROGRAM_CMD_ADD,
                                       RAW_PROGRAM_RECORD_WORDS, 0))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_ADD, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        RawProgramRecord next;
        memcpy(&next, cmdbuf + 1, sizeof(next));
        if(!rawProgramRecordIsValid(&next))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_ADD, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        RecursiveLock_Lock(&g_rawProgramLock);
        bool accepted = g_rawProgramStaging &&
                        g_rawProgramStagedCount < RAW_PROGRAM_MAX_ENTRIES;
        for(u32 i = 0; accepted && i < g_rawProgramStagedCount; i++)
            if(g_rawPrograms[i].titleIdLow == next.titleIdLow &&
               g_rawPrograms[i].titleIdHigh == next.titleIdHigh)
                accepted = false;

        u32 index = g_rawProgramStagedCount;
        if(accepted)
        {
            next.generation = g_rawProgramGeneration;
            g_rawPrograms[g_rawProgramStagedCount++] = next;
        }
        u32 generation = g_rawProgramGeneration;
        RecursiveLock_Unlock(&g_rawProgramLock);

        cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_ADD,
                                   accepted ? 3 : 1, 0);
        cmdbuf[1] = accepted ? 0 : (Result)-1;
        if(accepted)
        {
            cmdbuf[2] = index;
            cmdbuf[3] = generation;
        }
        return true;
    }

    if(commandId == RAW_PROGRAM_CMD_COMMIT)
    {
        if(cmdbuf[0] != IPC_MakeHeader(RAW_PROGRAM_CMD_COMMIT, 0, 0))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_COMMIT, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        RecursiveLock_Lock(&g_rawProgramLock);
        bool accepted = g_rawProgramStaging;
        if(accepted)
        {
            g_rawProgramPublishedCount = g_rawProgramStagedCount;
            g_rawProgramStaging = false;
        }
        u32 count = g_rawProgramPublishedCount;
        u32 generation = g_rawProgramGeneration;
        RecursiveLock_Unlock(&g_rawProgramLock);

        cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_COMMIT,
                                   accepted ? 3 : 1, 0);
        cmdbuf[1] = accepted ? 0 : (Result)-1;
        if(accepted)
        {
            cmdbuf[2] = count;
            cmdbuf[3] = generation;
        }
        return true;
    }

    if(commandId == RAW_PROGRAM_CMD_GET)
    {
        if(cmdbuf[0] != IPC_MakeHeader(RAW_PROGRAM_CMD_GET, 1, 0))
        {
            cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_GET, 1, 0);
            cmdbuf[1] = (Result)-1;
            return true;
        }

        u32 index = cmdbuf[1];
        RecursiveLock_Lock(&g_rawProgramLock);
        bool ready = index < g_rawProgramPublishedCount;
        cmdbuf[0] = IPC_MakeHeader(RAW_PROGRAM_CMD_GET,
                                   1 + RAW_PROGRAM_RECORD_WORDS, 0);
        cmdbuf[1] = ready ? 0 : (Result)-1;
        if(ready)
            memcpy(cmdbuf + 2, &g_rawPrograms[index],
                   sizeof(g_rawPrograms[index]));
        else
            memset(cmdbuf + 2, 0, sizeof(RawProgramRecord));
        RecursiveLock_Unlock(&g_rawProgramLock);
        return true;
    }

    return false;
}
