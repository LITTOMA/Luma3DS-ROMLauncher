#include <string.h>

#include "trace.h"
#include "raw_program.h"

typedef struct PxiTraceState
{
    RecursiveLock lock;
    u32 count;
    u32 dropped;
    u32 nextSequence;
    PxiTraceRecord records[PXI_TRACE_RECORD_CAPACITY];
} PxiTraceState;

static PxiTraceState g_trace;


// Publish the virtual title only after Rosalina has pinned the ROM file and
// configured Process9's raw NCCH source.  RawProgram_IsReady() is the runtime
// gate, so an absent/invalid image leaves HOME's AM view completely official.
#define VIRTUAL_TITLE_BOOT_INJECTION 1
#define AM_RESULT_SD_TITLE_DATABASE_UNAVAILABLE 0xC8A0802BU
#define AM_RESULT_SD_IMPORT_DATABASE_UNAVAILABLE 0xE0A046DFU

static u32 g_virtualFlags;
static u32 g_virtualIoTransferred;
static u32 g_virtualRequestParam1;
static u32 g_virtualRequestParam2;
static u32 g_virtualResponseCount;
static u32 g_virtualTailOffset;
static u32 g_virtualTailRead;
static u32 g_virtualTailWords[2];
static u32 g_virtualFrontRead;
static u32 g_virtualFrontWords[2];
static u32 g_virtualFsTraceBudget;
static u32 g_virtualAmTraceBudget;
static bool g_virtualFreshSdDatabase;

#define VIRTUAL_TRACE_MAX_ARCHIVES 8
#define VIRTUAL_TRACE_MAX_FILES 32

enum
{
    VIRTUAL_TRACE_PENDING_NONE = 0,
    VIRTUAL_TRACE_PENDING_OPEN_ARCHIVE,
    VIRTUAL_TRACE_PENDING_OPEN_FILE,
};

static u32 g_virtualArchiveHandles[VIRTUAL_TRACE_MAX_ARCHIVES][2];
static u32 g_virtualArchiveHandleCount;
static u32 g_virtualFileHandles[VIRTUAL_TRACE_MAX_FILES][2];
static u32 g_virtualFileHandleCount;
static u8 g_virtualPendingFsReply[5];
static u32 g_virtualLogoFsTraceBudget;
static u32 g_virtualGameFsTraceBudget;
static bool g_virtualSaveTraceArmed;

static inline u32 commandIdFromHeader(u32 header)
{
    return header >> 16;
}

static inline u32 commandWordCount(u32 header)
{
    return 1 + (header & 0x3F) + ((header >> 6) & 0x3F);
}

static bool shouldTraceRequest(u32 serviceId, u32 commandId)
{
    // Retain the three AM title-enumeration commands.  The first
    // capture established that the public AM ABI reaches pxi:am9 unchanged:
    // 1 = count, 2 = title IDs, 3 = AM_TitleInfo.
    if(serviceId == 7)
    {
        if((commandId >= 1 && commandId <= 3) || commandId == 0x56)
            return true;
        if(g_virtualAmTraceBudget != 0)
        {
            g_virtualAmTraceBudget--;
            return true;
        }
        return false;
    }

    // PxiPM cmd2 is the first launch-time proof that both inline
    // FS_ProgramInfo copies reached Process9 with their official SD identity.
    if(serviceId == 5 && commandId == 2 && g_virtualFsTraceBudget != 0)
    {
        g_virtualFsTraceBudget--;
        return true;
    }

    // After PM starts a raw title, retain metadata-changing FS traffic long
    // enough to cover the game's save initialization.  Bulk content reads are
    // deliberately omitted so they cannot exhaust the fixed trace ring before
    // the first save error is returned.
    if(serviceId >= 1 && serviceId <= 4 &&
       g_virtualGameFsTraceBudget != 0 &&
       commandId != 0x09 && commandId != 0x0A && commandId != 0x4D)
    {
        g_virtualGameFsTraceBudget--;
        return true;
    }

    // Once HOME opens the raw title's `logo` file, retain the next small FS
    // window without assuming that the ARM11 file-session handle is identical
    // to Process9's OpenFile handle.  This distinguishes a normal PXI ReadFile
    // failure from an ARM11-side rejection before the request reaches PXI.
    if(serviceId >= 1 && serviceId <= 4 && g_virtualLogoFsTraceBudget != 0)
    {
        g_virtualLogoFsTraceBudget--;
        return true;
    }

    return false;
}

typedef struct PxiPhysicalSnapshotArgs
{
    u32 tablePa;
    u32 tableWords[PXI_TRACE_TABLE_WORDS];
    u32 dataPa;
    u32 dataWords[PXI_TRACE_BUFFER_WORDS];
} PxiPhysicalSnapshotArgs;

typedef void (*PxiBackdoorFunction)(void *);
extern void svcCustomBackdoorPxi(PxiBackdoorFunction function, void *args);
extern void svcFlushEntireDataCachePxi(void);

typedef struct PxiPhysicalIoArgs
{
    u32 tablePa;
    u32 bufferSize;
    u32 offset;
    u32 size;
    u32 write;
    u32 transferred;
    u8 data[PXI_TRACE_BUFFER_WORDS * sizeof(u32)];
} PxiPhysicalIoArgs;

static bool isFcramPhysicalAddress(u32 address)
{
    return address >= 0x20000000 && address < 0x30000000;
}

static bool isValidFcramSpan(u32 address, u32 size)
{
    return size != 0 && isFcramPhysicalAddress(address) &&
           address + size >= address && address + size <= 0x30000000;
}

static void pxiPhysicalIoKernel(void *opaque)
{
    PxiPhysicalIoArgs *args = (PxiPhysicalIoArgs *)opaque;
    if(!isFcramPhysicalAddress(args->tablePa) || args->offset > args->bufferSize ||
       args->size > args->bufferSize - args->offset || args->size > sizeof(args->data))
        return;

    const volatile u32 *table = (const volatile u32 *)(args->tablePa | 0x80000000);
    u32 logicalOffset = args->offset;
    u32 remaining = args->size;
    u32 bufferRemaining = args->bufferSize;

    for(u32 pair = 0; pair < 0x200 && remaining != 0 && bufferRemaining != 0; pair++)
    {
        u32 physical = table[2 * pair];
        u32 span = table[2 * pair + 1];
        if(span > bufferRemaining)
            span = bufferRemaining;
        if(!isValidFcramSpan(physical, span))
            return;

        if(logicalOffset >= span)
            logicalOffset -= span;
        else
        {
            u32 chunk = span - logicalOffset;
            if(chunk > remaining)
                chunk = remaining;

            volatile u8 *physicalData = (volatile u8 *)((physical + logicalOffset) | 0x80000000);
            for(u32 i = 0; i < chunk; i++)
            {
                if(args->write)
                    physicalData[i] = args->data[args->transferred + i];
                else
                    args->data[args->transferred + i] = physicalData[i];
            }

            args->transferred += chunk;
            remaining -= chunk;
            logicalOffset = 0;
        }
        bufferRemaining -= span;
    }
}

static u32 pxiPhysicalIo(u32 tablePa, u32 bufferSize, u32 offset,
                         void *data, u32 size, bool write)
{
    PxiPhysicalIoArgs args;
    memset(&args, 0, sizeof(args));
    args.tablePa = tablePa;
    args.bufferSize = bufferSize;
    args.offset = offset;
    args.size = size;
    args.write = write;
    if(write && size <= sizeof(args.data))
        memcpy(args.data, data, size);

    // This buffer is owned by the ARM11 AM client but is exposed to PXI as a
    // physical scatter/gather table.  Clean/invalidate all existing cache
    // lines before the uncached physical write and again afterwards.  Luma's
    // GDB physical-memory writer uses the same double-flush pattern so that a
    // target process cannot later overwrite the injected bytes with a stale
    // dirty line, and reads the new bytes when its IPC call resumes.
    if(write)
        svcFlushEntireDataCachePxi();
    svcCustomBackdoorPxi(pxiPhysicalIoKernel, &args);
    if(write)
        svcFlushEntireDataCachePxi();
    if(!write && args.transferred != 0)
        memcpy(data, args.data, args.transferred);
    return args.transferred;
}

static bool pxiPhysicalIdListContains(u32 tablePa, u32 bufferSize, u32 count,
                                      const u32 wanted[2])
{
    u32 ids[16];
    u32 offset = 0;
    while(offset < count)
    {
        u32 entries = count - offset;
        if(entries > sizeof(ids) / sizeof(u64))
            entries = sizeof(ids) / sizeof(u64);
        u32 bytes = entries * sizeof(u64);
        if(pxiPhysicalIo(tablePa, bufferSize, offset * sizeof(u64),
                         ids, bytes, false) != bytes)
            return false;
        for(u32 i = 0; i < entries; i++)
            if(ids[2 * i] == wanted[0] && ids[2 * i + 1] == wanted[1])
                return true;
        offset += entries;
    }
    return false;
}

static bool pxiPhysicalInjectIdAtFront(u32 tablePa, u32 bufferSize, u32 count,
                                       const u32 id[2])
{
    u32 displacedId[2] = {0};
    if(pxiPhysicalIo(tablePa, bufferSize, 0,
                     displacedId, sizeof(displacedId), false) != sizeof(displacedId))
        return false;

    g_virtualTailOffset = count * sizeof(u64);
    if(pxiPhysicalIo(tablePa, bufferSize, g_virtualTailOffset,
                     displacedId, sizeof(displacedId), true) != sizeof(displacedId))
        return false;

    g_virtualIoTransferred = pxiPhysicalIo(
        tablePa, bufferSize, 0, (void *)id, sizeof(displacedId), true
    );
    if(g_virtualIoTransferred != sizeof(displacedId))
        return false;

    g_virtualTailRead = pxiPhysicalIo(
        tablePa, bufferSize, g_virtualTailOffset,
        g_virtualTailWords, sizeof(g_virtualTailWords), false
    );
    g_virtualFrontRead = pxiPhysicalIo(
        tablePa, bufferSize, 0,
        g_virtualFrontWords, sizeof(g_virtualFrontWords), false
    );
    return g_virtualTailRead == sizeof(g_virtualTailWords) &&
           g_virtualFrontRead == sizeof(g_virtualFrontWords) &&
           g_virtualFrontWords[0] == id[0] && g_virtualFrontWords[1] == id[1];
}

static void readPxiPhysicalSnapshotKernel(void *opaque)
{
    PxiPhysicalSnapshotArgs *args = (PxiPhysicalSnapshotArgs *)opaque;
    if(!isFcramPhysicalAddress(args->tablePa))
        return;

    // Kernel VA bit 31 is the direct uncached physical-memory alias used by
    // Luma's kernel extension.  PXI buffer pointers name a physical page table
    // in BASE memory, not the caller's virtual buffer.
    const volatile u32 *table = (const volatile u32 *)(args->tablePa | 0x80000000);
    for(u32 i = 0; i < PXI_TRACE_TABLE_WORDS; i++)
        args->tableWords[i] = table[i];

    // VTA2 established that the table consists of {physical address, length}
    // pairs.  Preserve the exact (possibly unaligned) first address and follow
    // subsequent segments when the sample crosses a boundary.  Keep enough
    // data to include the complete redirected save path (the per-ROM prefix
    // alone is already 90 UTF-16 bytes).
    u32 remaining = PXI_TRACE_BUFFER_WORDS * sizeof(u32);
    u32 copied = 0;
    for(u32 pair = 0; pair < PXI_TRACE_TABLE_WORDS / 2 && remaining != 0; pair++)
    {
        u32 physical = args->tableWords[2 * pair];
        u32 span = args->tableWords[2 * pair + 1];
        if(!isValidFcramSpan(physical, span))
            return;
        if(args->dataPa == 0)
            args->dataPa = physical;

        u32 chunk = span < remaining ? span : remaining;
        const volatile u8 *source = (const volatile u8 *)(physical | 0x80000000);
        u8 *destination = (u8 *)args->dataWords + copied;
        for(u32 i = 0; i < chunk; i++)
            destination[i] = source[i];
        copied += chunk;
        remaining -= chunk;
    }
}

static void parsePxiBuffers(const u32 *buffer, u32 tables[4], u32 sizes[4])
{
    memset(tables, 0, 4 * sizeof(u32));
    memset(sizes, 0, 4 * sizeof(u32));

    u32 normalWords = (buffer[0] >> 6) & 0x3F;
    u32 translatedWords = buffer[0] & 0x3F;
    u32 index = 1 + normalWords;
    u32 end = index + translatedWords;

    while(index + 1 < end)
    {
        u32 descriptor = buffer[index];
        u32 type = descriptor & 0xF;
        if(type == 4 || type == 6)
        {
            u32 id = (descriptor >> 4) & 0xF;
            if(id < 4)
            {
                sizes[id] = descriptor >> 8;
                tables[id] = buffer[index + 1];
            }
            index += 2;
        }
        else
            index++;
    }
}

static bool virtualTraceHandleContains(const u32 handles[][2], u32 count,
                                       u32 low, u32 high)
{
    for(u32 i = 0; i < count; i++)
        if(handles[i][0] == low && handles[i][1] == high)
            return true;
    return false;
}

static void virtualTraceAddHandle(u32 handles[][2], u32 *count, u32 capacity,
                                  u32 low, u32 high)
{
    if(virtualTraceHandleContains(handles, *count, low, high) || *count >= capacity)
        return;
    handles[*count][0] = low;
    handles[*count][1] = high;
    (*count)++;
}

static bool shouldTraceVirtualFsRequest(u32 serviceId, const u32 *buffer,
                                        const u32 tables[4], const u32 sizes[4])
{
    if(serviceId < 1 || serviceId > 4)
        return false;

    g_virtualPendingFsReply[serviceId] = VIRTUAL_TRACE_PENDING_NONE;
    u32 commandId = commandIdFromHeader(buffer[0]);

    if(commandId == 0x12 && buffer[1] == 0x2345678A &&
       buffer[2] == 2 && buffer[3] >= sizeof(u64) &&
       sizes[0] >= sizeof(u64))
    {
        u32 titleId[2] = {0};
        if(pxiPhysicalIo(tables[0], sizes[0], 0, titleId, sizeof(titleId), false) ==
               sizeof(titleId) &&
           RawProgram_Find(titleId[0], titleId[1], NULL))
        {
            g_virtualPendingFsReply[serviceId] = VIRTUAL_TRACE_PENDING_OPEN_ARCHIVE;
            return true;
        }
        return false;
    }

    if(commandId == 0x01 &&
       virtualTraceHandleContains(g_virtualArchiveHandles,
                                  g_virtualArchiveHandleCount,
                                  buffer[2], buffer[3]))
    {
        u32 pathWords[4] = {0};
        if(sizes[0] >= sizeof(pathWords) &&
           pxiPhysicalIo(tables[0], sizes[0], 0,
                         pathWords, sizeof(pathWords), false) == sizeof(pathWords) &&
           pathWords[2] == 2 && pathWords[3] == 0x6F676F6C)
            g_virtualLogoFsTraceBudget = 64;
        g_virtualPendingFsReply[serviceId] = VIRTUAL_TRACE_PENDING_OPEN_FILE;
        return true;
    }

    return commandId == 0x09 &&
           virtualTraceHandleContains(g_virtualFileHandles,
                                      g_virtualFileHandleCount,
                                      buffer[1], buffer[2]);
}

static void virtualTraceProcessFsReply(u32 serviceId, const u32 *buffer)
{
    if(serviceId < 1 || serviceId > 4)
        return;

    u8 pending = g_virtualPendingFsReply[serviceId];
    g_virtualPendingFsReply[serviceId] = VIRTUAL_TRACE_PENDING_NONE;
    if(pending == VIRTUAL_TRACE_PENDING_NONE || buffer[1] != 0)
        return;

    if(pending == VIRTUAL_TRACE_PENDING_OPEN_ARCHIVE)
        virtualTraceAddHandle(g_virtualArchiveHandles,
                              &g_virtualArchiveHandleCount,
                              VIRTUAL_TRACE_MAX_ARCHIVES,
                              buffer[2], buffer[3]);
    else if(pending == VIRTUAL_TRACE_PENDING_OPEN_FILE)
        virtualTraceAddHandle(g_virtualFileHandles,
                              &g_virtualFileHandleCount,
                              VIRTUAL_TRACE_MAX_FILES,
                              buffer[2], buffer[3]);
}

static void virtualTraceResetHandles(void)
{
    memset(g_virtualArchiveHandles, 0, sizeof(g_virtualArchiveHandles));
    g_virtualArchiveHandleCount = 0;
    memset(g_virtualFileHandles, 0, sizeof(g_virtualFileHandles));
    g_virtualFileHandleCount = 0;
    memset(g_virtualPendingFsReply, 0, sizeof(g_virtualPendingFsReply));
    g_virtualLogoFsTraceBudget = 0;
    g_virtualGameFsTraceBudget = 0;
    g_virtualSaveTraceArmed = false;
}

static void capturePxiBuffer(PxiTraceRecord *record, u32 bufferId,
                             const u32 tables[4], const u32 sizes[4])
{
    if(bufferId >= 4 || tables[bufferId] == 0)
        return;

    PxiPhysicalSnapshotArgs args;
    memset(&args, 0, sizeof(args));
    args.tablePa = tables[bufferId];
    svcCustomBackdoorPxi(readPxiPhysicalSnapshotKernel, &args);

    record->pxiBufferId = bufferId;
    record->pxiBufferSize = sizes[bufferId];
    record->pxiBufferTablePa = args.tablePa;
    memcpy(record->pxiTableWords, args.tableWords, sizeof(args.tableWords));
    record->pxiBufferDataPa = args.dataPa;
    memcpy(record->pxiBufferWords, args.dataWords, sizeof(args.dataWords));
}

bool PxiTrace_HandleVirtualTitleInfo(u32 serviceId, u32 *buffer,
                                     const u32 pxiBufferTables[4],
                                     const u32 pxiBufferSizes[4])
{
    if(!VIRTUAL_TITLE_BOOT_INJECTION || !RawProgram_IsReady())
        return false;

    g_virtualFlags = 0x00010000;
    g_virtualIoTransferred = 0;
    g_virtualRequestParam1 = buffer[1];
    g_virtualRequestParam2 = buffer[2];
    g_virtualResponseCount = 0;
    g_virtualTailOffset = 0;
    g_virtualTailRead = 0;
    memset(g_virtualTailWords, 0, sizeof(g_virtualTailWords));
    g_virtualFrontRead = 0;
    memset(g_virtualFrontWords, 0, sizeof(g_virtualFrontWords));

    if(serviceId != 7 || buffer[0] != IPC_MakeHeader(3, 2, 4) ||
       (buffer[1] & 0xFF) != MEDIATYPE_SD || buffer[2] != 1 ||
       pxiBufferSizes[0] < sizeof(u64) || pxiBufferSizes[1] < 6 * sizeof(u32))
        return false;

    g_virtualFlags |= 0x00020000;

    u32 titleId[2] = {0};
    g_virtualIoTransferred = pxiPhysicalIo(
        pxiBufferTables[0], pxiBufferSizes[0], 0, titleId, sizeof(titleId), false
    );
    RawProgramRecord rawProgram;
    if(g_virtualIoTransferred != sizeof(titleId) ||
       !RawProgram_Find(titleId[0], titleId[1], &rawProgram))
        return false;

    g_virtualFlags |= 0x00040000;

    // AM_TitleInfo is 0x18 bytes: title ID, installed size, u16 version plus
    // padding, and the u32 TMD title type.  This is enumeration-only metadata;
    // FS content/icon routing is deliberately left for the next stage.
    u32 titleInfo[6] = {
        rawProgram.titleIdLow, rawProgram.titleIdHigh,
        rawProgram.ncchSizeLow, rawProgram.ncchSizeHigh,
        rawProgram.titleVersion, rawProgram.titleType,
    };
    g_virtualIoTransferred = pxiPhysicalIo(
        pxiBufferTables[1], pxiBufferSizes[1], 0,
        titleInfo, sizeof(titleInfo), true
    );
    if(g_virtualIoTransferred != sizeof(titleInfo))
        return false;

    g_virtualFlags |= 0x00080000;
    g_virtualFsTraceBudget = 128;

    buffer[0] = IPC_MakeHeader(3, 1, 1);
    buffer[1] = 0;
    buffer[2] = IPC_Desc_PXIBuffer(0, 0, false);
    return true;
}

u32 PxiTrace_AugmentVirtualTitleReply(u32 serviceId, u32 requestCommandId,
                                      u32 requestParam1, u32 requestParam2,
                                      u32 requestParam3,
                                      u32 *reply, const u32 pxiBufferTables[4],
                                      const u32 pxiBufferSizes[4])
{
    if(!VIRTUAL_TITLE_BOOT_INJECTION || !RawProgram_IsReady())
        return 0;
    u32 rawProgramCount = RawProgram_Count();

    g_virtualFlags = 1;
    g_virtualIoTransferred = 0;
    g_virtualRequestParam1 = requestParam1;
    g_virtualRequestParam2 = requestParam2;
    g_virtualResponseCount = 0;
    g_virtualTailOffset = 0;
    g_virtualTailRead = 0;
    memset(g_virtualTailWords, 0, sizeof(g_virtualTailWords));
    g_virtualFrontRead = 0;
    memset(g_virtualFrontWords, 0, sizeof(g_virtualFrontWords));

    if(serviceId != 7)
        return 0;
    g_virtualFlags |= 2;

    /*
     * A fresh SD card has no installed-title database yet.  On HOME Menu v31
     * Process9 answers the first SD title-list request with 0xC8A0802B; HOME
     * then retries with a stale pointer in the media-type word and never asks
     * for the SD list again.  When a raw catalog is ready, treat only this
     * exact command/media/result tuple as an empty official SD list.  The
     * normal list augmentation below can then publish the virtual titles.
     */
    bool synthesizeEmptySdList =
        requestCommandId == 2 &&
        (requestParam2 & 0xFF) == MEDIATYPE_SD &&
        reply[0] == IPC_MakeHeader(2, 2, 1) &&
        reply[1] == AM_RESULT_SD_TITLE_DATABASE_UNAVAILABLE;
    bool synthesizeEmptySdImportState =
        requestCommandId == 0x3F && g_virtualFreshSdDatabase &&
        requestParam1 == MEDIATYPE_SD &&
        reply[0] == IPC_MakeHeader(0x3F, 2, 0) &&
        reply[1] == AM_RESULT_SD_IMPORT_DATABASE_UNAVAILABLE;
    if(reply[1] != 0 && !synthesizeEmptySdList &&
       !synthesizeEmptySdImportState)
        return 0;
    if(synthesizeEmptySdList)
    {
        reply[1] = 0;
        reply[2] = 0;
        g_virtualFreshSdDatabase = true;
        g_virtualFlags |= 8;
    }
    if(synthesizeEmptySdImportState)
    {
        reply[1] = 0;
        reply[2] = 0;
        g_virtualResponseCount = 1;
        g_virtualFlags |= 0x400000;
    }
    g_virtualFlags |= 4;

    if(requestCommandId == 1 && (requestParam1 & 0xFF) == MEDIATYPE_SD &&
       reply[0] == IPC_MakeHeader(1, 2, 0))
    {
        g_virtualFlags |= 0x10;
        reply[2] += rawProgramCount;
        g_virtualResponseCount = reply[2];
        g_virtualFlags |= 0x20;
    }
    else if(requestCommandId == 2 && (requestParam2 & 0xFF) == MEDIATYPE_SD &&
            reply[0] == IPC_MakeHeader(2, 2, 1))
    {
        g_virtualFlags |= 0x100;
        u32 capacity = requestParam1;
        u32 count = reply[2];
        for(u32 i = 0; i < rawProgramCount; i++)
        {
            RawProgramRecord rawProgram;
            if(!RawProgram_GetAt(i, &rawProgram))
                break;
            u32 titleId[2] = {
                rawProgram.titleIdLow, rawProgram.titleIdHigh
            };
            if(pxiPhysicalIdListContains(
                   pxiBufferTables[0], pxiBufferSizes[0], count, titleId))
                continue;
            if(count >= capacity ||
               (u64)(count + 1) * sizeof(u64) > pxiBufferSizes[0])
                break;
            g_virtualFlags |= 0x200;
            if(!pxiPhysicalInjectIdAtFront(
                   pxiBufferTables[0], pxiBufferSizes[0], count, titleId))
                break;
            count++;
            g_virtualFlags |= 0x800;
        }
        if(count != reply[2])
        {
            reply[2] = count;
            g_virtualResponseCount = count;
            g_virtualAmTraceBudget = 128;
            g_virtualFlags |= 0x400;
        }
    }
    else if(requestCommandId == 0x0E && reply[0] == IPC_MakeHeader(0x0E, 2, 0))
    {
        g_virtualFlags |= 0x1000;
        reply[2] += rawProgramCount;
        g_virtualResponseCount = reply[2];
        g_virtualFlags |= 0x2000;
    }
    else if(requestCommandId == 0x0F && requestParam2 == 0 &&
            reply[0] == IPC_MakeHeader(0x0F, 2, 1))
    {
        g_virtualFlags |= 0x10000;
        u32 capacity = requestParam1;
        u32 count = reply[2];
        for(u32 i = 0; i < rawProgramCount; i++)
        {
            RawProgramRecord rawProgram;
            if(!RawProgram_GetAt(i, &rawProgram))
                break;
            u32 ticketTitleId[2] = {
                rawProgram.titleIdLow, rawProgram.titleIdHigh
            };
            if(pxiPhysicalIdListContains(
                   pxiBufferTables[0], pxiBufferSizes[0], count, ticketTitleId))
            {
                g_virtualFlags |= 0x80000;
                continue;
            }
            if(count >= capacity ||
               (u64)(count + 1) * sizeof(u64) > pxiBufferSizes[0])
                break;
            g_virtualFlags |= 0x20000;
            if(!pxiPhysicalInjectIdAtFront(
                   pxiBufferTables[0], pxiBufferSizes[0], count, ticketTitleId))
                break;
            count++;
            g_virtualFlags |= 0x40000;
        }
        if(count != reply[2])
        {
            reply[2] = count;
            g_virtualResponseCount = count;
        }
    }
    else if(requestCommandId == 0x56 &&
            (requestParam3 & 0xFFFF) == 0 &&
            reply[0] == IPC_MakeHeader(0x56, 2, 0))
    {
        if(!RawProgram_Find(requestParam1, requestParam2, NULL))
            return 0;
        // Process9's CheckContentRights reply stores hasRights in the low
        // byte of word 2.  Preserve the other three bytes written by the
        // official dispatcher and grant only content index 0 of the active
        // raw title; installed titles and every other content remain on the
        // official ticket path.
        reply[2] = (reply[2] & ~0xFFU) | 1U;
        g_virtualResponseCount = 1;
        g_virtualFlags |= 0x100000;
    }
    else if(requestCommandId == 0x48 && g_virtualFreshSdDatabase &&
            requestParam1 == MEDIATYPE_SD &&
            reply[0] == IPC_MakeHeader(0x48, 2, 0) && reply[2] == 0)
    {
        /*
         * ReloadDBS reports whether the selected title database is usable.
         * HOME Menu will not request GetTitleInfo for any SD title when a
         * fresh card has no title.db, even if GetTitleList itself succeeds.
         * We already replaced the exact missing-database GetTitleList error
         * above, so expose the matching virtual SD catalog as loaded here.
         */
        reply[2] = 1;
        g_virtualResponseCount = 1;
        g_virtualFlags |= 0x200000;
    }
    return g_virtualResponseCount;
}

static bool recordEvent(u32 serviceId, PxiTraceDirection direction, const u32 *buffer,
                        const u32 pxiBufferTables[4], const u32 pxiBufferSizes[4])
{
    if(g_trace.count >= PXI_TRACE_RECORD_CAPACITY)
    {
        g_trace.dropped++;
        return false;
    }

    PxiTraceRecord *record = &g_trace.records[g_trace.count++];
    memset(record, 0, sizeof(*record));

    u64 tick = svcGetSystemTick();
    record->sequence = g_trace.nextSequence++;
    record->tickLow = (u32)tick;
    record->tickHigh = (u32)(tick >> 32);
    record->direction = direction;
    record->serviceId = serviceId;
    record->commandId = commandIdFromHeader(buffer[0]);
    record->header = buffer[0];
    record->wordCount = commandWordCount(buffer[0]);

    u32 capturedWords = record->wordCount < PXI_TRACE_CAPTURE_WORDS ? record->wordCount : PXI_TRACE_CAPTURE_WORDS;
    memcpy(record->words, buffer, capturedWords * sizeof(u32));

    // AM command 2 returns the title ID list in buffer 0.  Command 3 consumes
    // title IDs from buffer 0 and returns AM_TitleInfo records in buffer 1.
    if(serviceId == 7 && direction != PXI_TRACE_REQUEST &&
       (record->commandId == 2 || record->commandId == 0x0F))
        capturePxiBuffer(record, 0, pxiBufferTables, pxiBufferSizes);
    else if(serviceId == 7 && record->commandId == 3)
        capturePxiBuffer(record, direction == PXI_TRACE_REQUEST ? 0 : 1,
                         pxiBufferTables, pxiBufferSizes);
    else if(serviceId >= 1 && serviceId <= 4 &&
            direction == PXI_TRACE_REQUEST)
        capturePxiBuffer(record, 0, pxiBufferTables, pxiBufferSizes);

    record->virtualFlags = g_virtualFlags;
    record->virtualIoTransferred = g_virtualIoTransferred;
    record->virtualRequestParam1 = g_virtualRequestParam1;
    record->virtualRequestParam2 = g_virtualRequestParam2;
    record->virtualResponseCount = g_virtualResponseCount;
    record->virtualTailOffset = g_virtualTailOffset;
    record->virtualTailRead = g_virtualTailRead;
    memcpy(record->virtualTailWords, g_virtualTailWords, sizeof(g_virtualTailWords));
    record->virtualFrontRead = g_virtualFrontRead;
    memcpy(record->virtualFrontWords, g_virtualFrontWords, sizeof(g_virtualFrontWords));

    return true;
}

void PxiTrace_Init(void)
{
    memset(&g_trace, 0, sizeof(g_trace));
    virtualTraceResetHandles();
    RecursiveLock_Init(&g_trace.lock);
}

void PxiTrace_Clear(void)
{
    RecursiveLock_Lock(&g_trace.lock);
    g_trace.count = 0;
    g_trace.dropped = 0;
    g_trace.nextSequence = 0;
    virtualTraceResetHandles();
    // A manual clear immediately precedes the one-shot Rosalina raw archive
    // probe.  Preserve enough FS traffic to record OpenArchive/OpenFile even
    // though boot-time virtual-title enumeration is disabled.
    g_virtualFsTraceBudget = 128;
    RecursiveLock_Unlock(&g_trace.lock);
}

bool PxiTrace_RecordRequest(u32 serviceId, const u32 *buffer,
                            u32 pxiBufferTables[4], u32 pxiBufferSizes[4])
{
    RecursiveLock_Lock(&g_trace.lock);
    u32 commandId = commandIdFromHeader(buffer[0]);

    // PxiPM command 2 carries two FS_ProgramInfo copies.  Reset at the exact
    // raw-title launch so the trace contains the save startup sequence rather
    // than HOME Menu enumeration traffic from earlier in the boot.
    if(serviceId == 5 && commandId == 2 && commandWordCount(buffer[0]) >= 7 &&
       (RawProgram_Find(buffer[1], buffer[2], NULL) ||
        RawProgram_Find(buffer[5], buffer[6], NULL)))
    {
        g_trace.count = 0;
        g_trace.dropped = 0;
        g_trace.nextSequence = 0;
        g_virtualGameFsTraceBudget = 240;
        g_virtualSaveTraceArmed = true;
    }

    bool fsCandidate = serviceId >= 1 && serviceId <= 4 &&
                       (commandId == 0x01 || commandId == 0x09 ||
                        commandId == 0x12);
    if(fsCandidate)
        parsePxiBuffers(buffer, pxiBufferTables, pxiBufferSizes);

    // Launch-time content traffic nearly fills the trace ring before older
    // SDKs begin save initialization.  Rebase the trace exactly once at the
    // first redirected save-file open, but retain the immediately preceding
    // FS window.  Those requests contain the archive format/create decision
    // that explains why a title reaches its first read without a save file.
    if(g_virtualSaveTraceArmed && serviceId >= 1 && serviceId <= 4 &&
       commandId == 0x01 && commandWordCount(buffer[0]) >= 10 &&
       buffer[4] == 4 && buffer[5] >= 24) // PATH_UTF16, at least "/luma/saves/"
    {
        const u32 keep = g_trace.count < 32 ? g_trace.count : 32;
        if(keep != 0 && keep != g_trace.count)
            memmove(g_trace.records,
                    &g_trace.records[g_trace.count - keep],
                    keep * sizeof(PxiTraceRecord));
        g_trace.count = keep;
        g_trace.dropped = 0;
        for(u32 i = 0; i < keep; i++)
            g_trace.records[i].sequence = i;
        g_trace.nextSequence = keep;
        g_virtualGameFsTraceBudget = 64;
        g_virtualSaveTraceArmed = false;
    }

    bool trace = shouldTraceRequest(serviceId, commandId);
    if(fsCandidate)
        trace |= shouldTraceVirtualFsRequest(
            serviceId, buffer, pxiBufferTables, pxiBufferSizes
        );

    if(trace && !fsCandidate)
        parsePxiBuffers(buffer, pxiBufferTables, pxiBufferSizes);
    else if(!trace)
    {
        memset(pxiBufferTables, 0, 4 * sizeof(u32));
        memset(pxiBufferSizes, 0, 4 * sizeof(u32));
    }
    bool recorded = trace && recordEvent(serviceId, PXI_TRACE_REQUEST, buffer,
                                         pxiBufferTables, pxiBufferSizes);
    RecursiveLock_Unlock(&g_trace.lock);
    return recorded;
}

void PxiTrace_RecordReply(u32 serviceId, const u32 *buffer,
                          const u32 pxiBufferTables[4], const u32 pxiBufferSizes[4])
{
    RecursiveLock_Lock(&g_trace.lock);
    virtualTraceProcessFsReply(serviceId, buffer);
    recordEvent(serviceId, PXI_TRACE_REPLY, buffer, pxiBufferTables, pxiBufferSizes);
    RecursiveLock_Unlock(&g_trace.lock);
}

void PxiTrace_RecordFinalReply(u32 serviceId, const u32 *buffer,
                               const u32 pxiBufferTables[4], const u32 pxiBufferSizes[4])
{
    RecursiveLock_Lock(&g_trace.lock);
    recordEvent(serviceId, PXI_TRACE_FINAL_REPLY, buffer, pxiBufferTables, pxiBufferSizes);
    RecursiveLock_Unlock(&g_trace.lock);
}

bool PxiTrace_HandleLocalCommand(u32 *cmdbuf)
{
    u32 commandId = commandIdFromHeader(cmdbuf[0]);

    switch(commandId)
    {
        case PXI_TRACE_CMD_GET:
        {
            u32 start = cmdbuf[1];
            u32 maxRecords = cmdbuf[2];
            u32 descriptor = cmdbuf[3];
            PxiTraceRecord *out = (PxiTraceRecord *)cmdbuf[4];

            if(cmdbuf[0] != IPC_MakeHeader(PXI_TRACE_CMD_GET, 2, 2) ||
               maxRecords > PXI_TRACE_RECORD_CAPACITY ||
               descriptor != IPC_Desc_Buffer(maxRecords * sizeof(PxiTraceRecord), IPC_BUFFER_W) ||
               (maxRecords != 0 && out == NULL))
            {
                cmdbuf[0] = IPC_MakeHeader(PXI_TRACE_CMD_GET, 1, 0);
                cmdbuf[1] = (Result)-1;
                return true;
            }

            RecursiveLock_Lock(&g_trace.lock);
            u32 copied = 0;
            if(out != NULL && start < g_trace.count)
            {
                copied = g_trace.count - start;
                if(copied > maxRecords)
                    copied = maxRecords;
                memcpy(out, &g_trace.records[start], copied * sizeof(PxiTraceRecord));
            }

            // Echo the mapped-buffer descriptor so the kernel copies the
            // unaligned first/last pages back into Rosalina before unmapping.
            cmdbuf[0] = IPC_MakeHeader(PXI_TRACE_CMD_GET, 4, 2);
            cmdbuf[1] = 0;
            cmdbuf[2] = copied;
            cmdbuf[3] = g_trace.count;
            cmdbuf[4] = g_trace.dropped;
            cmdbuf[5] = descriptor;
            cmdbuf[6] = (u32)out;
            RecursiveLock_Unlock(&g_trace.lock);
            return true;
        }

        case PXI_TRACE_CMD_CLEAR:
            if(cmdbuf[0] != IPC_MakeHeader(PXI_TRACE_CMD_CLEAR, 0, 0))
            {
                cmdbuf[0] = IPC_MakeHeader(PXI_TRACE_CMD_CLEAR, 1, 0);
                cmdbuf[1] = (Result)-1;
                return true;
            }
            PxiTrace_Clear();
            cmdbuf[0] = IPC_MakeHeader(PXI_TRACE_CMD_CLEAR, 1, 0);
            cmdbuf[1] = 0;
            return true;

        default:
            return false;
    }
}
