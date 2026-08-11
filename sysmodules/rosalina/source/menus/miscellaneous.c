/*
*   This file is part of Luma3DS
*   Copyright (C) 2016-2021 Aurora Wright, TuxSH
*
*   This program is free software: you can redistribute it and/or modify
*   it under the terms of the GNU General Public License as published by
*   the Free Software Foundation, either version 3 of the License, or
*   (at your option) any later version.
*
*   This program is distributed in the hope that it will be useful,
*   but WITHOUT ANY WARRANTY; without even the implied warranty of
*   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
*   GNU General Public License for more details.
*
*   You should have received a copy of the GNU General Public License
*   along with this program.  If not, see <http://www.gnu.org/licenses/>.
*
*   Additional Terms 7.b and 7.c of GPLv3 apply to this file:
*       * Requiring preservation of specified reasonable legal notices or
*         author attributions in that material or in the Appropriate Legal
*         Notices displayed by works containing it.
*       * Prohibiting misrepresentation of the origin of that material,
*         or requiring that modified versions of such material be marked in
*         reasonable ways as different from the original version.
*/

#include <3ds.h>
#include "menus/miscellaneous.h"
#include "luma_config.h"
#include "input_redirection.h"
#include "ntp.h"
#include "memory.h"
#include "draw.h"
#include "fmt.h"
#include "utils.h" // for makeArmBranch
#include "minisoc.h"
#include "ifile.h"
#include "pmdbgext.h"
#include "plugin.h"
#include "process_patches.h"
#include "pxi_trace_client.h"

typedef struct DspFirmSegmentHeader {
    u32 offset;
    u32 loadAddrHalfwords;
    u32 size;
    u8 _0x0C[3];
    u8 memType;
    u8 hash[0x20];
} DspFirmSegmentHeader;

typedef struct DspFirm {
    u8 signature[0x100];
    char magic[4];
    u32 totalSize; // no more than 0x10000
    u16 layoutBitfield;
    u8 _0x10A[3];
    u8 surroundSegmentMemType;
    u8 numSegments; // no more than 10
    u8 flags;
    u32 surroundSegmentLoadAddrHalfwords;
    u32 surroundSegmentSize;
    u8 _0x118[8];
    DspFirmSegmentHeader segmentHdrs[10];
    u8 data[];
} DspFirm;

Menu miscellaneousMenu = {
    "Miscellaneous options menu",
    {
        { "Switch the hb. title to the current app.", METHOD, .method = &MiscellaneousMenu_SwitchBoot3dsxTargetTitle },
        { "Change the menu combo", METHOD, .method = &MiscellaneousMenu_ChangeMenuCombo },
        { "Start InputRedirection", METHOD, .method = &MiscellaneousMenu_InputRedirection },
        { "Update time and date via NTP", METHOD, .method = &MiscellaneousMenu_UpdateTimeDateNtp },
        { "Nullify user time offset", METHOD, .method = &MiscellaneousMenu_NullifyUserTimeOffset },
        { "Dump DSP firmware", METHOD, .method = &MiscellaneousMenu_DumpDspFirm },
        { "Prepare donorless raw-image backend", METHOD, .method = &MiscellaneousMenu_ArmRawImageTest },
        { "Clear virtual-title AM trace", METHOD, .method = &MiscellaneousMenu_ClearPxiTrace },
        { "Dump virtual-title AM trace", METHOD, .method = &MiscellaneousMenu_DumpPxiTrace },
        {},
    }
};

int lastNtpTzOffset = 0;

static inline bool compareTids(u64 tidA, u64 tidB)
{
    // Just like p9 clears them, ignore platform/N3DS bits
    return ((tidA ^ tidB) & ~0xF0000000ull) == 0;
}

void MiscellaneousMenu_SwitchBoot3dsxTargetTitle(void)
{
    Result res;
    char failureReason[64];
    u64 currentTid = Luma_SharedConfig->selected_hbldr_3dsx_tid;
    u64 newTid = currentTid;

    FS_ProgramInfo progInfo;
    u32 pid;
    u32 launchFlags;
    res = PMDBG_GetCurrentAppInfo(&progInfo, &pid, &launchFlags);
    bool appRunning = R_SUCCEEDED(res);

    if(compareTids(currentTid, HBLDR_DEFAULT_3DSX_TID))
    {
        if(appRunning)
            newTid = progInfo.programId;
        else
        {
            res = -1;
            strcpy(failureReason, "no suitable process found");
        }
    }
    else
    {
        res = 0;
        newTid = HBLDR_DEFAULT_3DSX_TID;
    }

    Luma_SharedConfig->selected_hbldr_3dsx_tid = newTid;

    // Move "selected" field to "current" if no app is currently running.
    // Otherwise, PM will do it on app exit.
    // There's a small possibility of race condition but it shouldn't matter
    // here.
    // We need to do that to ensure that the ExHeader at init matches the ExHeader
    // at termination at all times, otherwise the process refcounts of sysmodules
    // get all messed up.
    if (!appRunning)
        Luma_SharedConfig->hbldr_3dsx_tid = newTid;

    if (compareTids(newTid, HBLDR_DEFAULT_3DSX_TID))
        miscellaneousMenu.items[0].title = "Switch the hb. title to the current app.";
    else
        miscellaneousMenu.items[0].title = "Switch the hb. title to " HBLDR_DEFAULT_3DSX_TITLE_NAME;

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();
    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");

        if(R_SUCCEEDED(res))
            Draw_DrawString(10, 30, COLOR_WHITE, "Operation succeeded.");
        else
            Draw_DrawFormattedString(10, 30, COLOR_WHITE, "Operation failed (%s).", failureReason);

        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

void MiscellaneousMenu_ChangeMenuCombo(void)
{
    char comboStrOrig[128], comboStr[128];
    u32 posY;

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    LumaConfig_ConvertComboToString(comboStrOrig, menuCombo);

    Draw_Lock();
    Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");

    posY = Draw_DrawFormattedString(10, 30, COLOR_WHITE, "The current menu combo is:  %s", comboStrOrig);
    posY = Draw_DrawString(10, posY + SPACING_Y, COLOR_WHITE, "Please enter the new combo:");

    menuCombo = waitCombo();
    LumaConfig_ConvertComboToString(comboStr, menuCombo);

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");

        posY = Draw_DrawFormattedString(10, 30, COLOR_WHITE, "The current menu combo is:  %s", comboStrOrig);
        posY = Draw_DrawFormattedString(10, posY + SPACING_Y, COLOR_WHITE, "Please enter the new combo: %s", comboStr) + SPACING_Y;

        posY = Draw_DrawString(10, posY + SPACING_Y, COLOR_WHITE, "Successfully changed the menu combo.");

        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

void MiscellaneousMenu_InputRedirection(void)
{
    bool done = false;

    Result res;
    char buf[65];
    bool wasEnabled = inputRedirectionEnabled;
    bool cantStart = false;

    if(wasEnabled)
    {
        res = InputRedirection_Disable(5 * 1000 * 1000 * 1000LL);
        if(res != 0)
            sprintf(buf, "Failed to stop InputRedirection (0x%08lx).", (u32)res);
        else
            miscellaneousMenu.items[2].title = "Start InputRedirection";
    }
    else
    {
        s64     dummyInfo;
        bool    isN3DS = svcGetSystemInfo(&dummyInfo, 0x10001, 0) == 0;
        bool    isSocURegistered;

        res = srvIsServiceRegistered(&isSocURegistered, "soc:U");
        cantStart = R_FAILED(res) || !isSocURegistered;

        if(!cantStart && isN3DS)
        {
            bool    isIrRstRegistered;

            res = srvIsServiceRegistered(&isIrRstRegistered, "ir:rst");
            cantStart = R_FAILED(res) || !isIrRstRegistered;
        }
    }

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");

        if(!wasEnabled && cantStart)
            Draw_DrawString(10, 30, COLOR_WHITE, "Can't start the input redirection before the system\nhas finished loading.");
        else if(!wasEnabled)
        {
            Draw_DrawString(10, 30, COLOR_WHITE, "Starting InputRedirection...");
            if(!done)
            {
                res = InputRedirection_DoOrUndoPatches();
                if(R_SUCCEEDED(res))
                {
                    res = svcCreateEvent(&inputRedirectionThreadStartedEvent, RESET_STICKY);
                    if(R_SUCCEEDED(res))
                    {
                        inputRedirectionCreateThread();
                        res = svcWaitSynchronization(inputRedirectionThreadStartedEvent, 10 * 1000 * 1000 * 1000LL);
                        if(res == 0)
                            res = (Result)inputRedirectionStartResult;

                        if(res != 0)
                        {
                            svcCloseHandle(inputRedirectionThreadStartedEvent);
                            InputRedirection_DoOrUndoPatches();
                            inputRedirectionEnabled = false;
                        }
                        inputRedirectionStartResult = 0;
                    }
                }

                if(res != 0)
                    sprintf(buf, "Starting InputRedirection... failed (0x%08lx).", (u32)res);
                else
                    miscellaneousMenu.items[2].title = "Stop InputRedirection";

                done = true;
            }

            if(res == 0)
                Draw_DrawString(10, 30, COLOR_WHITE, "Starting InputRedirection... OK.");
            else
                Draw_DrawString(10, 30, COLOR_WHITE, buf);
        }
        else
        {
            if(res == 0)
            {
                u32 posY = 30;
                posY = Draw_DrawString(10, posY, COLOR_WHITE, "InputRedirection stopped successfully.\n\n");
                if (isN3DS)
                {
                    posY = Draw_DrawString(
                        10,
                        posY,
                        COLOR_WHITE,
                        "This might cause a key press to be repeated in\n"
                        "HOME Menu for no reason.\n\n"
                        "Just pressing ZL/ZR on the console is enough to fix\nthis.\n"
                    );
                }
            }
            else
                Draw_DrawString(10, 30, COLOR_WHITE, buf);
        }

        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

void MiscellaneousMenu_UpdateTimeDateNtp(void)
{
    u32 posY;
    u32 input = 0;

    Result res;
    bool cantStart = false;

    bool isSocURegistered;

    u64 msSince1900, samplingTick;

    res = srvIsServiceRegistered(&isSocURegistered, "soc:U");
    cantStart = R_FAILED(res) || !isSocURegistered;

    int dt = 12*60 + lastNtpTzOffset;
    int utcOffset = dt / 60;
    int utcOffsetMinute = dt%60;
    int absOffset;

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");

        absOffset = utcOffset - 12;
        absOffset = absOffset < 0 ? -absOffset : absOffset;
        posY = Draw_DrawFormattedString(10, 30, COLOR_WHITE, "Current UTC offset:  %c%02d%02d", utcOffset < 12 ? '-' : '+', absOffset, utcOffsetMinute);
        posY = Draw_DrawFormattedString(10, posY + SPACING_Y, COLOR_WHITE, "Use DPAD Left/Right to change hour offset.\nUse DPAD Up/Down to change minute offset.\nPress A when done.") + SPACING_Y;

        Draw_FlushFramebuffer();
        Draw_Unlock();

        input = waitInput();
        if(input & KEY_LEFT) utcOffset = (27 + utcOffset - 1) % 27; // ensure utcOffset >= 0
        if(input & KEY_RIGHT) utcOffset = (utcOffset + 1) % 27;
        if(input & KEY_UP) utcOffsetMinute = (utcOffsetMinute + 1) % 60;
        if(input & KEY_DOWN) utcOffsetMinute = (60 + utcOffsetMinute - 1) % 60;
    }
    while(!(input & (KEY_A | KEY_B)) && !menuShouldExit);

    if (input & KEY_B)
        return;

    utcOffset -= 12;
    lastNtpTzOffset = 60 * utcOffset + utcOffsetMinute;

    res = srvIsServiceRegistered(&isSocURegistered, "soc:U");
    cantStart = R_FAILED(res) || !isSocURegistered;
    res = 0;
    if(!cantStart)
    {
        res = ntpGetTimeStamp(&msSince1900, &samplingTick);
        if(R_SUCCEEDED(res))
        {
            msSince1900 += 1000 * (3600 * utcOffset + 60 * utcOffsetMinute);
            res = ntpSetTimeDate(msSince1900, samplingTick);
        }
    }

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");

        absOffset = utcOffset;
        absOffset = absOffset < 0 ? -absOffset : absOffset;
        Draw_DrawFormattedString(10, 30, COLOR_WHITE, "Current UTC offset:  %c%02d", utcOffset < 0 ? '-' : '+', absOffset);
        if (cantStart)
            Draw_DrawFormattedString(10, posY + 2 * SPACING_Y, COLOR_WHITE, "Can't sync time/date before the system\nhas finished loading.") + SPACING_Y;
        else if (R_FAILED(res))
            Draw_DrawFormattedString(10, posY + 2 * SPACING_Y, COLOR_WHITE, "Operation failed (%08lx).", (u32)res) + SPACING_Y;
        else
            Draw_DrawFormattedString(10, posY + 2 * SPACING_Y, COLOR_WHITE, "Time/date updated successfully.") + SPACING_Y;

        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

void MiscellaneousMenu_NullifyUserTimeOffset(void)
{
    Result res = ntpNullifyUserTimeOffset();

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");
        if(R_SUCCEEDED(res))
            Draw_DrawString(10, 30, COLOR_WHITE, "Operation succeeded.\n\nPlease reboot to finalize the changes.");
        else
            Draw_DrawFormattedString(10, 30, COLOR_WHITE, "Operation failed (0x%08lx).", res);
        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

static Result MiscellaneousMenu_DumpDspFirmCallback(Handle procHandle, u32 textSz, u32 roSz, u32 rwSz)
{
    (void)procHandle;
    Result res = 0;

    // NOTE: we suppose .text, .rodata, .data+.bss are contiguous & in that order
    u32 rwStart = 0x00100000 + textSz + roSz;
    u32 rwEnd = rwStart + rwSz;

    // Locate the DSP firm (it's in .data, not .rodata, suprisingly)
    u32 magic;
    memcpy(&magic, "DSP1", 4);
    const u32 *off = (u32 *)rwStart;

    for (; off < (u32 *)rwEnd && *off != magic; off++);

    if (off >= (u32 *)rwEnd || off < (u32 *)(rwStart + 0x100))
        return -2;

    // Do some sanity checks
    const DspFirm *firm = (const DspFirm *)((u32)off - 0x100);
    if (firm->totalSize > 0x10000 || firm->numSegments > 10)
        return -3;
    if ((u32)firm + firm->totalSize >= rwEnd)
        return -3;

    // Dump to SD card (no point in dumping to CTRNAND as 3dsx stuff doesn't work there)
    IFile file;
    FS_Archive archive;

    // Create sdmc:/3ds directory if it doesn't exist yet
    res = FSUSER_OpenArchive(&archive, ARCHIVE_SDMC, fsMakePath(PATH_EMPTY, ""));
    if(R_SUCCEEDED(res))
    {
        res = FSUSER_CreateDirectory(archive, fsMakePath(PATH_ASCII, "/3ds"), 0);
        if((u32)res == 0xC82044BE) // directory already exists
            res = 0;
        FSUSER_CloseArchive(archive);
    }

    if (R_SUCCEEDED(res))
        res = IFile_Open(
            &file, ARCHIVE_SDMC, fsMakePath(PATH_EMPTY, ""),
            fsMakePath(PATH_ASCII, "/3ds/dspfirm.cdc"), FS_OPEN_CREATE | FS_OPEN_WRITE
        );

    u64 total;
    if(R_SUCCEEDED(res))
        res = IFile_Write(&file, &total, firm, firm->totalSize, 0);
    if(R_SUCCEEDED(res))
        res = IFile_SetSize(&file, firm->totalSize); // truncate accordingly

    IFile_Close(&file);

    return res;
}
void MiscellaneousMenu_DumpDspFirm(void)
{
    Result res = OperateOnProcessByName("menu", MiscellaneousMenu_DumpDspFirmCallback);

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");
        if(R_SUCCEEDED(res))
            Draw_DrawString(10, 30, COLOR_WHITE, "DSP firm. successfully written to /3ds/dspfirm.cdc\non the SD card.");
        else
            Draw_DrawFormattedString(
                10, 30, COLOR_WHITE,
                "Operation failed (0x%08lx).\n\nMake sure that HOME Menu is running and that your\nSD card is inserted.",
                res
            );
        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

static PxiTraceRecord pxiTraceRecords[PXI_TRACE_RECORD_CAPACITY];
#define RAWIMG_FILE_POOL_CAPACITY 1
static IFile rawImgHeldFiles[RAWIMG_FILE_POOL_CAPACITY] = {0};
static u32 rawImgAutoPrepareStage;
static u32 rawImgAutoPrepareIndex;
static u32 rawImgAutoPrepareCaptured;
static Result rawImgAutoPrepareResult;
static u32 rawImgAutoPrepareSnapshot[RAWIMG_DIAGNOSTIC_WORDS];

static const char *MiscellaneousMenu_GetRawImageAutoPrepareStageName(u32 stage)
{
    static const char *const names[] = {
        "not-run", "detect-image", "initial-status", "already-held",
        "reset", "arm-capture", "open-sd-file", "verify-capture",
        "configure-offset", "ready", "prepare-save-directory"
    };
    return stage < sizeof(names) / sizeof(names[0]) ? names[stage] : "unknown";
}

static void MiscellaneousMenu_RecordRawImageAutoPrepare(u32 stage, u32 index,
                                                         Result result,
                                                         const u32 *snapshot)
{
    rawImgAutoPrepareStage = stage;
    rawImgAutoPrepareIndex = index;
    rawImgAutoPrepareResult = result;
    if(snapshot != NULL)
        memcpy(rawImgAutoPrepareSnapshot, snapshot,
               sizeof(rawImgAutoPrepareSnapshot));
}

static Result MiscellaneousMenu_WritePxiTraceLine(IFile *file, const char *line, u32 length)
{
    u64 written = 0;
    Result res = IFile_Write(file, &written, line, length, 0);
    if(R_SUCCEEDED(res) && written != length)
        return (Result)-1;
    return res;
}

static Result MiscellaneousMenu_CreateDirectoryIfNeeded(FS_Archive archive, const char *path)
{
    Result res = FSUSER_CreateDirectory(archive, fsMakePath(PATH_ASCII, path), 0);
    return (u32)res == 0xC82044BE ? 0 : res;
}

#define RAWIMG_MENU_PRIMARY_PATH  "/luma/roms/boot.3ds"
#define RAWIMG_MENU_CXI_PATH      "/luma/roms/boot.cxi"
#define RAWIMG_SAVE_DIRECTORY     "/luma/roms/saves"
#define RAWIMG_SAVE_ACTIVE_PATH   RAWIMG_SAVE_DIRECTORY "/.active"
#define RAWIMG_MENU_TEST_TAG      0x49574152U /* "RAWI" */

typedef struct
{
    const char *path;
    u64 fileSize;
    u64 ncchOffset;
    u64 ncchSize;
    u32 titleIdLow;
    u32 titleIdHigh;
    u32 partitionIndex;
    bool isNcsd;
} RawImageMenuInfo;

static RawImageMenuInfo rawImgHeldInfo;
static bool rawImgHeldInfoValid;

static bool MiscellaneousMenu_RawImageInfoMatches(const RawImageMenuInfo *a,
                                                   const RawImageMenuInfo *b)
{
    return a->fileSize == b->fileSize &&
           a->ncchOffset == b->ncchOffset &&
           a->ncchSize == b->ncchSize &&
           a->titleIdLow == b->titleIdLow &&
           a->titleIdHigh == b->titleIdHigh &&
           a->partitionIndex == b->partitionIndex &&
           a->isNcsd == b->isNcsd && strcmp(a->path, b->path) == 0;
}

static u32 MiscellaneousMenu_ReadLe32(const u8 *p)
{
    return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
}

static bool MiscellaneousMenu_IsExecutableNcch(const u8 header[0x200])
{
    return memcmp(header + 0x100, "NCCH", 4) == 0 &&
           MiscellaneousMenu_ReadLe32(header + 0x180) != 0 &&
           (MiscellaneousMenu_ReadLe32(header + 0x118) != 0 ||
            MiscellaneousMenu_ReadLe32(header + 0x11C) != 0);
}

static bool MiscellaneousMenu_GetNcchSize(const u8 header[0x200], u64 availableSize,
                                          u64 *ncchSize)
{
    u32 mediaUnitShift = 9 + header[0x18E];
    u32 mediaUnits = MiscellaneousMenu_ReadLe32(header + 0x104);

    if(mediaUnitShift >= 63 || mediaUnits == 0)
        return false;

    *ncchSize = (u64)mediaUnits << mediaUnitShift;
    return *ncchSize >= 0x200 && *ncchSize <= availableSize;
}

static bool MiscellaneousMenu_ReadHeader(IFile *file, u64 offset, u8 header[0x200])
{
    u32 bytesRead = 0;
    return R_SUCCEEDED(FSFILE_Read(file->handle, &bytesRead, offset, header, 0x200)) &&
           bytesRead == 0x200;
}

static bool MiscellaneousMenu_TryRawImage(const char *path, RawImageMenuInfo *info)
{
    IFile file = {0};
    u64 fileSize = 0;
    u8 header[0x200];
    bool found = false;

    Result res = IFile_Open(
        &file, ARCHIVE_SDMC, fsMakePath(PATH_EMPTY, ""), fsMakePath(PATH_ASCII, path),
        FS_OPEN_READ
    );
    if(R_FAILED(res) || R_FAILED(IFile_GetSize(&file, &fileSize)) || fileSize < sizeof(header) ||
       !MiscellaneousMenu_ReadHeader(&file, 0, header))
        goto cleanup;

    if(MiscellaneousMenu_IsExecutableNcch(header))
    {
        u64 ncchSize = 0;
        if(!MiscellaneousMenu_GetNcchSize(header, fileSize, &ncchSize))
            goto cleanup;

        info->path = path;
        info->fileSize = fileSize;
        info->ncchOffset = 0;
        info->ncchSize = ncchSize;
        info->titleIdLow = MiscellaneousMenu_ReadLe32(header + 0x118);
        info->titleIdHigh = MiscellaneousMenu_ReadLe32(header + 0x11C);
        info->partitionIndex = 0;
        info->isNcsd = false;
        found = true;
        goto cleanup;
    }

    if(memcmp(header + 0x100, "NCSD", 4) != 0)
        goto cleanup;

    for(u32 partition = 0; partition < 8; partition++)
    {
        u32 offsetUnits = MiscellaneousMenu_ReadLe32(header + 0x120 + 8 * partition);
        u32 sizeUnits = MiscellaneousMenu_ReadLe32(header + 0x124 + 8 * partition);
        u64 ncchOffset = (u64)offsetUnits << 9;
        u64 partitionSize = (u64)sizeUnits << 9;

        if(offsetUnits == 0 || sizeUnits == 0 || ncchOffset > fileSize ||
           partitionSize > fileSize - ncchOffset ||
           !MiscellaneousMenu_ReadHeader(&file, ncchOffset, header) ||
           !MiscellaneousMenu_IsExecutableNcch(header))
            continue;

        u64 ncchSize = 0;
        if(!MiscellaneousMenu_GetNcchSize(header, partitionSize, &ncchSize))
            continue;

        info->path = path;
        info->fileSize = fileSize;
        info->ncchOffset = ncchOffset;
        info->ncchSize = ncchSize;
        info->titleIdLow = MiscellaneousMenu_ReadLe32(header + 0x118);
        info->titleIdHigh = MiscellaneousMenu_ReadLe32(header + 0x11C);
        info->partitionIndex = partition;
        info->isNcsd = true;
        found = true;
        break;
    }

cleanup:
    IFile_Close(&file);
    return found;
}

static bool MiscellaneousMenu_DetectRawImage(RawImageMenuInfo *info)
{
    memset(info, 0, sizeof(*info));
    return MiscellaneousMenu_TryRawImage(RAWIMG_MENU_PRIMARY_PATH, info) ||
           MiscellaneousMenu_TryRawImage(RAWIMG_MENU_CXI_PATH, info);
}

static void MiscellaneousMenu_FormatRawTitleId(char titleId[17],
                                                u32 titleIdLow,
                                                u32 titleIdHigh)
{
    static const char hexDigits[] = "0123456789ABCDEF";
    u64 value = ((u64)titleIdHigh << 32) | titleIdLow;

    for(u32 i = 0; i < 16; i++)
        titleId[i] = hexDigits[(value >> (60 - 4 * i)) & 0xF];
    titleId[16] = 0;
}

static void MiscellaneousMenu_ClearRawSaveActiveMarker(void)
{
    FS_Archive archive = 0;
    if(R_SUCCEEDED(FSUSER_OpenArchive(&archive, ARCHIVE_SDMC,
                                      fsMakePath(PATH_EMPTY, ""))))
    {
        FSUSER_DeleteFile(archive,
                          fsMakePath(PATH_ASCII, RAWIMG_SAVE_ACTIVE_PATH));
        FSUSER_CloseArchive(archive);
    }
}

static Result MiscellaneousMenu_PrepareRawSaveDirectory(u32 titleIdLow,
                                                         u32 titleIdHigh)
{
    char titleId[17];
    char titlePath[] = RAWIMG_SAVE_DIRECTORY "/0000000000000000";
    FS_Archive archive = 0;
    IFile marker = {0};
    u64 written = 0;
    Result res;

    MiscellaneousMenu_FormatRawTitleId(titleId, titleIdLow, titleIdHigh);
    memcpy(titlePath + sizeof(titlePath) - sizeof(titleId), titleId,
           sizeof(titleId));

    res = FSUSER_OpenArchive(&archive, ARCHIVE_SDMC,
                             fsMakePath(PATH_EMPTY, ""));
    if(R_SUCCEEDED(res))
        res = MiscellaneousMenu_CreateDirectoryIfNeeded(archive, "/luma");
    if(R_SUCCEEDED(res))
        res = MiscellaneousMenu_CreateDirectoryIfNeeded(archive,
                                                         "/luma/roms");
    if(R_SUCCEEDED(res))
        res = MiscellaneousMenu_CreateDirectoryIfNeeded(
            archive, RAWIMG_SAVE_DIRECTORY
        );
    if(R_SUCCEEDED(res))
        res = MiscellaneousMenu_CreateDirectoryIfNeeded(archive, titlePath);
    if(R_SUCCEEDED(res))
        res = IFile_OpenFromArchive(
            &marker, archive, fsMakePath(PATH_ASCII, RAWIMG_SAVE_ACTIVE_PATH),
            FS_OPEN_CREATE | FS_OPEN_WRITE
        );
    if(R_SUCCEEDED(res))
        res = IFile_Write(&marker, &written, titleId, 16, 0);
    if(R_SUCCEEDED(res) && written != 16)
        res = (Result)-1;
    if(R_SUCCEEDED(res))
        res = IFile_SetSize(&marker, 16);

    if(marker.handle != 0)
        IFile_Close(&marker);
    if(archive != 0)
        FSUSER_CloseArchive(archive);
    return res;
}

bool MiscellaneousMenu_AutoPrepareRawImageBridge(void)
{
    RawImageMenuInfo info;
    RawProgramRecord rawProgram;
    u32 diagnostic[RAWIMG_DIAGNOSTIC_WORDS] = {0};
    IFile newHeldFiles[RAWIMG_FILE_POOL_CAPACITY] = {0};
    Result res = 0;

    rawImgAutoPrepareCaptured = 0;
    memset(rawImgAutoPrepareSnapshot, 0, sizeof(rawImgAutoPrepareSnapshot));
    MiscellaneousMenu_RecordRawImageAutoPrepare(1, 0xFFFFFFFF, 0, NULL);
    MiscellaneousMenu_ClearRawSaveActiveMarker();
    if(!MiscellaneousMenu_DetectRawImage(&info))
    {
        MiscellaneousMenu_RecordRawImageAutoPrepare(1, 0xFFFFFFFF,
                                                     (Result)-1, NULL);
        return false;
    }

    memset(&rawProgram, 0, sizeof(rawProgram));
    rawProgram.magic = RAW_PROGRAM_MAGIC;
    rawProgram.abiVersion = RAW_PROGRAM_ABI_VERSION;
    rawProgram.flags = RAW_PROGRAM_FLAG_ENABLED |
                       (info.isNcsd ? RAW_PROGRAM_FLAG_NCSD : 0);
    rawProgram.titleIdLow = info.titleIdLow;
    rawProgram.titleIdHigh = info.titleIdHigh;
    rawProgram.mediaType = MEDIATYPE_SD;
    rawProgram.partitionIndex = info.partitionIndex;
    rawProgram.sourceKind = info.isNcsd ? RAW_PROGRAM_SOURCE_BOOT_3DS :
                                         RAW_PROGRAM_SOURCE_BOOT_CXI;
    rawProgram.fileSizeLow = (u32)info.fileSize;
    rawProgram.fileSizeHigh = (u32)(info.fileSize >> 32);
    rawProgram.ncchOffsetLow = (u32)info.ncchOffset;
    rawProgram.ncchOffsetHigh = (u32)(info.ncchOffset >> 32);
    rawProgram.ncchSizeLow = (u32)info.ncchSize;
    rawProgram.ncchSizeHigh = (u32)(info.ncchSize >> 32);
    rawProgram.titleType = 0x40;
    rawProgram.titleVersion = 0;
    // Keep the official SD ProgramInfo discriminator.  Process9 identifies
    // the raw title by the exact InstalledTitleState TID, not a private media.
    rawProgram.contentDiscriminator = 0;
    res = MiscellaneousMenu_PrepareRawSaveDirectory(info.titleIdLow,
                                                    info.titleIdHigh);
    MiscellaneousMenu_RecordRawImageAutoPrepare(10, info.partitionIndex, res,
                                                 NULL);
    if(R_FAILED(res))
    {
        MiscellaneousMenu_ClearRawSaveActiveMarker();
        return false;
    }

    res = PxiTraceClient_GetRawImageDiagnostic(diagnostic);
    MiscellaneousMenu_RecordRawImageAutoPrepare(2, 0xFFFFFFFF, res, diagnostic);
    if(R_FAILED(res) || diagnostic[0] != RAWIMG_DIAGNOSTIC_MAGIC)
    {
        if(R_SUCCEEDED(res))
        {
            res = (Result)-1;
            MiscellaneousMenu_RecordRawImageAutoPrepare(2, 0xFFFFFFFF,
                                                         res, diagnostic);
        }
        MiscellaneousMenu_ClearRawSaveActiveMarker();
        return false;
    }

    // main.c calls this only once during boot.  The menu can call it again;
    // never close a held handle after Process9 may have moved its object into
    // an NCCH archive.
    if(rawImgHeldFiles[0].handle != 0)
    {
        rawImgAutoPrepareCaptured = RAWIMG_FILE_POOL_CAPACITY;
        res = rawImgHeldInfoValid &&
              MiscellaneousMenu_RawImageInfoMatches(&info, &rawImgHeldInfo) ?
              PxiTraceClient_SetRawProgram(&rawProgram) : (Result)-1;
        MiscellaneousMenu_RecordRawImageAutoPrepare(3, info.partitionIndex, res,
                                                     diagnostic);
        if(R_FAILED(res)) MiscellaneousMenu_ClearRawSaveActiveMarker();
        return R_SUCCEEDED(res);
    }

    MiscellaneousMenu_RecordRawImageAutoPrepare(4, 0xFFFFFFFF, 0,
                                                 diagnostic);
    res = PxiTraceClient_RawImageControl(RAWIMG_ACTION_CANCEL, 0, 0,
                                         diagnostic);
    for(u32 i = 0; R_SUCCEEDED(res) && i < RAWIMG_FILE_POOL_CAPACITY; i++)
    {
        MiscellaneousMenu_RecordRawImageAutoPrepare(5, i, res, diagnostic);
        res = PxiTraceClient_RawImageControl(
            RAWIMG_ACTION_ARM_CAPTURE, 0, 0, diagnostic
        );
        if(R_SUCCEEDED(res))
        {
            MiscellaneousMenu_RecordRawImageAutoPrepare(6, i, res, diagnostic);
            res = IFile_Open(
                &newHeldFiles[i], ARCHIVE_SDMC, fsMakePath(PATH_EMPTY, ""),
                fsMakePath(PATH_ASCII, info.path), FS_OPEN_READ
            );
        }
        if(R_SUCCEEDED(res))
        {
            MiscellaneousMenu_RecordRawImageAutoPrepare(7, i, res, diagnostic);
            res = PxiTraceClient_GetRawImageDiagnostic(diagnostic);
        }
        if(R_SUCCEEDED(res) &&
           (diagnostic[0] != RAWIMG_DIAGNOSTIC_MAGIC ||
            (diagnostic[RAWIMG_DIAG_FLAGS] & 1) != 0 ||
            diagnostic[RAWIMG_DIAG_OUTER] == 0))
            res = (Result)-1;
        MiscellaneousMenu_RecordRawImageAutoPrepare(
            rawImgAutoPrepareStage, i, res, diagnostic
        );
        if(R_SUCCEEDED(res))
            rawImgAutoPrepareCaptured++;
    }

    if(R_SUCCEEDED(res))
    {
        MiscellaneousMenu_RecordRawImageAutoPrepare(
            8, RAWIMG_FILE_POOL_CAPACITY, res, diagnostic
        );
        res = PxiTraceClient_RawImageControl(
            RAWIMG_ACTION_CONFIGURE, info.ncchOffset, info.ncchSize,
            diagnostic
        );
        MiscellaneousMenu_RecordRawImageAutoPrepare(
            8, RAWIMG_FILE_POOL_CAPACITY, res, diagnostic
        );
    }

    if(R_SUCCEEDED(res))
    {
        for(u32 i = 0; i < RAWIMG_FILE_POOL_CAPACITY; i++)
        {
            rawImgHeldFiles[i] = newHeldFiles[i];
            newHeldFiles[i].handle = 0;
        }
        rawImgHeldInfo = info;
        rawImgHeldInfoValid = true;
        res = PxiTraceClient_SetRawProgram(&rawProgram);
        MiscellaneousMenu_RecordRawImageAutoPrepare(
            9, RAWIMG_FILE_POOL_CAPACITY, res, diagnostic
        );
    }
    else
    {
        u32 failedStage = rawImgAutoPrepareStage;
        u32 failedIndex = rawImgAutoPrepareIndex;
        Result failedResult = res;
        u32 failedSnapshot[RAWIMG_DIAGNOSTIC_WORDS];
        memcpy(failedSnapshot, rawImgAutoPrepareSnapshot,
               sizeof(failedSnapshot));
        PxiTraceClient_RawImageControl(RAWIMG_ACTION_CANCEL, 0, 0,
                                       diagnostic);
        MiscellaneousMenu_RecordRawImageAutoPrepare(
            failedStage, failedIndex, failedResult, failedSnapshot
        );
    }

    for(u32 i = 0; i < RAWIMG_FILE_POOL_CAPACITY; i++)
        IFile_Close(&newHeldFiles[i]);
    if(R_FAILED(res)) MiscellaneousMenu_ClearRawSaveActiveMarker();
    return R_SUCCEEDED(res);
}

void MiscellaneousMenu_ArmRawImageTest(void)
{
    RawImageMenuInfo info;
    u32 diagnostic[RAWIMG_DIAGNOSTIC_WORDS] = {0};
    bool found = MiscellaneousMenu_DetectRawImage(&info);
    Result diagnosticRes = found ? PxiTraceClient_GetRawImageDiagnostic(diagnostic) : (Result)-1;
    bool hookReady = R_SUCCEEDED(diagnosticRes) && diagnostic[0] == RAWIMG_DIAGNOSTIC_MAGIC;
    Result prepareRes = (Result)-1;
    Result clearRes = (Result)-1;
    Result openArchiveRes = (Result)-1;
    Result openIconRes = (Result)-1;
    Result readIconRes = (Result)-1;
    FS_Archive rawArchive = 0;
    Handle rawIcon = 0;
    u32 iconBytesRead = 0;
    u32 iconSample[16] = {0};

    if(found && hookReady)
    {
        prepareRes = MiscellaneousMenu_AutoPrepareRawImageBridge() ? 0 : (Result)-1;
        if(R_SUCCEEDED(prepareRes))
            clearRes = PxiTraceClient_Clear();
        PxiTraceClient_GetRawImageDiagnostic(diagnostic);
    }

    bool bridgeReady = R_SUCCEEDED(prepareRes) && R_SUCCEEDED(clearRes);
    if(bridgeReady)
    {
        u32 rawProgramInfo[4] = {
            info.titleIdLow, info.titleIdHigh, 1, RAWIMG_MENU_TEST_TAG
        };
        FS_Path rawArchivePath = {
            PATH_BINARY, sizeof(rawProgramInfo), rawProgramInfo
        };

        openArchiveRes = FSUSER_OpenArchive(
            &rawArchive, 0x2345678A, rawArchivePath
        );
        if(R_SUCCEEDED(openArchiveRes))
        {
            openIconRes = FSUSER_OpenFile(
                &rawIcon, rawArchive, fsMakePath(PATH_ASCII, "/icon"),
                FS_OPEN_READ, 0
            );
            if(R_SUCCEEDED(openIconRes))
                readIconRes = FSFILE_Read(
                    rawIcon, &iconBytesRead, 0, iconSample,
                    sizeof(iconSample)
                );
        }
        if(rawIcon != 0)
            FSFILE_Close(rawIcon);
        if(rawArchive != 0)
            FSUSER_CloseArchive(rawArchive);
        PxiTraceClient_GetRawImageDiagnostic(diagnostic);
    }

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Raw installed-title source");
        if(!found)
        {
            Draw_DrawString(
                10, 30, COLOR_WHITE,
                "No executable NCCH found.\n\n"
                "Use one fixed path:\n"
                RAWIMG_MENU_PRIMARY_PATH "\n"
                RAWIMG_MENU_CXI_PATH "\n\n"
                "Copy the image, then reboot."
            );
        }
        else if(!hookReady)
        {
            Draw_DrawFormattedString(
                10, 30, COLOR_WHITE,
                "Image: %s\nTitle ID: %08lx%08lx\nContainer: %s\n\n"
                "The boot hook is not armed.\nReboot with this image in place.\n"
                "Diagnostic result: %08lx",
                info.path, info.titleIdHigh, info.titleIdLow, info.isNcsd ? "NCSD" : "CXI",
                (u32)diagnosticRes
            );
        }
        else if(!bridgeReady)
        {
            Draw_DrawFormattedString(
                10, 30, COLOR_WHITE,
                "Capture failed safely; redirect is disabled.\n\n"
                "prepare=%08lx clear=%08lx\n"
                "stage=%lu (%s) index=%lu result=%08lx captured=%lu\n"
                "flags=%08lx outer=%08lx",
                (u32)prepareRes, (u32)clearRes,
                rawImgAutoPrepareStage,
                MiscellaneousMenu_GetRawImageAutoPrepareStageName(rawImgAutoPrepareStage),
                rawImgAutoPrepareIndex, (u32)rawImgAutoPrepareResult,
                rawImgAutoPrepareCaptured,
                diagnostic[RAWIMG_DIAG_FLAGS], diagnostic[RAWIMG_DIAG_OUTER]
            );
        }
        else
        {
            Draw_DrawFormattedString(
                10, 30, COLOR_WHITE,
                "INSTALLED-STATE RAW SOURCE PROBE\nImage: %s\nROM Title ID: %08lx%08lx\n"
                "Container: %s  NCCH offset: %08llx\n"
                "ARM9 outer: %08lx\n\n"
                "OpenArchive=%08lx  Open /icon=%08lx\n"
                "Read /icon=%08lx bytes=%lu magic=%08lx\n"
                "flags=%08lx\n\n"
                "Press B, then dump the PXI trace.",
                info.path, info.titleIdHigh, info.titleIdLow, info.isNcsd ? "NCSD" : "CXI",
                info.ncchOffset, diagnostic[RAWIMG_DIAG_OUTER],
                (u32)openArchiveRes, (u32)openIconRes,
                (u32)readIconRes, iconBytesRead, iconSample[0],
                diagnostic[RAWIMG_DIAG_FLAGS]
            );
        }
        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

static const char *MiscellaneousMenu_GetPxiServiceName(u32 serviceId)
{
    static const char *const names[] = {
        "pxi:mc", "PxiFS0", "PxiFS1", "PxiFSB", "PxiFSR",
        "PxiPM", "pxi:dev", "pxi:am9", "pxi:ps9", "pxi:srv11",
    };
    return serviceId < sizeof(names) / sizeof(names[0]) ? names[serviceId] : "unknown";
}

Result MiscellaneousMenu_WritePxiTraceFile(u32 *outCount, u32 *outDropped)
{
    u32 count = 0;
    u32 total = 0;
    u32 dropped = 0;
    Result res = PxiTraceClient_Get(
        pxiTraceRecords, PXI_TRACE_RECORD_CAPACITY, &count, &total, &dropped
    );
    if(R_FAILED(res))
        return res;

    u32 rawImageDiagnostic[RAWIMG_DIAGNOSTIC_WORDS] = {0};
    Result rawImageDiagnosticRes =
        PxiTraceClient_GetRawImageDiagnostic(rawImageDiagnostic);

    FS_Archive archive = 0;
    res = FSUSER_OpenArchive(&archive, ARCHIVE_SDMC, fsMakePath(PATH_EMPTY, ""));
    if(R_SUCCEEDED(res))
        res = MiscellaneousMenu_CreateDirectoryIfNeeded(archive, "/luma");
    if(R_SUCCEEDED(res))
        res = MiscellaneousMenu_CreateDirectoryIfNeeded(archive, "/luma/logs");
    if(archive != 0)
        FSUSER_CloseArchive(archive);
    if(R_FAILED(res))
        return res;

    IFile file = {0};
    res = IFile_Open(
        &file, ARCHIVE_SDMC, fsMakePath(PATH_EMPTY, ""),
        fsMakePath(PATH_ASCII, "/luma/logs/virtual-title-am9.log"), FS_OPEN_CREATE | FS_OPEN_WRITE
    );
    if(R_FAILED(res))
        return res;

    // This writer is also called from the 0xD00-byte ErrDisp thread stack.
    // Keep the formatting scratch buffer out of that constrained stack.
    static char line[1024];
    int length = sprintf(
        line,
            "Luma3DS raw NCCH content provider VTE65 (format v%lu)\n"
            "home_am=virtual-title-injection-enabled media_identity=official-sd\n"
        "focus=private RawFactory correct-layout; content=ROM save=directory-redirection\n"
        "autoprep_stage=%lu name=%s index=%lu result=%08lx captured=%lu target=%u snapshot_magic=%08lx snapshot_flags=%08lx snapshot_outer=%08lx\n"
        "rawimg_diag_result=%08lx magic=%08lx flags=%08lx active_outer=%08lx last_result=%08lx ncch_size=%08lx installed_metadata_bypass=raw-content-size-check pool_capacity=%u\n"
        "records=%lu total=%lu dropped=%lu\n"
        "format: seq tick direction service command header words\n\n",
        (u32)PXI_TRACE_VERSION,
        rawImgAutoPrepareStage,
        MiscellaneousMenu_GetRawImageAutoPrepareStageName(rawImgAutoPrepareStage),
        rawImgAutoPrepareIndex, (u32)rawImgAutoPrepareResult,
        rawImgAutoPrepareCaptured, RAWIMG_FILE_POOL_CAPACITY,
        rawImgAutoPrepareSnapshot[0],
        rawImgAutoPrepareSnapshot[RAWIMG_DIAG_FLAGS],
        rawImgAutoPrepareSnapshot[RAWIMG_DIAG_OUTER],
        (u32)rawImageDiagnosticRes,
        rawImageDiagnostic[0], rawImageDiagnostic[RAWIMG_DIAG_FLAGS],
        rawImageDiagnostic[RAWIMG_DIAG_OUTER],
        rawImageDiagnostic[RAWIMG_DIAG_LAST_RESULT],
        rawImageDiagnostic[RAWIMG_DIAG_NCCH_SIZE],
        RAWIMG_FILE_POOL_CAPACITY, count, total, dropped
    );
    res = MiscellaneousMenu_WritePxiTraceLine(&file, line, (u32)length);

    for(u32 i = 0; R_SUCCEEDED(res) && i < count; i++)
    {
        const PxiTraceRecord *record = &pxiTraceRecords[i];
        u64 tick = ((u64)record->tickHigh << 32) | record->tickLow;
        u32 capturedWords = record->wordCount < PXI_TRACE_CAPTURE_WORDS ?
                            record->wordCount : PXI_TRACE_CAPTURE_WORDS;

        length = sprintf(
            line,
            "%04lu %016llx %s %-7s cmd=%04lx hdr=%08lx wc=%lu words=",
            record->sequence,
            tick,
            record->direction == PXI_TRACE_REQUEST ? "REQ" :
            record->direction == PXI_TRACE_REPLY ? "RSP" : "FINAL",
            MiscellaneousMenu_GetPxiServiceName(record->serviceId),
            record->commandId,
            record->header,
            record->wordCount
        );

        for(u32 j = 0; j < capturedWords; j++)
            length += sprintf(line + length, "%s%08lx", j == 0 ? "" : ",", record->words[j]);

        length += sprintf(line + length, "\n");
        res = MiscellaneousMenu_WritePxiTraceLine(&file, line, (u32)length);

        if(R_SUCCEEDED(res) && record->pxiBufferTablePa != 0)
        {
            length = sprintf(
                line, "     pxi_buffer id=%lu size=%08lx table_pa=%08lx table=",
                record->pxiBufferId, record->pxiBufferSize, record->pxiBufferTablePa
            );
            for(u32 j = 0; j < PXI_TRACE_TABLE_WORDS; j++)
                length += sprintf(line + length, "%s%08lx", j == 0 ? "" : ",",
                                  record->pxiTableWords[j]);
            length += sprintf(line + length, "\n     data_pa=%08lx data=",
                              record->pxiBufferDataPa);
            for(u32 j = 0; j < PXI_TRACE_BUFFER_WORDS; j++)
                length += sprintf(line + length, "%s%08lx", j == 0 ? "" : ",",
                                  record->pxiBufferWords[j]);
            length += sprintf(line + length, "\n");
            res = MiscellaneousMenu_WritePxiTraceLine(&file, line, (u32)length);
        }

        if(R_SUCCEEDED(res) && record->serviceId == 7 &&
           record->direction != PXI_TRACE_REQUEST && record->virtualFlags != 0)
        {
            length = sprintf(
                line,
                "     virtual_diag flags=%08lx io=%lu request_p1=%08lx request_p2=%08lx desired_count=%lu tail_off=%08lx tail_read=%lu tail=%08lx,%08lx front_read=%lu front=%08lx,%08lx\n",
                record->virtualFlags, record->virtualIoTransferred,
                record->virtualRequestParam1, record->virtualRequestParam2,
                record->virtualResponseCount, record->virtualTailOffset,
                record->virtualTailRead, record->virtualTailWords[0],
                record->virtualTailWords[1], record->virtualFrontRead,
                record->virtualFrontWords[0], record->virtualFrontWords[1]
            );
            res = MiscellaneousMenu_WritePxiTraceLine(&file, line, (u32)length);
        }
    }

    if(R_SUCCEEDED(res))
        res = IFile_SetSize(&file, file.pos);
    if(R_SUCCEEDED(res))
        res = IFile_Flush(&file);
    IFile_Close(&file);

    if(outCount != NULL)
        *outCount = count;
    if(outDropped != NULL)
        *outDropped = dropped;
    return res;
}

void MiscellaneousMenu_ClearPxiTrace(void)
{
    Result res = PxiTraceClient_Clear();

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");
        if(R_SUCCEEDED(res))
            Draw_DrawString(10, 30, COLOR_WHITE,
                            "AM trace cleared.\n\nReboot to capture HOME Menu's early title enumeration.");
        else
            Draw_DrawFormattedString(10, 30, COLOR_WHITE, "Operation failed (0x%08lx).", res);
        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}

void MiscellaneousMenu_DumpPxiTrace(void)
{
    u32 count = 0;
    u32 dropped = 0;
    Result res = MiscellaneousMenu_WritePxiTraceFile(&count, &dropped);

    Draw_Lock();
    Draw_ClearFramebuffer();
    Draw_FlushFramebuffer();
    Draw_Unlock();

    do
    {
        Draw_Lock();
        Draw_DrawString(10, 10, COLOR_TITLE, "Miscellaneous options menu");
        if(R_SUCCEEDED(res))
            Draw_DrawFormattedString(
                10, 30, COLOR_WHITE,
                "AM trace written to:\n/luma/logs/virtual-title-am9.log\n\n"
                "Records: %lu\nDropped: %lu",
                count, dropped
            );
        else
            Draw_DrawFormattedString(10, 30, COLOR_WHITE, "Operation failed (0x%08lx).", res);
        Draw_FlushFramebuffer();
        Draw_Unlock();
    }
    while(!(waitInput() & KEY_B) && !menuShouldExit);
}
