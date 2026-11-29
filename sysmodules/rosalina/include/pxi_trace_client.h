#pragma once

#include <3ds.h>
#include "pxi_trace.h"
#include "raw_program.h"

#define RAWIMG_DIAGNOSTIC_MAGIC 0x424F5352U
#define RAWIMG_DIAGNOSTIC_WORDS 5

#define RAWIMG_ACTION_STATUS          0
#define RAWIMG_ACTION_ARM_CAPTURE     1
#define RAWIMG_ACTION_CONFIGURE       2
#define RAWIMG_ACTION_STORE_SAVE      3
#define RAWIMG_ACTION_CANCEL          4

#define RAWIMG_DIAG_FLAGS             1
#define RAWIMG_DIAG_OUTER             2
#define RAWIMG_DIAG_LAST_RESULT       3
#define RAWIMG_DIAG_NCCH_SIZE         4

Result PxiTraceClient_Get(PxiTraceRecord *records, u32 maxRecords, u32 *count, u32 *total, u32 *dropped);
Result PxiTraceClient_Clear(void);
Result PxiTraceClient_RawImageControl(u32 action, u64 ncchOffset, u64 ncchSize,
                                      u32 titleIdLow, u32 titleIdHigh,
                                      u32 snapshot[RAWIMG_DIAGNOSTIC_WORDS]);
Result PxiTraceClient_GetRawImageDiagnostic(u32 snapshot[RAWIMG_DIAGNOSTIC_WORDS]);
Result PxiTraceClient_BeginRawPrograms(u32 *generation);
Result PxiTraceClient_AddRawProgram(RawProgramRecord *record, u32 *index);
Result PxiTraceClient_CommitRawPrograms(u32 *count, u32 *generation);
Result PxiTraceClient_GetRawProgram(u32 index, RawProgramRecord *record);
