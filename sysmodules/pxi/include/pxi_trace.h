#pragma once

#include <3ds/types.h>

#define PXI_TRACE_VERSION           13
#define PXI_TRACE_RECORD_CAPACITY   512
#define PXI_TRACE_CAPTURE_WORDS     12
#define PXI_TRACE_TABLE_WORDS       8
#define PXI_TRACE_BUFFER_WORDS      32

#define PXI_TRACE_CMD_GET           0x100
#define PXI_TRACE_CMD_CLEAR         0x101
#define PXI_TRACE_CMD_RAWIMG_DIAG   0x102

typedef enum PxiTraceDirection
{
    PXI_TRACE_REQUEST = 0,
    PXI_TRACE_REPLY = 1,
    PXI_TRACE_FINAL_REPLY = 2,
} PxiTraceDirection;

typedef struct PxiTraceRecord
{
    u32 sequence;
    u32 tickLow;
    u32 tickHigh;
    u32 direction;
    u32 serviceId;
    u32 commandId;
    u32 header;
    u32 wordCount;
    u32 words[PXI_TRACE_CAPTURE_WORDS];
    u32 pxiBufferId;
    u32 pxiBufferSize;
    u32 pxiBufferTablePa;
    u32 pxiTableWords[PXI_TRACE_TABLE_WORDS];
    u32 pxiBufferDataPa;
    u32 pxiBufferWords[PXI_TRACE_BUFFER_WORDS];
    u32 virtualFlags;
    u32 virtualIoTransferred;
    u32 virtualRequestParam1;
    u32 virtualRequestParam2;
    u32 virtualResponseCount;
    u32 virtualTailOffset;
    u32 virtualTailRead;
    u32 virtualTailWords[2];
    u32 virtualFrontRead;
    u32 virtualFrontWords[2];
} PxiTraceRecord;
