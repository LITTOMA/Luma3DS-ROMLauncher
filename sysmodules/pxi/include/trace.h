#pragma once

#include <3ds.h>
#include "pxi_trace.h"

void PxiTrace_Init(void);
void PxiTrace_Clear(void);
bool PxiTrace_RecordRequest(u32 serviceId, const u32 *buffer,
                            u32 pxiBufferTables[4], u32 pxiBufferSizes[4]);
void PxiTrace_RecordReply(u32 serviceId, const u32 *buffer,
                          const u32 pxiBufferTables[4], const u32 pxiBufferSizes[4]);
void PxiTrace_RecordFinalReply(u32 serviceId, const u32 *buffer,
                               const u32 pxiBufferTables[4], const u32 pxiBufferSizes[4]);
bool PxiTrace_HandleVirtualTitleInfo(u32 serviceId, u32 *buffer,
                                     const u32 pxiBufferTables[4],
                                     const u32 pxiBufferSizes[4]);
u32 PxiTrace_AugmentVirtualTitleReply(u32 serviceId, u32 requestCommandId,
                                      u32 requestParam1, u32 requestParam2,
                                      u32 requestParam3,
                                      u32 *reply, const u32 pxiBufferTables[4],
                                      const u32 pxiBufferSizes[4]);
bool PxiTrace_HandleLocalCommand(u32 *cmdbuf);
