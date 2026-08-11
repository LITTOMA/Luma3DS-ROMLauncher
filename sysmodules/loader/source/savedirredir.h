#pragma once

#include <3ds/types.h>

extern const u8 savedirRedirPatch[];
extern const u8 savedirRedirPatchDirectory[];
extern const u32 savedirRedirPatchSize;

extern u32 savedirRedirPatchSubstitutedFile;
extern u32 savedirRedirPatchHookFile;
extern u32 savedirRedirPatchSubstitutedDirectory;
extern u32 savedirRedirPatchHookDirectory;
extern char savedirRedirPatchCustomPath[];
extern char savedirRedirPatchTitleId[];
