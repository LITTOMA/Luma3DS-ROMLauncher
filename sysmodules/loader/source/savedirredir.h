#pragma once

#include <3ds/types.h>

extern const u8 savedirRedirPatch[];
extern const u8 savedirRedirPatchDirectory[];
extern const u8 savedirRedirPatchCreateFile[];
extern const u8 savedirRedirPatchDeleteFile[];
extern const u8 savedirRedirPatchCreateDirectory[];
extern const u8 savedirRedirPatchDeleteDirectory[];
extern const u32 savedirRedirPatchSize;

extern u32 savedirRedirPatchSubstitutedFile;
extern u32 savedirRedirPatchHookFile;
extern u32 savedirRedirPatchSubstitutedDirectory;
extern u32 savedirRedirPatchHookDirectory;
extern u32 savedirRedirPatchSubstitutedCreateFile;
extern u32 savedirRedirPatchHookCreateFile;
extern u32 savedirRedirPatchSubstitutedDeleteFile;
extern u32 savedirRedirPatchHookDeleteFile;
extern u32 savedirRedirPatchSubstitutedCreateDirectory;
extern u32 savedirRedirPatchHookCreateDirectory;
extern u32 savedirRedirPatchSubstitutedDeleteDirectory;
extern u32 savedirRedirPatchHookDeleteDirectory;
extern char savedirRedirPatchCustomPath[];
extern char savedirRedirPatchTitleId[];
extern char savedirRedirPatchRomId[];
