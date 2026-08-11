@ Redirect the standard SDK data: mount to an ordinary per-title SD directory.

.section .data.savedirRedirPatch, "aw", %progbits
.align 4

.global savedirRedirPatch
savedirRedirPatch:
    @ Entry trampoline for fsTryOpenFile.
    b       savedirOpenFile
.global savedirRedirPatchSubstitutedFile
savedirRedirPatchSubstitutedFile:
    .word   0xdead1000
.global savedirRedirPatchHookFile
savedirRedirPatchHookFile:
    .word   0xdead1001

.global savedirRedirPatchDirectory
savedirRedirPatchDirectory:
    @ Entry trampoline for fsTryOpenDirectory.
    b       savedirOpenDirectory
.global savedirRedirPatchSubstitutedDirectory
savedirRedirPatchSubstitutedDirectory:
    .word   0xdead1002
.global savedirRedirPatchHookDirectory
savedirRedirPatchHookDirectory:
    .word   0xdead1003

savedirOpenFile:
    adr     r12, savedirRedirPatchSubstitutedFile
    b       savedirRedirectPath

savedirOpenDirectory:
    adr     r12, savedirRedirPatchSubstitutedDirectory

savedirRedirectPath:
    @ r12 is deliberately saved in place of the caller's scratch r12.  It is
    @ the trampoline that executes the substituted instruction and branches
    @ back to the original function at +4.
    stmfd   sp!, {r0-r12, lr}

    @ Only rewrite UTF-16 paths beginning with "data:".
    ldr     r0, [sp, #4]
    adr     r1, savedirDataMount
    mov     r2, #5
savedirCompareMount:
    ldrh    r3, [r0], #2
    ldrb    r4, [r1], #1
    cmp     r3, r4
    bne     savedirCallOriginal
    subs    r2, r2, #1
    bne     savedirCompareMount

    @ The SDK paths used here are bounded to 0x200 bytes.  A 0x400-byte
    @ UTF-16 scratch path leaves room for the per-title prefix as well.
    sub     sp, sp, #0x400
    mov     r0, sp
    add     r3, sp, #0x3fc
    adr     r1, savedirRedirPatchCustomPath

    @ Convert the fixed ASCII prefix to UTF-16, excluding its terminator.
savedirCopyPrefix:
    ldrb    r2, [r1], #1
    cmp     r2, #0
    beq     savedirAppendSuffix
    cmp     r0, r3
    bhs     savedirPathTooLong
    strh    r2, [r0], #2
    b       savedirCopyPrefix

savedirAppendSuffix:
    @ Recover the original UTF-16 path and advance past its mount colon.
    ldr     r1, [sp, #0x404]
savedirFindColon:
    ldrh    r2, [r1], #2
    cmp     r2, #0x3a
    bne     savedirFindColon

    @ Keep a single separator between the title directory and a relative
    @ suffix.  An existing leading slash is copied by the loop below.
    ldrh    r2, [r1]
    cmp     r2, #0
    beq     savedirTerminatePath
    cmp     r2, #0x2f
    beq     savedirCopySuffix
    cmp     r0, r3
    bhs     savedirPathTooLong
    mov     r2, #0x2f
    strh    r2, [r0], #2

savedirCopySuffix:
    cmp     r0, r3
    bhs     savedirPathTooLong
    ldrh    r2, [r1], #2
    strh    r2, [r0], #2
    cmp     r2, #0
    bne     savedirCopySuffix
    b       savedirInvokeOriginal

savedirTerminatePath:
    mov     r2, #0
    strh    r2, [r0]

savedirInvokeOriginal:
    @ Invoke the complete original SDK function with only r1 replaced.
    ldr     r0, [sp, #0x400]
    mov     r1, sp
    ldr     r2, [sp, #0x408]
    ldr     r3, [sp, #0x40c]
    ldr     r12, [sp, #0x430]
    blx     r12

    @ Preserve the original function's result while restoring caller state.
    str     r0, [sp, #0x400]
    add     sp, sp, #0x400
    ldmfd   sp!, {r0-r12, lr}
    bx      lr

savedirPathTooLong:
    add     sp, sp, #0x400

savedirCallOriginal:
    @ No matching path (or no safe scratch capacity): execute the untouched
    @ function through its substituted-instruction trampoline.
    ldmfd   sp!, {r0-r12, lr}
    bx      r12

.pool
.balign 4

savedirDataMount:
    .ascii  "data:"

.global savedirRedirPatchCustomPath
savedirRedirPatchCustomPath:
    .ascii  "data:/luma/roms/saves/"
.global savedirRedirPatchTitleId
savedirRedirPatchTitleId:
    .ascii  "0000000000000000\0"

.balign 4
_savedirRedirPatchEnd:

.global savedirRedirPatchSize
savedirRedirPatchSize:
    .word _savedirRedirPatchEnd - savedirRedirPatch
