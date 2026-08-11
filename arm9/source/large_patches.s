@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@

@ Code originally from delebile and mid-kid

.section .large_patch.reboot, "aw", %progbits
.arm
.align 4

#define copy_launch_stub_stack_top      0x01FFB800
#define copy_launch_stub_stack_bottom   0x01FFA800
#define copy_launch_stub_addr           0x01FF9000

#define argv_addr       (copy_launch_stub_stack_bottom - 0x100)
#define fname_addr      (copy_launch_stub_stack_bottom - 0x200)
#define low_tid_addr    (copy_launch_stub_stack_bottom - 0x300)

#define firm_addr       0x20001000
#define firm_maxsize    0x07FFF000

.global rebootPatch
rebootPatch:
    @ Interesting registers and locations to keep in mind, set just before this code is ran:
    @ - r1: FIRM path in exefs.
    @ - r7 (or r8): pointer to file object
    @   - *r7: vtable
    @       - *(vtable + 0x28): fread function
    @   - *(r7 + 8): file handle

    sub r7, r0, #8
    mov r8, r1

    pxi_wait_recv:
        ldr r2, =0x44846
        ldr r0, =0x10008000
        readPxiLoop1:
            ldrh r1, [r0, #4]
            lsls r1, #0x17
            bmi readPxiLoop1
            ldr r0, [r0, #0xC]
        cmp r0, r2
        bne pxi_wait_recv

    @ Open file
    add r0, r7, #8
    adr r1, rebootPatchFileName
    mov r2, #1
    adr r6, rebootPatchFopenPtr
    ldr r6, [r6]
    orr r6, #1
    blx r6
    cmp r0, #0
    bne panic

    @ Read file
    mov r0, r7
    adr r1, bytes_read
    ldr r2, =firm_addr
    ldr r3, =firm_maxsize
    ldr r6, [r7]
    ldr r6, [r6, #0x28]
    blx r6

    @ Copy the low TID (in UTF-16) of the wanted firm
    ldr r0, =low_tid_addr
    add r1, r8, #0x1A
    mov r2, #0x10
    bl memcpy16

    @ Copy argv[0]
    ldr r0, =fname_addr
    adr r1, rebootPatchFileName
    mov r2, #82
    bl memcpy16

    ldr r0, =argv_addr
    ldr r1, =fname_addr
    ldr r2, =low_tid_addr
    stmia r0, {r1, r2}

    @ Set kernel state
    mov r0, #0
    mov r1, #0
    mov r2, #0
    mov r3, #0
    svc 0x7C

    goto_reboot:
        @ Jump to reboot code
        ldr r0, kernel_func_displ
        add r0, pc @ pc is two instructions ahead of the instruction being executed (12 = 2*4 + 4)
        svc 0x7B

    die:
        b die

    memcpy16:
        cmp r2, #0
        bxeq lr
        add r2, r0, r2
        copy_loop16:
            ldrh r3, [r1], #2
            strh r3, [r0], #2
            cmp r0, r2
            blo copy_loop16
        bx lr

    panic:
        mov r1, r0 @ unused register
        mov r0, #0
        svc 0x3C @ svcBreak(USERBREAK_PANIC)
        b die

kernel_func_displ:
    .word kernelcode_start - goto_reboot - 12

bytes_read:
    .word 0

.global rebootPatchFopenPtr
rebootPatchFopenPtr:
    .word 0

.pool

.global rebootPatchFileName
rebootPatchFileName:
    .skip 2*(80+1)

.balign 4
    kernelcode_start:

    msr cpsr_cxsf, #0xD3  @ disable interrupts and clear flags

    ldr sp, =copy_launch_stub_stack_top

    ldr r0, =copy_launch_stub_addr
    adr r1, copy_launch_stub
    mov r2, #(copy_launch_stub_end - copy_launch_stub)
    bl memcpy32

    @ Disable MPU
    ldr r0, =0x42078 @ alt vector select, enable itcm
    mcr p15, 0, r0, c1, c0, 0

    bl flushCaches

    ldr r0, =copy_launch_stub_addr
    bx r0

    copy_launch_stub:

    ldr r4, =firm_addr

    mov r5, #0
    load_section_loop:
        @ Such checks. Very ghetto. Wow.
        add r3, r4, #0x40
        add r3, r5,lsl #5
        add r3, r5,lsl #4
        ldmia r3, {r6-r8}
        cmp r8, #0
        movne r0, r7
        addne r1, r4, r6
        movne r2, r8
        blne memcpy32
        add r5, #1
        cmp r5, #4
        blo load_section_loop

    mov r0, #2 @ argc
    ldr r1, =argv_addr @ argv
    ldr r2, =0xBABE    @ magic word

    mov r5, #0x20000000
    ldr r6, [r4, #0x08]
    str r6, [r5, #-4]   @ store arm11 entrypoint

    ldr lr, [r4, #0x0c]
    bx lr

    memcpy32:
    add r2, r0, r2
    copy_loop32:
        ldr r3, [r1], #4
        str r3, [r0], #4
        cmp r0, r2
        blo copy_loop32
    bx lr

    .pool

    copy_launch_stub_end:

    flushCaches:

    @ Clean and flush data cache
    mov r1, #0 @ segment counter
    outer_loop:
        mov r0, #0 @ line counter

        inner_loop:
            orr r2, r1, r0 @ generate segment and line address
            mcr p15, 0, r2, c7, c14, 2 @ clean and flush the line
            add r0, #0x20 @ increment to next line
            cmp r0, #0x400
            bne inner_loop

        add r1, #0x40000000
        cmp r1, #0
        bne outer_loop

    @ Drain write buffer
    mcr p15, 0, r1, c7, c10, 4

    @ Flush instruction cache
    mcr p15, 0, r1, c7, c5, 0

    bx lr

.pool
.balign 4

_rebootPatchEnd:

.global rebootPatchSize
rebootPatchSize:
    .word _rebootPatchEnd - rebootPatch

@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@


@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@

@ Donorless installed-title source substitution.  The official media=1
@ InstalledTitleState and 0x3c content-archive backend remain intact.  For the
@ exact virtual title, the state uses a private RawFactory that returns an
@ immutable NCSD-offset IFile.  FAT32 keeps the selected ROM and
@ NCCH view within 32-bit offsets.

.syntax unified
.section .large_patch.rawimg_diag, "aw", %progbits
.arm
.balign 4

.global rawImgDiagPatch
rawImgDiagPatch:
    adr r12, rawImgCommandThumb + 1
    bx r12

.thumb
.thumb_func
rawImgCommandThumb:
    ldr r5, rawImgBackendAddress
    movs r6, #0
    ldr r0, [r4, #4]
    cmp r0, #1
    beq rawImgCommandArm
    cmp r0, #2
    beq rawImgCommandConfigure
    cmp r0, #4
    beq rawImgCommandCancel
    b rawImgCommandReply

rawImgCommandArm:
    ldr r0, [r5]
    cmp r0, #0
    bne rawImgCommandReply
    movs r0, #1
    str r0, [r5]
    b rawImgCommandReply

rawImgCommandConfigure:
    ldr r2, [r5]
    cmp r2, #1
    bls rawImgCommandFailed
    @ Preserve the captured official SD outer outside the RawFile vtable.
    @ backend+0x48 holds the reboot-pinned ROM outer object.
    str r2, [r5, #0x48]
    @ ARM9 preinitializes every immutable pointer and NCCH bound.  Configure
    @ joins the captured ROM IFile and publishes the RawFile atomically.
    movs r0, r5
    adds r0, #0x28
    str r0, [r5]
    b rawImgCommandReply

rawImgCommandFailed:
    @ r6 is initialized to zero at command entry and is otherwise untouched
    @ on every configure failure edge.
    subs r6, #1
    b rawImgCommandReply

rawImgCommandCancel:
    @ Cancel is used only before publication or on prepare failure.
    str r6, [r5]

rawImgCommandReply:
    str r6, [r4, #4]
    ldr r0, =0x00450040
    str r0, [r4]
    adr r3, rawImgCommandReturnArm
    bx r3

.arm
rawImgCommandReturnArm:
    add sp, sp, #0x17c
    pop {r4-r11, pc}

.balign 4
.global rawImgOpenCaptureHook
rawImgOpenCaptureHook:
    cmp r0, #0
    str r0, [sp, #12]
    beq 5f
    ldr r1, rawImgBackendAddress
    ldr r2, [r1]
    cmp r2, #1
    streq r0, [r1]
5:
    cmp r0, #0
    bx lr

.thumb
.balign 2
.global rawImgInstalledStatePostInitHook
.thumb_func
rawImgInstalledStatePostInitHook:
    @ This replaces the original `subs r5,r0,#0; bge success` immediately
    @ after InstalledTitleStateInitialize.  Installed titles keep the exact
    @ original result.  The uninstalled raw title is accepted only for the
    @ precise observed NotFound result, exact TID and a fully ready backend.
    cmp r0, #0
    bge rawImgInstalledStateInitSuccess
    ldr r1, =0xC8804478
    cmp r0, r1
    bne rawImgInstalledStateInitFailure
    ldr r3, rawImgBackendAddress
    ldr r2, [sp, #0x20]
    ldr r1, [r2, #0x0c]
    ldr r0, [r3, #0x2c]
    cmp r1, r0
    bne rawImgInstalledStateInitFailure
    ldr r1, [r2, #0x10]
    ldr r0, [r3, #0x30]
    cmp r1, r0
    bne rawImgInstalledStateInitFailure

    @ state+4 is passed to NcchFactoryOpenOrGet, which requires the complete
    @ 0x1c factory/cache/recursive-lock layout.  Install a private RawFactory
    @ with its own vtable; Process9's global factory vtable remains untouched.
    adr r1, rawImgRawFactory
    str r1, [r2, #4]
    @ state+0x20 is the unique raw sentinel; state+0x14 enables backend setup.
    movs r1, #1
    str r1, [r2, #0x14]
    str r1, [r2, #0x20]
    movs r0, #0

rawImgInstalledStateInitSuccess:
    movs r5, r0
    ldr r3, =0x0805ECB7
    bx r3

rawImgInstalledStateInitFailure:
    movs r5, r0
    bx lr

.balign 2
.global rawImgRawFactoryOpen
.thumb_func
rawImgRawFactoryOpen:
    @ Private RawFactory::Open.  Return the immutable RawFile view inside
    @ boot.3ds/boot.cxi; no global Process9 vtable is modified.
    ldr r0, rawImgBackendAddress
    ldr r2, [r0]
    cmp r2, #0
    beq rawImgRawFactoryOpenFailed
    adds r0, #0x28
    str r0, [r1]
    movs r0, #0
    bx lr

.global rawImgRawFactoryOpenFailed
rawImgRawFactoryOpenFailed:
    ldr r0, =0xC8804464
    bx lr

.global rawImgRawFactoryRelease
.thumb_func
rawImgRawFactoryRelease:
    @ RawFile is static and the ARM11-held ROM handle pins its real SD object
    @ until reboot.  Releasing this borrowed view is therefore a no-op.
    movs r0, #0
    bx lr

.thumb
.balign 4
.global rawImgRawFileReadContinue
.thumb_func
rawImgRawFileReadContinue:
    @ Both extended byte-Read variants reach this continuation with r6 holding
    @ their official outer-vtable slot (+0x38 or +0x3c).  Validate the logical
    @ NCCH range before translating it to the selected ROM offset.
    movs r4, r0
    cmp r3, #0
    bne rawImgRawFileReadBounds
    ldr r5, [sp, #24]
    adds r5, r2, r5
    bcs rawImgRawFileReadBounds
    ldr r0, [r4, #0x10]
    cmp r5, r0
    bhi rawImgRawFileReadBounds
    ldr r5, [r4, #0x0c]
    adds r2, r2, r5
    bcs rawImgRawFileReadBounds
    ldr r0, [r4, #0x20]
    ldr r5, [r0]
    ldr r5, [r5, r6]
    mov r12, r5
    pop {r4, r5, r6}
    add sp, #4
    bx r12

rawImgRawFileReadBounds:
    ldr r0, =0xD9004586
    pop {r4, r5, r6, pc}

.balign 2
.global rawImgRawFileGetSize
.thumb_func
rawImgRawFileGetSize:
    @ IFile vtable+0x10 is GetSize.  Report the logical NCCH view, never the
    @ size of the containing .3ds file.
    ldr r0, [r0, #0x10]
    movs r2, #0
    stmia r1!, {r0, r2}
    movs r0, #0
    bx lr

.balign 2
.global rawImgContentSizeCompareHook
.thumb_func
rawImgContentSizeCompareHook:
    @ Replaces `eors r1,r6; orrs r0,r1` in the installed-content size check.
    @ Preserve the official comparison for every normal title.  A raw state
    @ has no installed .app whose size can be compared with exheader
    @ saveDataSize, so force equality only for the exact sentinel-backed
    @ archive.  The following official `beq` consumes our final Z flag.
    eors r1, r6
    orrs r0, r1
    ldr r2, [r4, #0x24]
    ldr r2, [r2, #0x20]
    cmp r2, #1
    beq 6f                       @ Z=1 is the raw equality result
    cmp r0, #0
6:
    bx lr

.balign 2
.global rawImgInstalledDigestHook
.thumb_func
rawImgInstalledDigestHook:
    @ NcchArchiveBackend vtable+0x68/+0x6c call the same helper with mode 1/0.
    @ That helper opens installed-content source type 5, writes a 0x20-byte
    @ all-01/all-00 marker through IFile+0x0c, and commits it.  A raw NCCH is
    @ immutable and has no installed .cmd-side marker file, so this operation
    @ is a successful no-op only for our exact partially initialized state.
    @ All real installed titles call the untouched official helper.
    ldr r2, [r0, #0x24]
    ldr r2, [r2, #0x20]
    cmp r2, #1
    beq 7f
    ldr r3, =0x0806E84D
    bx r3                       @ tail-call official helper with original LR
7:
    movs r0, #0
    bx lr

.balign 4
.global rawImgRawFactory
.global rawImgRawFactoryVtable
.global rawImgRawFactoryVtablePtr
.global rawImgRawFactoryOpenPtr
.global rawImgRawFactoryReleasePtr
rawImgRawFactory:
rawImgRawFactoryVtablePtr:
    .word 0
    .word 0                     @ +0x04 no delegated source
    .word 0                     @ +0x08 unused
    .word 0                     @ +0x0c cached NCCH, initially empty
    .word 1                     @ +0x10 LightLock word (unlocked)
    .word 0xFFFFFFFF            @ +0x14 recursive-lock owner
    .word 0                     @ +0x18 recursive-lock depth
rawImgRawFactoryVtable:
    @ Static lifetime: never delete the object itself.  NcchFactoryOpenOrGet
    @ consumes only Open/Release plus the cache and lock fields above.
    .word 0x08028939
    .word 0x08028939
rawImgRawFactoryOpenPtr:
    .word 0
rawImgRawFactoryReleasePtr:
    .word 0

.balign 4
.global rawImgBackendAddress
rawImgBackendAddress:
    .word 0
.pool
.balign 4
    @ Replace the complete command-45 cave so no stale instructions or literal
    @ words from the original handler remain reachable after this simplification.
    .space 0x1A0 - (. - rawImgDiagPatch), 0
_rawImgDiagPatchEnd:

.global rawImgDiagPatchSize
rawImgDiagPatchSize:
    .word _rawImgDiagPatchEnd - rawImgDiagPatch

@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@

.section .large_patch.rawimg_backend, "aw", %progbits
.balign 4
.global rawImgBackendPatch
.global rawImgBackendTitleIdLow
.global rawImgBackendTitleIdHigh
.global rawImgBackendGetSizePtr
.global rawImgBackendRawFileVtablePtr
.global rawImgBackendRawFileObjectVtablePtr
.global rawImgBackendInnerReadPtr
.global rawImgBackendNcchOffset
.global rawImgBackendNcchSize
.global rawImgBackendExtendedReadPtr
.global rawImgBackendSpecialReadPtr
.global rawImgBackendReadContinuePtr
rawImgBackendPatch:
    .word 0                     @ +0x00 capture staging / ready RawFile
rawImgBackendRawFileVtablePtr:
    .word 0                     @ +0x04 RawFile vtable pointer
    .word 0x08028939            @ +0x08 RawFile vtable+4 no-op destructor
rawImgBackendInnerReadPtr:
    .word 0                     @ +0x0c RawFile vtable+8 compact Read

    @ RawFile vtable+0x10 is GetSize.  The installer fills this slot with the
    @ logical-NCCH implementation.  Branch over the pointer because this same
    @ compact region also hosts the raw-only installed-content hook.
    .thumb
    .balign 2
    .global rawImgInstalledContentCheckHook
.thumb_func
rawImgInstalledContentCheckHook:
    b rawImgInstalledContentCheckBody
    .space 2, 0
rawImgBackendGetSizePtr:
    .word 0                     @ +0x14 RawFile vtable+0x10 GetSize

rawImgInstalledContentCheckBody:
    @ NcchArchiveBackend's vtable+0xa0 validates a content selector against
    @ the installed-content database.  Raw has no installed content record.
    ldr r2, [r0, #0x24]         @ NcchArchiveBackend.state
    ldr r2, [r2, #0x20]         @ InstalledTitleState.provider/raw sentinel
    cmp r2, #1
    bne rawImgInstalledContentCheckFallback
    movs r0, #0
    pop {r2-r6, pc}             @ exact original epilogue on raw success
    .space 0x28 - (. - rawImgBackendPatch), 0

rawImgBackendRawFileObjectVtablePtr:
    .word 0                     @ +0x28 compact RawFile vtable pointer
rawImgBackendTitleIdLow:
    .word 0                     @ +0x2c exact virtual title ID low / spare word
rawImgBackendTitleIdHigh:
    .word 0                     @ +0x30 exact virtual title ID high / spare word
rawImgBackendNcchOffset:
    .word 0                     @ +0x34 NCCH base offset
rawImgBackendNcchSize:
    .word 0                     @ +0x38 NCCH size
rawImgBackendExtendedReadPtr:
    .word 0                     @ +0x3c RawFile vtable+0x38 extended Read

rawImgBackendSpecialReadPtr:
    .word 0                     @ +0x40 RawFile vtable+0x3c special Read
rawImgBackendReadContinuePtr:
    .word 0                     @ +0x44 Read continuation
rawImgBackendSelfPtr:
    .word 0                     @ +0x48 reboot-pinned captured ROM outer IFile

.thumb
.global rawImgBackendRead
.global rawImgBackendInnerRead
.thumb_func
rawImgBackendInnerRead:
    @ The compact +8 method does not read NCCH bytes.  BuildNcchOpenDescriptor
    @ expects the installed-content source descriptor here.  A raw CXI has one
    @ content: identity 1, count 1, selector 0 -> discriminator/offset 0.
    @ stack[0]=destination and stack[4]=requested size.  The current descriptor
    @ builder only consumes the Result and table, but preserve the complete ABI
    @ by reporting the requested byte count as the official source does.
    ldr r0, [sp]
    ldr r3, [sp, #4]
    movs r2, #1
    str r2, [r0]
    str r2, [r0, #4]
    movs r2, #0
    str r2, [r0, #0x20]
    str r3, [r1]
    movs r0, #0
    bx lr

.thumb_func
rawImgBackendRead:
    @ Extended Read ABI: stack[0]=buffer, stack[4]=buffer offset,
    @ stack[8]=size.  The primary continuation performs bounds translation and
    @ dispatches the matching official SD outer +0x38 method.
    movs r6, #0x38
    push {r4, r5, r6, lr}
    ldr r5, [r0, #0x1c]
    bx r5

rawImgInstalledContentCheckFallback:
    lsrs r1, r5, #16            @ flags equivalent to r5 <= 0x0000ffff
    cmp r1, #0
    bx lr                       @ resume at original Thumb `bls`

    @ The installer validates and replaces the entire 0x80-byte zero cave.
    @ Keep the payload exactly cave-sized so a shorter implementation cannot
    @ silently disable all raw-image hooks at boot.
    .space 0x80 - (. - rawImgBackendPatch), 0
_rawImgBackendPatchEnd:

.global rawImgBackendPatchSize
rawImgBackendPatchSize:
    .word _rawImgBackendPatchEnd - rawImgBackendPatch
