.arm
.balign 4

.section .text.svcCustomBackdoorPxi, "ax", %progbits
.global svcCustomBackdoorPxi
.type svcCustomBackdoorPxi, %function
svcCustomBackdoorPxi:
    svc 0x80
    bx lr

.section .text.svcFlushEntireDataCachePxi, "ax", %progbits
.global svcFlushEntireDataCachePxi
.type svcFlushEntireDataCachePxi, %function
svcFlushEntireDataCachePxi:
    svc 0x92
    bx lr
