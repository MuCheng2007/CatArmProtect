// SPDX-License-Identifier: GPL-3.0-only
// libc owns jmp_buf, PAC, the return value and the saved signal mask. These
// wrappers restore their caller's complete native context before tailcalling
// libc; a returns_twice C wrapper would leave a dead stack frame in jmp_buf.
.text
.macro SAVE_WRAPPER public,target,helper,normalize=0
.global \public
.protected \public
.type \public,%function
\public:
    bti c
    sub sp,sp,#64
    stp x29,x30,[sp]
    stp x0,x1,[sp,#16]
    stp x19,x20,[sp,#32]
    str x21,[sp,#48]
    add x1,sp,#64
    mov x2,x19
    bl \helper
    ldp x29,x30,[sp]
    ldp x0,x1,[sp,#16]
    ldp x19,x20,[sp,#32]
    ldr x21,[sp,#48]
    add sp,sp,#64
    .if \normalize
    // The language contract is longjmp(env,0) -> setjmp result 1. Normalize
    // before crossing a native-bridge import as well as on a native device.
    cmp w1,#0
    mov w2,#1
    csel w1,w1,w2,ne
    .endif
    b \target
.size \public,.-\public
.endm
SAVE_WRAPPER catprotect_setjmp,setjmp,catprotect_context_capture
SAVE_WRAPPER catprotect__setjmp,_setjmp,catprotect_context_capture
#ifdef __ANDROID__
SAVE_WRAPPER catprotect_sigsetjmp,sigsetjmp,catprotect_context_capture
#else
SAVE_WRAPPER catprotect_sigsetjmp,__sigsetjmp,catprotect_context_capture
#endif
SAVE_WRAPPER catprotect_longjmp,longjmp,catprotect_context_jump,1
SAVE_WRAPPER catprotect__longjmp,_longjmp,catprotect_context_jump,1
SAVE_WRAPPER catprotect_siglongjmp,siglongjmp,catprotect_context_jump,1
.section .note.GNU-stack,"",%progbits
