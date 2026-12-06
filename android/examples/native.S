.arch armv8-a
.text
.p2align 2
.global cp_mix
.protected cp_mix
.type cp_mix,%function
cp_mix:
    mov x2, #6
    mov x3, #17
1:  mul x0, x0, x3
    eor x0, x0, x1
    add x1, x1, #3
    subs x2, x2, #1
    b.ne 1b
    ret
.size cp_mix,.-cp_mix

.global cp_flags
.type cp_flags,%function
cp_flags:
    adds w2, w0, w1
    cset w3, cs
    cset w4, vs
    cset w5, eq
    orr w0, w3, w4, lsl #1
    orr w0, w0, w5, lsl #2
    ret
.size cp_flags,.-cp_flags

.global cp_memory
.type cp_memory,%function
cp_memory:
    mov x2, #0
    mov w4, #0x55
    cbz x1, 2f
1:  ldr w3, [x0]
    eor w3, w3, w4
    str w3, [x0], #4
    add x2, x2, x3
    subs x1, x1, #1
    b.ne 1b
2:  mov x0, x2
    ret
.size cp_memory,.-cp_memory

.global cp_pair
.type cp_pair,%function
cp_pair:
    add x0, x0, #7
    mov x2, #0x55
    eor x1, x1, x2
    ret
.size cp_pair,.-cp_pair

.global Java_org_catprotect_demo_MainActivity_nativeCheck
.type Java_org_catprotect_demo_MainActivity_nativeCheck,%function
Java_org_catprotect_demo_MainActivity_nativeCheck:
    sxtw x0, w2
    sxtw x1, w3
    b cp_mix
.size Java_org_catprotect_demo_MainActivity_nativeCheck,.-Java_org_catprotect_demo_MainActivity_nativeCheck

// Explicit refusal fixtures; these must never be silently accepted as NOPs.
.global cp_width
.protected cp_width
.type cp_width,%function
cp_width:
    cmp x1,x1
    cbnz w0,1f
    add x0,x0,#5
1:  csel w0,w0,w1,eq
    ret
.size cp_width,.-cp_width

.global Java_org_catprotect_demo_MainActivity_nativeWidth
.type Java_org_catprotect_demo_MainActivity_nativeWidth,%function
Java_org_catprotect_demo_MainActivity_nativeWidth:
    mov x0,x2
    mov x1,x3
    b cp_width
.size Java_org_catprotect_demo_MainActivity_nativeWidth,.-Java_org_catprotect_demo_MainActivity_nativeWidth

.global cp_unsupported
.type cp_unsupported,%function
cp_unsupported:
    mrs x0, tpidr_el0
    ret
.size cp_unsupported,.-cp_unsupported
.global cp_calls
.type cp_calls,%function
cp_calls:
    stp x29,x30,[sp,#-16]!
    bl cp_mix
    ldp x29,x30,[sp],#16
    ret
.size cp_calls,.-cp_calls
.section .note.GNU-stack,"",%progbits
