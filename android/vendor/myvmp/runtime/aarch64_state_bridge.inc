// Integer projection of StateRepresentation. Canonical frame remains the ABI
// gateway; encoded source/destination layouts are materialized on every profile
// transition. Full integer copy is conservative with respect to live masks.
myvmp_state_bridge:
    sub sp,sp,#832
    str x0,[sp,#544]
    str x1,[sp,#552]
    str x2,[sp,#560]
    str x3,[sp,#568]
    str x4,[sp,#576]
    str x5,[sp,#584]
    str x6,[sp,#592]
    str x7,[sp,#600]
    str x8,[sp,#608]
    str x9,[sp,#616]
    str x10,[sp,#624]
    str x11,[sp,#632]
    str x12,[sp,#640]
    str x13,[sp,#648]
    str x14,[sp,#656]
    str x15,[sp,#664]
    str x16,[sp,#672]
    str x17,[sp,#680]
    str x30,[sp,#688]
    mov w5,w0
    adr x2,myvmp_bytecode
    ldr w3,[x2,#12]
    add x2,x2,#32
    add x2,x2,x3,lsl #3
    add x2,x2,#520 // two masks and two translation tables
    mov x3,#320
    madd x4,x5,x3,x2
    ldr w5,[x7,#28]
    madd x2,x5,x3,x2
    str x2,[sp,#704]
    str x4,[sp,#712]
    add x0,sp,#832
    mov x1,sp
    bl myvmp_state_encode
    mov x0,sp
    add x1,sp,#272
    ldr x2,[sp,#704]
    ldr x3,[sp,#712]
    bl myvmp_state_transform
    add x0,sp,#832
    add x1,sp,#272
    ldr x2,[sp,#712]
    bl myvmp_state_decode
    adr x2,myvmp_bytecode
    ldr w3,[x2,#12]
    add x2,x2,#32
    add x2,x2,x3,lsl #3
    add x2,x2,#1160 // masks/maps + two descriptors
    ldr x2,[x2]
    cbz x2,9f
    mov x3,#1
    ldaddal x3,x4,[x2]
9:  ldr x0,[sp,#544]
    ldr x1,[sp,#552]
    ldr x2,[sp,#560]
    ldr x3,[sp,#568]
    ldr x4,[sp,#576]
    ldr x5,[sp,#584]
    ldr x6,[sp,#592]
    ldr x7,[sp,#600]
    ldr x8,[sp,#608]
    ldr x9,[sp,#616]
    ldr x10,[sp,#624]
    ldr x11,[sp,#632]
    ldr x12,[sp,#640]
    ldr x13,[sp,#648]
    ldr x14,[sp,#656]
    ldr x15,[sp,#664]
    ldr x16,[sp,#672]
    ldr x17,[sp,#680]
    ldr x30,[sp,#688]
    add sp,sp,#832
    ret

// x0 canonical frame, x1 encoded 272-byte integer state, x2 descriptor.
myvmp_state_encode:
    mov x3,#0
1:  ldrb w4,[x2,x3]
    ldr x5,[x0,x3,lsl #3]
    add x10,x2,#40
    ldr x10,[x10,x3,lsl #3]
    cmp w3,#31
    b.ne 2f
    ldr x10,[x2,#304]
2:  eor x5,x5,x10
    str x5,[x1,x4,lsl #3]
    add x3,x3,#1
    cmp x3,#33
    b.lo 1b
    ldr x5,[x0,#264]
    mov x3,#0
    mov x13,#0
    ldrb w10,[x2,#316]
3:  mov w11,#0x1f1e
    movk w11,#0x1c1d,lsl #16 // Z,N,C,V -> hardware bits 30,31,29,28
    lsl w12,w3,#3
    lsr w11,w11,w12
    and w11,w11,#255
    lsr x11,x5,x11
    lsr w12,w10,w3
    eor w11,w11,w12
    and w11,w11,#1
    add x12,x2,#312
    ldrb w12,[x12,x3]
    lsl w11,w11,w12
    orr w13,w13,w11
    add x3,x3,#1
    cmp x3,#4
    b.lo 3b
    str x13,[x1,#264]
    ret

myvmp_state_decode:
    mov x3,#0
1:  ldrb w4,[x2,x3]
    ldr x5,[x1,x4,lsl #3]
    add x10,x2,#40
    ldr x10,[x10,x3,lsl #3]
    cmp w3,#31
    b.ne 2f
    ldr x10,[x2,#304]
2:  eor x5,x5,x10
    str x5,[x0,x3,lsl #3]
    add x3,x3,#1
    cmp x3,#33
    b.lo 1b
    ldr x5,[x1,#264]
    mov x3,#0
    mov x13,#0
    ldrb w10,[x2,#316]
3:  add x12,x2,#312
    ldrb w12,[x12,x3]
    lsr x11,x5,x12
    lsr w12,w10,w3
    eor w11,w11,w12
    and w11,w11,#1
    mov w12,#0x1f1e
    movk w12,#0x1c1d,lsl #16
    lsl w4,w3,#3
    lsr w12,w12,w4
    and w12,w12,#255
    lsl w11,w11,w12
    orr w13,w13,w11
    add x3,x3,#1
    cmp x3,#4
    b.lo 3b
    str x13,[x0,#264]
    ret

// x0 source encoded, x1 destination encoded, x2 source descriptor, x3 destination descriptor.
// Read source slots before writing distinct destination slots; no canonical staging.
myvmp_state_transform:
    mov x4,#0
1:  ldrb w5,[x2,x4]
    ldrb w6,[x3,x4]
    ldr x10,[x0,x5,lsl #3]
    add x13,x2,#40
    add x14,x3,#40
    ldr x11,[x13,x4,lsl #3]
    ldr x12,[x14,x4,lsl #3]
    cmp x4,#31
    b.ne 2f
    ldr x11,[x2,#304]
    ldr x12,[x3,#304]
2:  eor x10,x10,x11
    eor x10,x10,x12
    str x10,[x1,x6,lsl #3]
    add x4,x4,#1
    cmp x4,#33
    b.lo 1b
    ldr x10,[x0,#264]
    ldrb w11,[x2,#316]
    ldrb w12,[x3,#316]
    eor w11,w11,w12
    mov x4,#0
    mov x13,#0
    add x14,x2,#312
    add x15,x3,#312
3:  ldrb w5,[x14,x4]
    ldrb w6,[x15,x4]
    lsr x5,x10,x5
    lsr w12,w11,w4
    eor w5,w5,w12
    and w5,w5,#1
    lsl w5,w5,w6
    orr w13,w13,w5
    add x4,x4,#1
    cmp x4,#4
    b.lo 3b
    str x13,[x1,#264]
    ret
