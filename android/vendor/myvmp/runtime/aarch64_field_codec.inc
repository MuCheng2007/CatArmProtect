// Generated codec. Inputs x11=window,w12=count,w13=seed,w6=encode(1)/decode(0).
// Clobbers x0..x6,x10..x17,NZCV; preserves x7..x9,x18..x29 and SP.
myvmp_field_codec:
mov w14,w13
orr x13,x13,x13,lsl #32
mov x15,#0
1: cbz x12,19f
tbz w14,#0,2f
neg x16,x12
and x16,x16,x12
mov x17,#8
cmp x16,#8
csel x16,x16,x17,ls
sub x0,x12,x16
b 5f
2: mov x16,#8
cmp x12,#8
b.hs 4f
mov x16,#4
cmp x12,#4
b.hs 4f
mov x16,#2
cmp x12,#2
b.hs 4f
mov x16,#1
4: mov x0,x15
5: add x0,x11,x0
lsl x4,x16,#3
mov x3,#-1
mov x17,#64
sub x17,x17,x4
lsr x3,x3,x17
cmp x16,#8
b.eq 6f
cmp x16,#4
b.eq 7f
cmp x16,#2
b.eq 8f
ldrb w1,[x0]
b 9f
6: ldr x1,[x0]
b 9f
7: ldr w1,[x0]
b 9f
8: ldrh w1,[x0]
9: cbnz w6,10f
tbz w14,#1,10f
rev x1,x1
lsr x1,x1,x17
10: sub x5,x4,#1
and x5,x5,x13
cbz w6,11f
eor x1,x1,x13
and x1,x1,x3
ror x17,x13,#47
add x1,x1,x17
and x1,x1,x3
lsl x2,x1,x5
sub x17,x4,x5
lsr x1,x1,x17
orr x1,x1,x2
and x1,x1,x3
mov x2,x1
b 12f
11: mov x2,x1
lsr x10,x1,x5
sub x17,x4,x5
lsl x1,x1,x17
orr x1,x1,x10
and x1,x1,x3
ror x17,x13,#47
sub x1,x1,x17
and x1,x1,x3
eor x1,x1,x13
and x1,x1,x3
12:
eor x2,x2,x13
and x2,x2,x3
bic x13,x13,x3
orr x13,x13,x2
ror x13,x13,#57
mov x17,#60675
movk x17,#53650,lsl #16
movk x17,#18994,lsl #32
movk x17,#53685,lsl #48
eor x13,x13,x17
cbz w6,13f
tbz w14,#1,13f
rev x1,x1
mov x17,#64
sub x17,x17,x4
lsr x1,x1,x17
13: cmp x16,#8
b.eq 14f
cmp x16,#4
b.eq 15f
cmp x16,#2
b.eq 16f
strb w1,[x0]
b 17f
14: str x1,[x0]
b 17f
15: str w1,[x0]
b 17f
16: strh w1,[x0]
17: add x15,x15,x16
sub x12,x12,x16
b 1b
19: ret
