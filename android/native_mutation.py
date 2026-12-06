"""Independent decoder/encoder admission for the bounded native mutation recipes."""
import struct

def signed(x,bits):return x-(1<<bits) if x&(1<<(bits-1)) else x

def reference(data,source,destination,seed,fixed=False):
    if not data or len(data)%4 or len(data)>65536 or source%4 or destination%4 or (fixed and source!=destination):raise ValueError('mutation geometry')
    words=[];rows=[];fixes=[];mapping={};rewrites=relocations=0
    for offset,(w,) in enumerate(struct.iter_unpack('<I',data)):
        offset*=4;pc=source+offset;at=len(words)*4;mapping[pc]=at
        rd=w&31;rn=w>>5&31;rm=w>>16&31;wide=w>>31;kind='copy'
        normal=lambda r:r<29 and r!=18
        if w&0x7fe0ffe0==0x2a0003e0 and normal(rd) and normal(rm):kind='move-add';words.append((0x91000000 if wide else 0x11000000)|(rm<<5)|rd)
        elif w&0x7f800000==0x52800000 and w>>21&3==0 and normal(rd):
            imm=w>>5&65535;bits=imm.bit_length()
            if bits and imm==(1<<bits)-1:kind='movz-orr';words.append((0xb24003e0 if wide else 0x320003e0)|((bits-1)<<10)|rd)
            else:words.append(w)
        elif w&0x7fe0fc00==0x0b000000 and all(normal(r) for r in (rd,rn,rm)):kind='add-extended';words.append(w|0x200000|((3 if wide else 2)<<13))
        elif not fixed and w&0x3fc00000==0x11000000 and normal(rd) and normal(rn) and (w>>10&4095)>=2:
            kind='split-immediate';imm=w>>10&4095;first=1+((seed^(offset*0x9e3779b9)&0xffffffff)%(imm-1));base=(0x91000000 if wide else 0x11000000)|(w&0x40000000)
            words.extend((base|(first<<10)|(rn<<5)|rd,base|((imm-first)<<10)|(rd<<5)|rd))
        elif not fixed and w&0x7c000000==0x14000000:kind='branch';words.append(w);fixes.append(('branch',at,pc+signed(w&0x3ffffff,26)*4))
        elif not fixed and (w&0xff000010==0x54000000 or w&0x7e000000 in (0x34000000,0x36000000)):
            kind='conditional';cond=w&0xff000010==0x54000000;test=w&0x7e000000==0x36000000;bits=14 if test else 19
            if cond and w&15>=14:raise ValueError('AL/NV conditional mutation unsupported')
            target=pc+signed(w>>5&((1<<bits)-1),bits)*4
            words.extend((((w&~(((1<<bits)-1)<<5))|(2<<5))^(1 if cond else 0x1000000),0x14000000));fixes.append(('branch',at+4,target))
        elif not fixed and w&0x9f000000 in (0x10000000,0x90000000):
            page=w&0x9f000000==0x90000000;kind='page' if page else 'address'
            delta=signed((w>>29&3)|((w>>5&0x7ffff)<<2),21);target=((pc&~4095)+(delta<<12)) if page else pc+delta
            if rd>=29 or rd==18:raise ValueError('address register outside tested roles')
            words.append(0x90000000|rd);fixes.append(('page',at,target))
            if not page:words.append(0x91000000|((target&4095)<<10)|(rd<<5)|rd)
        elif not fixed and w&0xff000000 in (0x58000000,0x18000000):
            kind='literal';target=pc+signed(w>>5&0x7ffff,19)*4;size=8 if w&0x40000000 else 4
            if not normal(rd) or target%size or source<=target<source+len(data):raise ValueError('literal operands/erased source')
            words.extend((0x90000000|rd,(0xf9400000 if size==8 else 0xb9400000)|((target&4095)//size<<10)|(rd<<5)|rd));fixes.append(('page',at,target))
        else:
            if not fixed and w&0x3b000000==0x18000000:raise ValueError("unsupported native literal relocation")
            words.append(w)
        rows.append(dict(source=offset,output=at,kind=kind,words=(len(words)*4-at)//4))
        rewrites+=kind in ('move-add','movz-orr','add-extended','split-immediate');relocations+=kind in ('branch','conditional','page','address','literal')
    mapping[source+len(data)]=len(words)*4
    if not fixed:fixes.append(('continuation',len(words)*4,source+len(data)));words.append(0x14000000)
    for kind,at,target in fixes:
        if kind=='branch' and target in mapping:target=destination+mapping[target]
        if not 0<=target<(1<<64):raise ValueError('relocation address overflow')
        pc=destination+at
        if kind in ('branch','continuation'):
            delta=target-pc
            if delta%4 or not -(1<<27)<=delta<(1<<27):raise ValueError('native branch distance')
            words[at//4]=(words[at//4]&0xfc000000)|((delta//4)&0x3ffffff)
        else:
            delta=(target>>12)-(pc>>12)
            if not -(1<<20)<=delta<(1<<20):raise ValueError('native page distance')
            value=delta&0x1fffff;words[at//4]=0x90000000|(words[at//4]&31)|((value&3)<<29)|((value>>2)<<5)
    return b''.join(struct.pack('<I',w) for w in words),rows,rewrites,relocations

def fnv(data):
    value=14695981039346656037
    for byte in data:value=((value^byte)*1099511628211)&((1<<64)-1)
    return str(value)

def validate(metadata,blob,original,source,destination,seed):
    mode=metadata.get('protection_mode','vm')
    expected={'vm':['arm64-vm'],'mutation':['arm64-native-mutation'],'ultra':['arm64-native-mutation','arm64-vm']}
    if mode not in expected:raise ValueError('unknown protection mode')
    if 'protection_mode' not in metadata:return
    if metadata['executed_passes']!=expected[mode] or metadata['mutation_live_policy']!='all-gpr-and-nzcv-live':raise ValueError('mode/pass contract mismatch')
    if mode=='vm':
        if metadata['mutation_rows'] or metadata['mutation_rewrites'] or metadata['mutation_output_bytes']:raise ValueError('VM mode reports mutation work')
        return
    fixed=mode=='ultra';code,rows,rewrites,relocations=reference(original,source,source if fixed else destination,seed,fixed)
    if metadata['mutation_rows']!=rows or metadata['mutation_rewrites']!=rewrites or metadata['mutation_relocations']!=relocations or metadata['mutation_fixed_pc']!=fixed or metadata['mutation_output_bytes']!=len(code) or metadata['mutation_output_fnv64']!=fnv(code):raise ValueError('native mutation evidence mismatch')
    if mode=='mutation' and (code!=blob or metadata['native_abi_preserved'] is not True or metadata['thread_stack_guard'] is not False or metadata['bytecode_revision']!=0):raise ValueError('native mutation payload/ABI mismatch')
