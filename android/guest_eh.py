"""Parse and relocate Itanium LSDA tables while delegating language semantics.

SPDX-License-Identifier: GPL-3.0-only
"""
import struct
from android.unwind import location,index,uleb

class Reader:
    def __init__(self,elf,va,end=None):
        self.elf=elf;self.at=va
        self.end=end if end is not None else next(p[3]+p[5] for p in elf.loads if p[3]<=va<p[3]+p[5])
    def take(self,n):
        if n<0 or self.at+n>self.end:raise ValueError('truncated EH data')
        off=location(self.elf,self.at,n);self.at+=n;return self.elf.data[off:off+n]
    def byte(self):return self.take(1)[0]
    def leb(self,signed=False):
        value=shift=0
        for _ in range(10):
            b=self.byte();value|=(b&127)<<shift;shift+=7
            if not b&128:
                if signed and b&64:value-=1<<shift
                return value
        raise ValueError('oversized EH LEB')
    def encoded(self,encoding,base=0):
        if encoding==255:return 0,False
        field=self.at;form=encoding&15
        if form==1:value=self.leb()
        elif form==9:value=self.leb(True)
        elif form in (0,2,3,4,10,11,12):
            size={0:8,2:2,3:4,4:8,10:2,11:4,12:8}[form];value=int.from_bytes(self.take(size),'little',signed=form>=10)
        else:raise ValueError('unsupported EH value encoding')
        if not value:return 0,bool(encoding&128)
        application=encoding&0x70
        if application==0x10:value+=field
        elif application in (0x30,0x40):value+=base
        elif application:raise ValueError('unsupported EH pointer application')
        return value,bool(encoding&128)

def bytes_at(elf,va,n):return elf.data[location(elf,va,n):location(elf,va,n)+n]

def cie(elf,va):
    r=Reader(elf,va);length=int.from_bytes(r.take(4),'little');end=va+4+length
    if length<9 or length==0xffffffff or int.from_bytes(r.take(4),'little'):raise ValueError('unsupported CIE record')
    r.end=end;version=r.byte()
    if version not in (1,3,4):raise ValueError('unsupported CIE version')
    augmentation=bytearray()
    while len(augmentation)<32:
        b=r.byte()
        if not b:break
        augmentation.append(b)
    else:raise ValueError('unbounded CIE augmentation')
    if version==4 and r.take(2)!=b'\x08\0':raise ValueError('unsupported CIE address geometry')
    r.leb();r.leb(True)
    if version==1:r.byte()
    else:r.leb()
    result=dict(fde_encoding=0,lsda_encoding=255,personality=(0,False),augmentation=bytes(augmentation))
    if not augmentation:return result
    if augmentation[0]!=ord('z'):raise ValueError('unsupported non-z CIE augmentation')
    n=r.leb();augmentation_end=r.at+n
    if augmentation_end>end:raise ValueError('CIE augmentation overflow')
    for b in augmentation[1:]:
        if b==ord('L'):result['lsda_encoding']=r.byte()
        elif b==ord('R'):result['fde_encoding']=r.byte()
        elif b==ord('P'):result['personality']=r.encoded(r.byte())
        elif b not in (ord('S'),):raise ValueError('unknown CIE augmentation')
    if r.at!=augmentation_end:raise ValueError('CIE augmentation size mismatch')
    return result

def fde(elf,va):
    r=Reader(elf,va);length=int.from_bytes(r.take(4),'little');back=int.from_bytes(r.take(4),'little')
    if length<8 or length==0xffffffff:raise ValueError('unsupported FDE record')
    r.end=va+4+length;c=cie(elf,va+4-back);start,indirect=r.encoded(c['fde_encoding']);size,_=r.encoded(c['fde_encoding']&15)
    if indirect or size<=0:raise ValueError('unsupported FDE range')
    lsda=0
    if c['augmentation'].startswith(b'z'):
        n=r.leb();end=r.at+n
        if end>r.end:raise ValueError('FDE augmentation overflow')
        if c['lsda_encoding']!=255:
            lsda,indirect=r.encoded(c['lsda_encoding'],start)
            if indirect:raise ValueError('indirect LSDA is not supported')
        if r.at>end:raise ValueError('FDE augmentation size mismatch')
    return dict(start=start,size=size,lsda=lsda,**c)

def personality_name(elf,pointer):
    value,indirect=pointer
    if indirect:
        relocs=[r for r in elf.metadata.relocations if r['target']==value]
        if len(relocs)==1:
            row=relocs[0];symbol=row['symbol']
            if symbol:return elf.metadata.symbols[symbol]['name']
            value=row['pointer']
        else:value=int.from_bytes(bytes_at(elf,value,8),'little')
    for name in ('__gxx_personality_v0','__gcc_personality_v0'):
        try:
            if elf.symbol(name)[0]==value:return name
        except ValueError:pass
    raise ValueError('guest EH requires the original C/C++ Itanium personality')

def parse_lsda(elf,info):
    va=info['lsda'];r=Reader(elf,va);encoding=r.byte();lpstart,_=r.encoded(encoding,info['start'])
    if encoding==255:lpstart=info['start']
    tt=r.byte();tt_base=0
    if tt!=255:
        offset=r.leb();tt_base=r.at+offset
        if tt_base>r.end:raise ValueError('type table outside EH data')
    cs_encoding=r.byte();length=r.leb();cs_end=r.at+length
    if cs_end>r.end:raise ValueError('call-site table overflow')
    sites=[]
    while r.at<cs_end:
        start,_=r.encoded(cs_encoding);size,_=r.encoded(cs_encoding);landing,_=r.encoded(cs_encoding);action=r.leb()
        if cs_encoding&0xf0:raise ValueError('call-site entries must use relative integer offsets')
        if size<0 or start<0 or landing<0:raise ValueError('invalid call-site geometry')
        sites.append(dict(start=start,size=size,landing=lpstart+landing if landing else 0,action=action))
    if r.at!=cs_end:raise ValueError('call-site table length mismatch')
    action_base=cs_end;action_end=cs_end;max_type=0;negative=set();visited=set()
    for site in sites:
        at=action_base+site['action']-1 if site['action'] else 0
        chain=set()
        while at:
            if at in chain:raise ValueError('cyclic EH action chain')
            chain.add(at)
            if at in visited:break
            if len(visited)>=16384:raise ValueError('EH action chain limit')
            visited.add(at);a=Reader(elf,at,tt_base or r.end);filter_=a.leb(True);link_at=a.at;link=a.leb(True);action_end=max(action_end,a.at)
            if filter_>0:max_type=max(max_type,filter_)
            elif filter_<0:negative.add(filter_)
            if link:
                at=link_at+link
                if at<action_base or at>=a.end:raise ValueError('action link outside EH table')
            else:at=0
    spec_end=tt_base
    for filter_ in negative:
        if not tt_base:raise ValueError('exception specification without type table')
        a=Reader(elf,tt_base-filter_-1,r.end)
        for _ in range(4096):
            value=a.leb();max_type=max(max_type,value)
            if not value:break
        else:raise ValueError('exception specification limit')
        spec_end=max(spec_end,a.at)
    refs=[];new_tt=255
    if tt!=255:
        form=tt&15;size={0:8,2:2,3:4,4:8,10:2,11:4,12:8}.get(form)
        if not size or max_type>4096:raise ValueError('unsupported type table encoding/size')
        if tt&0x70==0 and size!=8:raise ValueError('absolute type table requires ELF64 pointer slots')
        type_start=tt_base-max_type*size
        if action_end>type_start:raise ValueError('overlapping EH actions and types')
        new_tt=0x9b if tt&128 or tt&0x70==0 else 0x1b
        for n in range(1,max_type+1):
            field=tt_base-n*size
            if tt&0x70==0:
                has_reloc=any(x['target']==field for x in elf.metadata.relocations)
                value=int.from_bytes(bytes_at(elf,field,size),'little')
                refs.append(field if has_reloc or value else 0)
            else:refs.append(Reader(elf,field,field+size).encoded(tt,info['start'])[0])
        action_end=type_start
    actions=bytes_at(elf,action_base,action_end-action_base)
    specs=bytes_at(elf,tt_base,spec_end-tt_base) if spec_end>tt_base else b''
    return dict(va=va,region=info['start'],sites=sites,actions=actions,type_refs=refs,tt_encoding=new_tt,specs=specs,personality=info['personality'],personality_name=personality_name(elf,info['personality']))

def functions(elf,regions):
    records=[fde(elf,va) for _,va in index(elf)];result={}
    for name,va,size,_ in regions:
        matches=[r for r in records if r['start']<=va<r['start']+r['size'] and r['lsda']]
        if len(matches)>1:raise ValueError('ambiguous selected EH coverage')
        if matches:
            if matches[0]['start']!=va or matches[0]['size']<size:raise ValueError('selected function/EH range mismatch')
            result[name]=parse_lsda(elf,matches[0])
    return result

def landing_for(info,pc):
    matches=[s for s in info['sites'] if s['start']<=pc-info['region']<s['start']+s['size']]
    if len(matches)>1:raise ValueError('overlapping EH call-site ranges')
    return matches[0]['landing'] if matches else 0

def relocate_lsda(info,va,stub_base,stubs,mappings=None):
    sites=bytearray()
    rows=info['sites']
    if mappings is not None:
        rows=[]
        for n,mapping in enumerate(mappings):
            pc=mapping['guest_call_pc']-info['region']
            matched=[r for r in info['sites'] if r['start']<=pc<r['start']+r['size']]
            if len(matched)>1:raise ValueError('overlapping EH call-site ranges')
            original=matched[0] if matched else dict(landing=0,action=0)
            rows.append(dict(start=n*4,size=4,landing=original['landing'],action=original['action']))
    for row in rows:
        landing=stubs[row['landing']]-stub_base if row['landing'] else 0
        sites+=uleb(row['start'])+uleb(row['size'])+uleb(landing)+uleb(row['action'])
    body=b'\x01'+uleb(len(sites))+sites+info['actions']
    typed_size=len(info['type_refs'])*4
    head=bytearray(b'\x1b'+struct.pack('<i',stub_base-(va+1))+bytes((info['tt_encoding'],)))
    if info['tt_encoding']!=255:head+=uleb(len(body)+typed_size)
    result=head+body
    for target in reversed(info['type_refs']):result+=struct.pack('<i',target-(va+len(result)) if target else 0)
    result+=info['specs'];return bytes(result)

EH_CALLS={
 '__cxa_begin_catch':(['pointer'],'pointer',False),
 '__cxa_end_catch':([],'void',False),
 '__cxa_rethrow':([],'void',True),
 '__cxa_allocate_exception':(['u64'],'pointer',False),
 '__cxa_free_exception':(['pointer'],'void',False),
 '__cxa_throw':(['pointer','pointer','pointer'],'void',True),
 '__cxa_get_exception_ptr':(['pointer'],'pointer',False),
 '_Unwind_Resume':(['pointer'],'void',True),
 '__cxa_call_unexpected':(['pointer'],'void',True),
 '_ZSt9terminatev':([],'void',True),
 '__clang_call_terminate':(['pointer'],'void',True),
}

def native_calls(elf,va,size):
    off=elf.offset(va,size)
    for i,(word,) in enumerate(struct.iter_unpack('<I',elf.data[off:off+size])):
        if word&0x7c000000!=0x14000000:continue
        immediate=word&0x3ffffff
        if immediate&(1<<25):immediate-=1<<26
        target=va+i*4+immediate*4
        if word&0x80000000 or not va<=target<va+size:yield i*4,target

def target_name(elf,target):
    from android.guard_injector import _symbols
    for kind in (2,11):
        for name,row in _symbols(elf,kind):
            if row[1]&15==2 and row[3] and row[4]==target:return name
    # Standard AArch64 PLT: ADRP x16; LDR x17,[x16,#slot]; ...; BR x17.
    try:raw=elf.data[elf.offset(target,4):elf.offset(target,4)+24]
    except ValueError:return None
    page=None
    for at,(word,) in enumerate(struct.iter_unpack('<I',raw[:len(raw)&-4])):
        if word&0x9f00001f==0x90000010:
            bits=((word>>29)&3)|(((word>>5)&0x7ffff)<<2)
            if bits&(1<<20):bits-=1<<21
            page=((target+at*4)&~4095)+bits*4096
        elif page is not None and word&0xffc003ff==0xf9400211:
            slot=page+((word>>10)&4095)*8
            rows=[r for r in elf.metadata.relocations if r['target']==slot and r['symbol']]
            if len(rows)==1:return elf.metadata.symbols[rows[0]['symbol']]['name']
    return None
