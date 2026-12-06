"""Static VM unwind entries, optionally with relocated guest language LSDA.

Signal/nonlocal bookkeeping lives in the separate linked context SDK.
SPDX-License-Identifier: GPL-3.0-only
"""
import struct
from android import catprotect_android as cp

FRAME=135984
SNAPSHOT=68400
GNU_EH_FRAME=0x6474e550

def uleb(n):
    if n<0:raise ValueError('negative ULEB')
    out=bytearray()
    while True:
        b=n&127;n>>=7;out.append(b|(128 if n else 0))
        if not n:return bytes(out)

def location(elf,va,n):
    for p in elf.loads:
        if p[3]<=va and va+n<=p[3]+p[5]:return p[2]+va-p[3]
    raise ValueError('unwind address is not file-backed')

def index(elf):
    headers=[p for p in elf.phdrs if p[0]==GNU_EH_FRAME]
    if len(headers)>1:raise ValueError('multiple unwind search headers')
    if not headers:return []
    p=headers[0];b=cp.checked_slice(elf.data,p[2],p[5])
    if len(b)<12 or b[:4]!=bytes((1,0x1b,3,0x3b)):raise ValueError('unsupported unwind search encoding')
    count,=struct.unpack_from('<I',b,8)
    if count>1000000 or 12+count*8>len(b):raise ValueError('invalid unwind search table size')
    rows=[tuple(p[3]+v for v in struct.unpack_from('<ii',b,12+i*8)) for i in range(count)]
    if any(a[0]>=b[0] for a,b in zip(rows,rows[1:])):raise ValueError('unordered unwind search table')
    for pc,fde in rows:
        location(elf,pc,1);location(elf,fde,8)
    return rows

def require_no_guest_lsda(elf,regions):
    for pc,fde in index(elf):
        if not any(va<=pc<va+size for _,va,size,_ in regions):continue
        at=location(elf,fde,8);length,back=struct.unpack_from('<II',elf.data,at)
        if length<8 or length==0xffffffff:raise ValueError('unsupported selected FDE')
        cie_va=fde+4-back;cie=location(elf,cie_va,9)
        if struct.unpack_from('<I',elf.data,cie+4)[0] or elf.data[cie+8]!=1:raise ValueError('unsupported selected CIE')
        stop=elf.data.find(b'\0',cie+9,cie+73)
        if stop<0:raise ValueError('unterminated CIE augmentation')
        if b'L' in elf.data[cie+9:stop]:raise ValueError('selected guest LSDA/catch/cleanup needs landing-pad translation')

def frame(va,pc,personality,mappings,*,guest=None,stub_base=0,stubs=None,span=None):
    # CIE v1 zPLR: PC-relative personality/FDE/VM LSDA, CFA x19+FRAME.
    cie=bytearray(b'\0'*4+struct.pack('<I',0)+b'\x01zPLR\0\x01\x78\x1e\x07\x1b')
    cie+=struct.pack('<i',personality-(va+len(cie)))+b'\x1b\x1b\x0c'+uleb(19)+uleb(FRAME)
    for r in range(18,31):cie+=bytes((0x80|r,))+uleb((FRAME-SNAPSHOT-(r-18)*8)//8)
    for r in range(72,80):cie+=b'\x05'+uleb(r)+uleb((FRAME-SNAPSHOT-104-(r-72)*8)//8)
    while len(cie)%8:cie+=b'\0'
    struct.pack_into('<I',cie,0,len(cie)-4)
    fde_va=va+len(cie);fde=bytearray(b'\0'*4+struct.pack('<I',fde_va+4-va))
    span=span or (max(8,4*len(mappings)+4) if guest else 8)
    fde+=struct.pack('<iI',pc-(fde_va+8),span)+b'\x04'+b'\0'*4
    while len(fde)%8:fde+=b'\0'
    struct.pack_into('<I',fde,0,len(fde)-4)
    # A zero-length terminator prevents libunwind fallback scans from decoding
    # the following LSDA bytes as another CIE/FDE. Indexed records remain valid.
    struct.pack_into('<i',fde,17,len(fde)-17+8+(64 if guest else 0))
    rows=b''.join(struct.pack('<IIQ',r['continuation_pc'],r['bytecode_pc'],r['guest_call_pc']) for r in mappings)
    if guest:
        from android.guest_eh import relocate_lsda
        prefix=va+len(cie)+len(fde)+8;body=relocate_lsda(guest,prefix+64,stub_base,stubs,mappings)
        body+=bytes((-len(body))%8)
        target,indirect=guest['personality']
        lsda=struct.pack('<QIIqQqQQQ',0x4350475545483031,len(mappings),int(indirect),target-prefix,guest['region'],64+len(body),0,0,0)+body+rows
    else:lsda=struct.pack('<QII',0x4350554e4c534431,len(mappings),0)+rows
    return bytes(cie+fde)+bytes(8)+lsda,fde_va

def install(data,report,*,hardened=False,guest_eh=False):
    elf=cp.Elf(data,hardened=hardened);rows=index(elf)
    guest_functions={};stub_code=bytearray();stub_maps={}
    stub_off=cp.align(len(data),cp.PAGE);stub_va=cp.align(max(p[3]+p[6] for p in elf.loads),cp.PAGE)
    if guest_eh:
        objects=[s for s in elf.metadata.symbols if s['name']=='catprotect_guest_eh_abi' and s['section'] and s['size']==8 and s['info']&15==1]
        if len(objects)!=1 or struct.unpack_from('<Q',data,location(elf,objects[0]['value'],8))[0]!=0x4350474548000002:raise ValueError('guest EH SDK ABI mismatch')
        from android.guest_eh import functions
        guest_functions=functions(elf,[(r['name'],*elf.symbol(r['name']),elf.offset(*elf.symbol(r['name']))) for r in report['functions']])
        for record in report['functions']:
            info=guest_functions.get(record['name'])
            if not info:continue
            source_map={r['guest_pc']:r['bytecode_pc'] for r in record.get('source_pc_map',[])}
            blob=data[record['payload_offset']:record['payload_offset']+record['runtime_bytes']]
            pattern=struct.pack('<II',0xd50324df,0x9100027f)
            if blob.count(pattern)!=1:raise ValueError('missing unique VM exception resume entry')
            resume=record['payload_va']+blob.index(pattern);stubs={}
            for landing in sorted({s['landing'] for s in info['sites'] if s['landing']}):
                if landing not in source_map or not 0<=source_map[landing]<65536:raise ValueError('landing pad has no legal bytecode source mapping')
                pc=stub_va+len(stub_code);stubs[landing]=pc
                stub_code+=struct.pack('<II',0xd50324df,0x52800015|(source_map[landing]<<5))
                delta=resume-(pc+8)
                if delta%4 or not -(1<<27)<=delta<(1<<27):raise ValueError('exception landing branch exceeds B26 range')
                stub_code+=struct.pack('<I',0x14000000|((delta//4)&0x3ffffff))
            stub_maps[record['name']]=stubs
    personality=elf.symbol('catprotect_unwind_personality')[0]
    abi_symbols=[s for s in elf.metadata.symbols if s['name']=='catprotect_unwind_abi' and s['section'] and s['size']==8 and s['info']&15==1]
    if len(abi_symbols)!=1:raise ValueError('missing unique unwind SDK ABI object')
    abi=abi_symbols[0]['value']
    if struct.unpack_from('<Q',elf.data,location(elf,abi,8))[0]!=0x4350554e57000002:raise ValueError('unwind SDK ABI mismatch')
    headers=[p.copy() for p in elf.phdrs if p[0]!=GNU_EH_FRAME]
    if not any(p[0]==6 for p in headers):headers.insert(0,[6,4,0,0,0,0,0,8])
    count=len(headers)+2+bool(stub_code)
    if count>=256:raise ValueError('too many unwind program headers')
    off=cp.align(stub_off+len(stub_code),cp.PAGE) if stub_code else stub_off
    va=cp.align(stub_va+len(stub_code),cp.PAGE) if stub_code else stub_va
    segment=bytearray(cp.align(count*cp.PH.size));eh_frame=va+len(segment);maps=[];added_fdes=0
    for record in report['functions']:
        start=record['payload_offset'];n=record['runtime_bytes'];blob=data[start:start+n]
        calls=[i for i in range(0,len(blob)-3,4) if struct.unpack_from('<I',blob,i)[0]==0xd63f02c0]
        # A leaf runtime needs no synthetic FDE. Every real gateway has one BLR x22.
        if not calls:continue
        if len(calls)!=1:raise ValueError('ambiguous native gateway unwind PC')
        pc=record['payload_va']+calls[0]
        mappings=record.get('native_call_pc_map',[])
        expected={record['va']+x['offset'] for x in report['call_contracts'][record['name']]['calls']}
        # A preserved BTI prefix moves the protected region start by one word.
        if hardened:expected={value-4 for value in expected}
        if not mappings or any(r.get('tail_call') for r in mappings) or not {r['guest_call_pc'] for r in mappings}<=expected:raise ValueError('incomplete guest call PC map; unwind tail calls are not admitted')
        guest=guest_functions.get(record['name']);pers=elf.symbol('catprotect_guest_personality')[0] if guest else personality
        if guest:elf.offset(pc,max(8,4*len(mappings)+4))
        b,fde=frame(va+len(segment),pc,pers,mappings,guest=guest,stub_base=stub_va-4,stubs=stub_maps.get(record['name']));segment+=b;rows.append((pc,fde))
        added_fdes+=1
        pads=stub_maps.get(record['name'],{})
        if pads:
            first=min(pads.values());span=max(pads.values())+12-first
            b,stub_fde=frame(va+len(segment),first,pers,mappings,guest=guest,stub_base=stub_va-4,stubs=pads,span=span)
            segment+=b;rows.append((first,stub_fde));added_fdes+=1
        maps.append(dict(function=record['name'],gateway_pc=pc,return_pc=pc+4,cfa_register='x19',cfa_offset=FRAME,entry_snapshot_offset=SNAPSHOT,guest_call_sites=mappings,landing_pads=stub_maps.get(record['name'],{})))
    if not maps:raise ValueError('unwind profile needs a native call gateway')
    segment+=b'\0'*4
    while len(segment)%8:segment+=b'\0'
    header_at=len(segment);header_va=va+header_at;rows.sort()
    if any(a[0]>=b[0] for a,b in zip(rows,rows[1:])):raise ValueError('overlapping unwind search keys')
    segment+=bytes((1,0x1b,3,0x3b))+struct.pack('<iI',eh_frame-(header_va+4),len(rows))
    for pc,fde in rows:segment+=struct.pack('<ii',pc-header_va,fde-header_va)
    if stub_code:headers.append([1,5,stub_off,stub_va,stub_va,len(stub_code),len(stub_code),cp.PAGE])
    headers += [[1,4,off,va,va,len(segment),len(segment),cp.PAGE],[GNU_EH_FRAME,4,off+header_at,header_va,header_va,len(segment)-header_at,len(segment)-header_at,4]]
    for p in headers:
        if p[0]==6:p[1:]=[4,off,va,va,count*cp.PH.size,count*cp.PH.size,8]
    for i,p in enumerate(headers):cp.PH.pack_into(segment,i*cp.PH.size,*p)
    output=bytearray(data)
    if stub_code:output+=bytes(stub_off-len(output))+stub_code
    output+=bytes(off-len(output))+segment;h=elf.header.copy();h[5]=off;h[10]=count;cp.EH.pack_into(output,0,*h)
    checked=cp.Elf(output,hardened=hardened)
    if index(checked)!=rows:raise ValueError('rebuilt unwind search verification failed')
    remaining=[p for p in checked.phdrs if p[0] not in (6,GNU_EH_FRAME)]
    for p in elf.phdrs:
        if p[0] in (6,GNU_EH_FRAME):continue
        if p not in remaining:raise ValueError('unwind rebuild changed an existing segment')
        remaining.remove(p)
    expected_extra=([[1,5,stub_off,stub_va,stub_va,len(stub_code),len(stub_code),cp.PAGE]] if stub_code else [])+[[1,4,off,va,va,len(segment),len(segment),cp.PAGE]]
    if remaining!=expected_extra:raise ValueError('unexpected unwind segment addition')
    for start,size,_ in elf.metadata.spans:
        if elf.data[start:start+size]!=checked.data[start:start+size]:raise ValueError('unwind rebuild changed dynamic metadata bytes')
    if (elf.metadata.entries!=checked.metadata.entries or elf.metadata.relocations!=checked.metadata.relocations or elf.metadata.symbols!=checked.metadata.symbols):raise ValueError('unwind rebuild changed dynamic semantics')
    return bytes(output),dict(schema=1,scope='guest-catch-cleanup-and-native-unwind' if guest_eh else 'native-throw-through-vm-to-native-caller',search='PT_GNU_EH_FRAME-static',personality_va=personality,pc_maps=maps,vm_lsda='delegated-original-language-personality-indexed-v2' if guest_eh else 'validated-bytecode-to-original-call-PC-v1',existing_fdes_preserved=len(rows)-added_fdes,guest_lsda=bool(guest_functions),signal_longjmp=False,hardware_verified=False)
