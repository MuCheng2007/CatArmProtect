"""Explicit linked-SDK admission for returns-twice and signal contexts."""
import struct

CALLS={
 'setjmp':('catprotect_setjmp',['pointer'],'i64',False),
 '_setjmp':('catprotect__setjmp',['pointer'],'i64',False),
 '__sigsetjmp':('catprotect_sigsetjmp',['pointer','i64'],'i64',False),
 'sigsetjmp':('catprotect_sigsetjmp',['pointer','i64'],'i64',False),
 'longjmp':('catprotect_longjmp',['pointer','i64'],'void',True),
 '_longjmp':('catprotect__longjmp',['pointer','i64'],'void',True),
 'siglongjmp':('catprotect_siglongjmp',['pointer','i64'],'void',True),
 'sigaction':('catprotect_sigaction',['i64','pointer','pointer'],'i64',False),
}
CALLS.update({wrapper:(wrapper,args,result,noreturn) for wrapper,args,result,noreturn in tuple(CALLS.values())})

def prepare(elf,data):
    from android.unwind import location
    symbols=[s for s in elf.metadata.symbols if s['name']=='catprotect_nonlocal_abi' and s['section'] and s['size']==8 and s['info']&15==1]
    if len(symbols)!=1 or struct.unpack_from('<Q',data,location(elf,symbols[0]['value'],8))[0]!=0x43504e4c4a000002:
        raise ValueError('nonlocal context SDK ABI mismatch')
    guards=[s for s in elf.metadata.symbols if s['name']=='catprotect_context_guard_abi' and s['section'] and s['size']==8 and s['info']&15==1]
    if len(guards)!=1 or struct.unpack_from('<Q',data,location(elf,guards[0]['value'],8))[0]!=0x4350474358000002:
        raise ValueError('nonlocal context requires the matching guard registration SDK')
    # Wrappers must stay native. Presence is checked before backend execution.
    for name in {'catprotect_context_enter','catprotect_context_leave'}|{v[0] for v in CALLS.values()}:
        va,n=elf.symbol(name)
        if not n:raise ValueError('missing nonlocal SDK implementation: '+name)

def install(data,report):
    from android.catprotect_android import Elf,sha
    elf=Elf(data);prepare(elf,data);result=bytearray(data);patches=[]
    enter=elf.symbol('catprotect_context_enter')[0];leave=elf.symbol('catprotect_context_leave')[0]
    magic=struct.pack('<Q',0x4350475541524431)
    for record in report['functions']:
        begin=record['payload_offset'];end=begin+record['runtime_bytes'];blob=data[begin:end]
        at=blob.find(magic)
        if at<0 or blob.find(magic,at+1)>=0 or at+32>len(blob):raise ValueError('nonlocal hook descriptor missing/ambiguous')
        if struct.unpack_from('<QQ',blob,at+16)!=(0,0):raise ValueError('nonlocal hooks already configured')
        base=record['payload_va']
        struct.pack_into('<QQ',result,begin+at+16,(enter-base)&((1<<64)-1),(leave-base)&((1<<64)-1))
        patches.append(dict(name=record['name'],descriptor_va=base+at,enter_va=enter,leave_va=leave))
    report['nonlocal_context']=dict(abi=2,frames=128,jump_buffers_per_thread=16,nested_signal_scopes=16,guard_registries_per_context=128,
        linked_sdk=True,libc_owns_jump_buffer=True,signal_machine_context='generated-native-context',
        arbitrary_guest_pc_resume=False,cross_dso_shared_registry_required=True,
        cross_dso_binding_api=['catprotect_context_token','catprotect_context_bind'],hooks=patches)
    report['output_sha256']=sha(result)
    return bytes(result)
