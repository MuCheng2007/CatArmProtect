"""Validated conventional JNI method tables, addressed explicitly by the caller.

Only ordinary file-backed RELA pointers are rewritten; no pattern scanning or
runtime RegisterNatives interception. SPDX-License-Identifier: GPL-3.0-only
"""
from android.abi_contract import AbiSignature, NativeCallPlan


def jni_signature(descriptor):
    if not isinstance(descriptor,str) or not descriptor.startswith('('):
        raise ValueError('JNI descriptor must begin with (')
    def value(index, result=False):
        if index>=len(descriptor):raise ValueError('truncated JNI descriptor')
        arrays=0
        while index<len(descriptor) and descriptor[index]=='[':
            arrays+=1;index+=1
        if arrays>255 or index>=len(descriptor):raise ValueError('invalid JNI array descriptor')
        kind=descriptor[index];index+=1
        if kind=='L':
            end=descriptor.find(';',index)
            if end<=index or any(c in descriptor[index:end] for c in '[().'):
                raise ValueError('invalid JNI reference descriptor')
            return 'pointer',end+1
        if kind=='V' and result and not arrays:return 'void',index
        if kind not in 'ZBCSIJFD':raise ValueError('invalid JNI value descriptor')
        if arrays:return 'pointer',index
        if kind in 'FD':raise ValueError('JNI FP arguments/results are not supported')
        return ('i64' if kind=='J' else 'u64'),index
    args=['pointer','pointer'];index=1
    while index<len(descriptor) and descriptor[index]!=')':
        kind,index=value(index);args.append(kind)
    if index>=len(descriptor):raise ValueError('JNI descriptor missing )')
    result,index=value(index+1,True)
    if index!=len(descriptor):raise ValueError('trailing JNI descriptor data')
    return AbiSignature.parse(dict(arguments=args,result=result))


def read_jni_tables(elf,specifications):
    if not isinstance(specifications,list) or not 1<=len(specifications)<=128:
        raise ValueError('JNI tables require a nonempty list of at most 128 tables')
    metadata=elf.metadata
    relocations={}
    for relocation in metadata.relocations:
        relocations.setdefault(relocation['target'],[]).append(relocation)
    def pointer(va):
        records=relocations.get(va,[])
        if len(records)!=1 or records[0]['format']!='RELA' or records[0]['type'] not in (257,1027) or records[0]['pointer'] is None:
            raise ValueError('JNI table pointers require unique resolved ordinary RELA records')
        return records[0]['pointer']
    def string(va):
        load=next((p for p in elf.loads if p[3]<=va<p[3]+p[5]),None)
        if load is None:raise ValueError('JNI string is outside file-backed memory')
        data=metadata.read(va,min(1024,load[3]+load[5]-va),'JNI string')
        end=data.find(b'\0')
        if end<=0:raise ValueError('JNI name/descriptor must be nonempty and terminated within 1024 bytes')
        return data[:end].decode('ascii')
    entries={};occupied=set()
    for specification in specifications:
        if not isinstance(specification,dict) or set(specification)!={'va','count'}:
            raise ValueError('JNI table requires exactly va and count')
        va=int(str(specification['va']),0);count=specification['count']
        if va%8 or type(count) is not int or not 1<=count<=4096:
            raise ValueError('JNI table requires aligned VA and count 1..4096')
        metadata.location(va,count*24)
        words=set(range(va,va+count*24,8))
        if occupied & words:raise ValueError('overlapping JNI tables')
        occupied.update(words);methods=set()
        for index in range(count):
            record=va+index*24
            name,descriptor=string(pointer(record)),string(pointer(record+8))
            if (name,descriptor) in methods:raise ValueError('duplicate JNI method declaration')
            methods.add((name,descriptor))
            plan=NativeCallPlan.create(jni_signature(descriptor))
            function=pointer(record+16);elf.offset(function,4)
            fn_relocation=relocations[record+16][0]
            if fn_relocation['type']==257:
                symbol=metadata.symbols[fn_relocation['symbol']]
                if symbol['info'] & 15 != 2 or function!=symbol['value']:
                    raise ValueError('JNI ABS64 pointer must reference a complete defined function')
            entries[f'jni@{va:x}:{index}']=dict(original_va=function,original_size=None,
                symbol_index=None,stack_bytes=plan.stack_bytes,table_va=va,table_index=index,
                table_slot_va=record+16,jni_name=name,jni_descriptor=descriptor,
                signature=dict(arguments=list(plan.signature.arguments),result=plan.signature.result,sret_size=0))
    return entries
