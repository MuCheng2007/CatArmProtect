#!/usr/bin/env python3
"""Explicit experimental .so call protection; never selected by the APK/so CLI."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from android.abi_contract import AbiSignature,NativeCallPlan,FP_ABI
from android.jni_contracts import JNI_SIGNATURES
spec=importlib.util.spec_from_file_location('cp',ROOT/'android/catprotect_android.py')
cp=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


def protect(data,config,backend,workspace,*,stack_provider=None,platform=None,auto_pthread=False,auto_tls=False,auto_cpp_tls=False,a12=False,mode="vm"):
    if mode not in cp.PROTECTION_MODES:raise ValueError("unknown protection mode")
    if not isinstance(config,dict) or not {'schema','functions'}<=set(config) or set(config)-{'schema','functions','thread_entries','jni_tables','register_natives_sites','fp','atomic','hardened','unwind','guest_eh','nonlocal'} or config['schema']!=1:
        raise ValueError('lab selection requires schema=1 and functions')
    atomic=config.get('atomic',False);hardened=config.get('hardened',False)
    unwind=config.get('unwind',False)
    guest_eh=config.get('guest_eh',False)
    nonlocal_context=config.get('nonlocal',False)
    if type(nonlocal_context) is not bool or (nonlocal_context and (stack_provider is not None or mode!='vm')):raise ValueError('nonlocal requires linked SDK and VM mode')
    if type(guest_eh) is not bool or (guest_eh and not unwind):raise ValueError('guest_eh requires the explicit unwind profile')
    if type(unwind) is not bool:raise ValueError('unwind switch must be boolean')
    if unwind and (stack_provider is not None or mode!='vm'):raise ValueError('unwind requires linked SDK and VM mode')
    if type(atomic) is not bool or type(hardened) is not bool:raise ValueError('atomic/hardened switches must be boolean')
    if hardened and mode=='mutation':raise ValueError('hardened mutation requires relocated PAC/unwind metadata and is not admitted')
    if hardened and stack_provider is not None:raise ValueError('hardened profile requires a linked BTI-compatible SDK')
    fp=config.get('fp',False)
    if type(fp) is not bool:raise ValueError('fp profile switch must be boolean')
    functions=config['functions']
    if not isinstance(functions,dict) or not functions:raise ValueError('empty lab selection')
    injection=None
    thread_entries=config.get('thread_entries')
    jni_tables=config.get('jni_tables')
    sites=config.get('register_natives_sites')
    if 'register_natives_sites' in config and (not isinstance(sites,list) or not sites):raise ValueError('runtime JNI sites must be a nonempty list')
    if sites is not None and stack_provider is None:raise ValueError('runtime JNI registration requires binary provider injection')
    if 'jni_tables' in config and (not isinstance(jni_tables,list) or not jni_tables):raise ValueError('jni_tables must be a nonempty list')
    if jni_tables is not None and stack_provider is None:raise ValueError('JNI tables require binary provider injection')
    if 'thread_entries' in config and thread_entries is None:raise ValueError('thread entries must be a nonempty object')
    if thread_entries is not None and stack_provider is None:raise ValueError('thread entries require binary provider injection')
    if thread_entries is not None and (not isinstance(thread_entries,dict) or not thread_entries or set(thread_entries)&set(functions)):
        raise ValueError('thread entries must be nonempty and separate from VM selections')
    if auto_pthread and stack_provider is None:raise ValueError('auto pthread registration requires binary provider injection')
    if auto_tls and stack_provider is None:raise ValueError('auto TLS registration requires binary provider injection')
    if auto_cpp_tls and stack_provider is None:raise ValueError('auto C++ TLS registration requires binary provider injection')
    if stack_provider is not None:
        from android.guard_injector import inject_guard
        data,injection=inject_guard(data,stack_provider,platform=platform,auto_pthread=auto_pthread,thread_entries=thread_entries,jni_tables=jni_tables,auto_tls=auto_tls,auto_cpp_tls=auto_cpp_tls,register_natives_sites=sites)
    elf=cp.Elf(data,hardened=hardened)
    if nonlocal_context:
        from android.nonlocal_context import prepare
        prepare(elf,data)
    guest_info={}
    if guest_eh:
        from android.guest_eh import functions as eh_functions
        guest_info=eh_functions(elf,[(name,*elf.symbol(name),elf.offset(*elf.symbol(name))) for name in functions])
    elif unwind:
        from android.unwind import require_no_guest_lsda
        require_no_guest_lsda(elf,[(name,*elf.symbol(name),elf.offset(*elf.symbol(name))) for name in functions])
    if sites is not None:
        for name in functions:
            va,size=elf.symbol(name)
            if any(va<=int(str(s['va']),0)<va+size for s in sites):raise ValueError('runtime JNI registration sites must remain native')
    if injection and jni_tables is not None:
        targets={e['original_va'] for e in injection['thread_entries'].values() if e.get('table_slot_va') is not None}
        if any(elf.symbol(name)[0] in targets for name in functions):
            raise ValueError('JNI table entry implementations must remain separate from VM selections')
    context_input_sha=cp.sha(data)
    selections=[];files={};reports={};jni_sites=0;noreturn_sites=0;jni_slots=set();context_rebindings=[]
    for index,(name,item) in enumerate(functions.items()):
        if name.startswith('catprotect_'):
            raise ValueError('the stack guard provider must remain native')
        if not isinstance(item,dict) or set(item)!={'signature','calls'}:
            raise ValueError('each lab function requires signature and calls')
        entry=AbiSignature.parse(item['signature'],allow_unwind=unwind)
        if entry.abi==FP_ABI and not fp:raise ValueError('FP ABI requires the explicit fp lab profile')
        va,size=elf.symbol(name)
        calls={};noreturn=set()
        declared=list(item['calls'])
        context_redirects={}
        if nonlocal_context:
            from android.guest_eh import native_calls,target_name
            from android.nonlocal_context import CALLS
            offsets={int(str(c['offset']),0) for c in declared}
            for offset,target in native_calls(elf,va,size):
                called=target_name(elf,target)
                if called in CALLS:
                    wrapper,arguments,result,no_return=CALLS[called]
                    context_redirects[offset]=elf.symbol(wrapper)[0]
                    if offset not in offsets:declared.append(dict(offset=offset,target=hex(target),signature=dict(arguments=arguments,result=result),**({'noreturn':True} if no_return else {})))
        if guest_eh:
            from android.guest_eh import native_calls,target_name,EH_CALLS
            offsets={int(str(c['offset']),0) for c in declared}
            for offset,target in native_calls(elf,va,size):
                called=target_name(elf,target)
                if offset not in offsets and called in EH_CALLS:
                    arguments,result,no_return=EH_CALLS[called]
                    declared.append(dict(offset=offset,target=hex(target),signature=dict(arguments=arguments,result=result,may_unwind=True),**({'noreturn':True} if no_return else {})))
        for call in declared:
            if not isinstance(call,dict) or not {'offset','target','signature'}<=set(call) or set(call)-{'offset','target','signature','noreturn'}:
                raise ValueError('each call requires offset, target and signature')
            offset=int(str(call['offset']),0)
            if offset in calls or offset%4 or not 0<=offset<size:raise ValueError('invalid/duplicate call offset')
            if 'noreturn' in call and type(call['noreturn']) is not bool:raise ValueError('noreturn must be boolean')
            if call.get('noreturn'):
                if not ((guest_eh or nonlocal_context) and call['signature'].get('result')=='void') and call['signature']!={'arguments':[],'result':'void'}:raise ValueError('noreturn currently requires void(void)')
                noreturn.add(offset);noreturn_sites+=1
            target=call['target']
            signature=AbiSignature.parse(call['signature'],allow_unwind=unwind)
            if signature.abi==FP_ABI and not fp:raise ValueError('FP call ABI requires the explicit fp lab profile')
            if isinstance(target,dict):
                if set(target)!={'jni_slot'} or type(target['jni_slot']) is not int or target['jni_slot'] not in JNI_SIGNATURES:
                    raise ValueError('JNI slot is outside the supported fixed-signature catalog')
                slot=target['jni_slot']
                arguments,result=JNI_SIGNATURES[slot]
                expected=AbiSignature.parse(dict(arguments=list(arguments),result=result))
                jni_slots.add(slot)
                if signature!=expected:raise ValueError('JNI slot signature does not match the supported JNI ABI')
                target_va=0x4a4e000000000000|(slot<<2);jni_sites+=1
            else:
                target_va=elf.symbol(target)[0] if isinstance(target,str) and not target.startswith('0x') else int(str(target),0)
                if target_va>=1<<48:raise ValueError('native image targets require a userspace ELF VA')
                elf.offset(target_va,4)
            # Calls into a selected function must agree with its declared entry ABI.
            for target_name,target_item in functions.items():
                if elf.symbol(target_name)[0]==target_va and AbiSignature.parse(target_item['signature'],allow_unwind=unwind)!=signature:
                    raise ValueError('call signature does not match selected target entry')
            calls[offset]=(target_va,NativeCallPlan.create(signature))
        seen=set()
        off=elf.offset(va,size)
        for offset,(word,) in enumerate(struct.iter_unpack('<I',data[off:off+size])):
            pc=offset*4
            direct=word&0x7c000000==0x14000000
            indirect=word&0xfffffc1f in (0xd61f0000,0xd63f0000)
            target=None
            if direct:
                imm=word&0x3ffffff
                if imm&(1<<25):imm-=1<<26
                target=va+pc+imm*4
            if pc in noreturn and (indirect or not direct or not word&0x80000000 or (va<=target<va+size and not nonlocal_context)):
                raise ValueError('noreturn requires an external direct BL')
            is_call=indirect or (direct and (word&0x80000000 or not va<=target<va+size))
            if not is_call:continue
            if pc not in calls:raise ValueError(f'{name}+{pc:#x}: missing call signature')
            expected,_=calls[pc]
            if direct and target!=expected:raise ValueError('direct target differs from call contract')
            seen.add(pc)
        if seen!=set(calls):raise ValueError('unused call contract')
        path=workspace/f'abi-{index}.tsv'
        version=4 if guest_eh or nonlocal_context else 3 if noreturn else 2
        def landing(offset):
            from android.guest_eh import landing_for
            return landing_for(guest_info[name],va+offset) if name in guest_info else 0
        path.write_text(f'CATPROTECT_CALL_ABI_V{version}\n'+f'ENTRY {NativeCallPlan.create(entry).stack_bytes:x}\n'+''.join(
            f'{va+offset:x} {plan.stack_bytes:x} {target:x}'+(f' {int(offset in noreturn):x}' if version>=3 else '')+(f' {landing(offset):x}' if version==4 else '')+'\n' for offset,(target,plan) in sorted(calls.items())),encoding='ascii',newline='\n')
        files[name]=path
        if hardened:
            first,=struct.unpack_from('<I',data,elf.offset(va,4))
            if first not in (0xd503245f,0xd50324df):raise ValueError('hardened entry requires BTI c/jc at original ABI entry')
            if size<12:raise ValueError('hardened entry lacks room after BTI')
            selections.append({'va':hex(va+4),'size':hex(size-4),'name':name})
        else:selections.append({'symbol':name})
        reports[name]=dict(entry_signature=entry.__dict__,calls=[dict(offset=offset,target_va=target,noreturn=offset in noreturn,**plan.report())
            for offset,(target,plan) in sorted(calls.items())])
        if context_redirects:
            # Preserve original target validation in the decoder. Rebind each
            # validated input BL to its SDK wrapper in the prepared input.
            prepared=bytearray(data)
            for offset,target in context_redirects.items():
                delta=target-(va+offset)
                if delta%4 or not -(1<<27)<=delta<(1<<27):raise ValueError('context wrapper out of BL range')
                struct.pack_into('<I',prepared,off+offset,0x94000000|((delta//4)&0x3ffffff))
                context_rebindings.append(dict(function=name,guest_pc=va+offset,original_target_va=calls[offset][0],wrapper_va=target))
            data=bytes(prepared)
            rows=path.read_text().splitlines()
            for k,row in enumerate(rows[2:],2):
                fields=row.split();offset=int(fields[0],16)-va
                if offset in context_redirects:fields[2]=f'{context_redirects[offset]:x}';rows[k]=' '.join(fields)
            path.write_text('\n'.join(rows)+'\n',encoding='ascii',newline='\n')
    result,report=cp.protect_bytes(data,selections,backend,workspace,lab_contract_files=files,a12=a12,mode=mode,fp=fp,atomic=atomic,hardened=hardened)
    if mode!='mutation' and any(f.get('bytecode_revision')!=4 or f.get('thread_stack_guard') is not True for f in report['functions']):
        raise ValueError('call lab requires a revision 4 backend with the thread stack guard')
    if mode!='mutation' and jni_sites and any(f.get('jni_slot_contracts') is not True or not jni_slots<=set(f.get('jni_supported_slots',[])) for f in report['functions']):
        raise ValueError('JNI contracts require the A07 slot-checking runtime backend')
    if mode!='mutation' and noreturn_sites and any(f.get('noreturn_contracts') is not True for f in report['functions']):
        raise ValueError('noreturn calls require the A07 trapping backend')
    if mode=='mutation' and any(f.get('native_abi_preserved') is not True for f in report['functions']):raise ValueError('native mutation ABI proof missing')
    report.update(fp_lab_enabled=fp,atomic_lab_enabled=atomic,hardened_bti=hardened)
    report['noreturn_calls']=noreturn_sites
    report.update(call_contracts=reports,formal_profile_enabled=False,target_verified=False,
        thread_stack_guard=dict(provider='embedded-binary-abi-v1' if injection else 'linked-sdk-abi-v1',requires_thread_registration=True,
            checked_before_stack_allocation=True,frame_bytes=135984,native_argument_bytes=64,
            default_budget_bytes=2097152,default_max_depth=8,minimum_native_reserve=16384,
            emergency_margin_bytes=16384,binary_auto_injection=injection is not None))
    if unwind:
        from android.unwind import install
        result,report['unwind']=install(result,report,hardened=hardened,guest_eh=guest_eh)
        report['output_sha256']=cp.sha(result)
    if nonlocal_context:
        from android.nonlocal_context import install as install_context
        result=install_context(result,report)
        report['prepared_input_sha256']=report['input_sha256'];report['input_sha256']=context_input_sha
        report['nonlocal_context']['rebound_calls']=context_rebindings
    if mode=='mutation':report['thread_stack_guard'].update(checked_before_stack_allocation=False,frame_bytes=0,vm_frame_allocated=False)
    report['thread_stack_guard']['automatic_worker_registration']=injection['automatic_worker_registration'] if injection else False
    report['thread_stack_guard']['external_jni_threads_registered']=injection['external_jni_threads_registered'] if injection else False
    report['thread_stack_guard']['external_thread_registration_scope']=injection['external_thread_registration_scope'] if injection else False
    report['thread_stack_guard']['tls_destructor_registration']=injection['tls_destructor_registration'] if injection else False
    report['thread_stack_guard']['cpp_tls_registration']=injection['cpp_tls_registration'] if injection else False
    report['thread_stack_guard']['runtime_jni_registration']=bool(sites)
    report['jni_slot_calls']=jni_sites
    report['jni_supported_slots_used']=sorted(jni_slots)
    if injection:
        report.update(provider_injection=injection,prepared_input_sha256=report['input_sha256'],
            input_sha256=injection['input_sha256'],metadata_preservation_scope='prepared-input-to-protected-output')
    return result,report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=Path);p.add_argument('output',type=Path)
    p.add_argument('--selection',type=Path,required=True)
    p.add_argument('--backend',type=Path,default=cp.BACKEND)
    p.add_argument('--stack-provider',type=Path,help='embed a prebuilt stack provider without rebuilding the input')
    p.add_argument('--platform',choices=['android','linux'])
    p.add_argument('--auto-pthread',action='store_true')
    p.add_argument('--auto-tls',action='store_true')
    p.add_argument('--auto-cpp-tls',action='store_true')
    p.add_argument("--a12",action="store_true")
    p.add_argument("--mode",choices=cp.PROTECTION_MODES,default="vm")
    a=p.parse_args()
    if a.input.resolve()==a.output.resolve():p.error('input must not be overwritten')
    if a.stack_provider and not a.platform:p.error('--stack-provider requires --platform')
    if a.auto_pthread and not a.stack_provider:p.error('--auto-pthread requires --stack-provider')
    if a.auto_tls and not a.stack_provider:p.error('--auto-tls requires --stack-provider')
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.output.parent) as tmp:
        data,report=protect(a.input.read_bytes(),json.loads(a.selection.read_text()),a.backend,Path(tmp).resolve(),
            stack_provider=a.stack_provider.read_bytes() if a.stack_provider else None,platform=a.platform,auto_pthread=a.auto_pthread,auto_tls=a.auto_tls,auto_cpp_tls=a.auto_cpp_tls,a12=a.a12,mode=a.mode)
        cp.publish_pair(a.output,data,report)
    print(json.dumps(dict(output=str(a.output),experimental=True,formal_profile_enabled=False)))


if __name__=='__main__':main()
