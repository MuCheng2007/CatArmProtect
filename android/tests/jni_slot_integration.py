#!/usr/bin/env python3
"""Execute JNIEnv slot checks inside the virtualized function body."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('calls',ROOT/'android/tests/call_integration.py')
calls=importlib.util.module_from_spec(spec);spec.loader.exec_module(calls)


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'{args}: exit={p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A07-jni-slots-v2';out.mkdir(parents=True,exist_ok=True)
    (out/'jni.S').write_text('''.text
.global cp_jni_length
.protected cp_jni_length
.type cp_jni_length,%function
cp_jni_length:
 stp x29,x30,[sp,#-16]!
 ldr x9,[x0]
 ldr x9,[x9,#1368]
 blr x9
 add x0,x0,#7
 ldp x29,x30,[sp],#16
 ret
.size cp_jni_length,.-cp_jni_length
.global cp_jni_version
.protected cp_jni_version
.type cp_jni_version,%function
cp_jni_version:
 ldr x9,[x0]
 ldr x9,[x9,#32]
 br x9
.size cp_jni_version,.-cp_jni_version
.global cp_thread_pointer
.type cp_thread_pointer,%function
cp_thread_pointer:
 mrs x0,tpidrro_el0
 ret
.size cp_thread_pointer,.-cp_thread_pointer
.section .note.GNU-stack,"",%progbits
''')
    (out/'bridges.c').write_text('''#include <stdint.h>
extern uint64_t cp_jni_length(void*,void*),cp_jni_version(void*);
__attribute__((visibility("protected"))) uint64_t bridge_length(void* e,void* c,void* a){(void)c;return cp_jni_length(e,a);}
__attribute__((visibility("protected"))) uint64_t bridge_version(void* e,void* c){(void)c;return cp_jni_version(e);}
''')
    (out/'host.c').write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
static _Thread_local unsigned bias,calls;
static uint64_t(*length)(void*,void*,void*),(*version)(void*,void*);
static uint32_t get_length(void* env,void* array){(void)env;calls++;return *(unsigned*)array+bias;}
static uint32_t get_version(void* env){(void)env;calls++;return 0x10006+bias;}
static void trap(int s,siginfo_t* info,void* context){(void)s;(void)info;uintptr_t pc=((ucontext_t*)context)->uc_mcontext.pc;_exit(*(uint32_t*)pc==0xd43800c0&&!calls?77:78);}
static void* worker(void* id){
 bias=(uintptr_t)id*97;calls=0;void* table[172]={0};table[4]=(void*)get_version;table[171]=(void*)get_length;void** env=table;
 for(unsigned i=0;i<128;i++)if(length(&env,0,&i)!=i+bias+7||version(&env,0)!=0x10006+bias)return (void*)1;
 return calls==256?0:(void*)2;
}
int main(int argc,char** argv){
 if(argc<2)return 2;void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
 length=dlsym(h,"bridge_length");version=dlsym(h,"bridge_version");if(!length||!version)return 4;
 if(argc>2){struct sigaction sa={0};sa.sa_sigaction=trap;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);sigaction(SIGTRAP,&sa,0);}
 if(worker(0))return 5;pthread_t threads[4];for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,worker,(void*)(uintptr_t)(i+1)))return 6;
 for(unsigned i=0;i<4;i++){void* r;if(pthread_join(threads[i],&r)||r)return 7;}dlclose(h);
 puts("JNI_SLOT_PASS calls=1280 thread_contexts=5 direct_BLR_and_tail_BR=1");return 0;
}
''')
    original=out/'original.so';provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-fPIC','-Wl,-z,max-page-size=16384',out/'jni.S',out/'bridges.c','-o',original)
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2',out/'host.c','-pthread','-ldl','-o',out/'host')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'host',path)
    baseline=execute(original);data=original.read_bytes();sig=lambda n:dict(arguments=['pointer']*n,result='u64')
    config=dict(schema=1,functions={
        'cp_jni_length':dict(signature=sig(2),calls=[dict(offset='0xc',target=dict(jni_slot=171),signature=sig(2))]),
        'cp_jni_version':dict(signature=sig(1),calls=[dict(offset='0x8',target=dict(jni_slot=4),signature=sig(1))])},
        thread_entries={'bridge_length':sig(3),'bridge_version':sig(2)})
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n');results=[]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
        path=out/f'protected-{i}.so';path.write_bytes(protected);actual=execute(path);assert actual==baseline
        report['execution']=actual;results.append(report);print(i,actual,flush=True)
    bad=copy.deepcopy(config);bad['functions']['cp_jni_length']['calls'][0].update(target=dict(jni_slot=4),signature=sig(1))
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        protected,_=calls.lab.protect(data,bad,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
    path=out/'wrong-slot.so';path.write_bytes(protected)
    p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'host'),str(path),'negative'],capture_output=True,text=True,timeout=120)
    assert p.returncode==77,(p.returncode,p.stderr)
    refusals=[]
    for name in ('slot','signature','fp','mrs'):
        bad=copy.deepcopy(config)
        call=bad['functions']['cp_jni_length']['calls'][0]
        if name=='slot':call['target']={'jni_slot':33}
        if name=='signature':call['signature']=sig(1)
        if name=='fp':call['signature']=dict(arguments=['f64'],result='u64')
        if name=='mrs':bad['functions']['cp_thread_pointer']=dict(signature=sig(0),calls=[])
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:calls.lab.protect(data,bad,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as error:refusals.append(dict(name=name,reason=str(error)))
            else:raise AssertionError('accepted '+name)
    from android.guard_injector import inject_guard
    prepared,_=inject_guard(data,provider.read_bytes(),platform='linux')
    prepared_path=out/'prepared.so';prepared_path.write_bytes(prepared)
    elf=calls.lab.cp.Elf(prepared);va,size=elf.symbol('cp_jni_length')
    payload_va=calls.lab.cp.align(max(s[3]+s[6] for s in elf.loads),16384)
    for name,target,stack in [('backend-unknown-slot',0x4a4e000000000084,0),('backend-jni-stack',0x4a4e000000000010,8)]:
        contract=out/(name+'.tsv');contract.write_text(f'CATPROTECT_CALL_ABI_V2\nENTRY 0\n{va+12:x} {stack:x} {target:x}\n')
        p=subprocess.run(list(map(str,[calls.lab.cp.BACKEND,prepared_path,hex(va),hex(size),hex(payload_va),'7',out/(name+'.bin'),'integer-call-lab-v1',contract])),capture_output=True,text=True,timeout=120)
        assert p.returncode==2 and 'invalid or duplicate lab ABI call site' in p.stderr,(name,p.returncode,p.stderr)
        refusals.append(dict(name=name,reason=p.stderr.strip()))
    frozen=ROOT/'build/android-milestones/A06-frozen-final/catprotect-arm64'
    # Archived backend comparison is separate from the current source-only
    # semantic/ABI gates above. Never substitute a current binary for that old one.
    if frozen.is_file():
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:calls.lab.protect(data,config,frozen,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as error:
                assert 'backend lacks typed entry planning' in str(error),str(error)
                refusals.append(dict(name='stale-backend',reason=str(error)))
            else:raise AssertionError('stale backend accepted JNI contracts')
    else:print('HISTORICAL_BACKEND_NOT_INCLUDED: current JNI execution/refusal gates completed',flush=True)
    (out/'results.json').write_text(json.dumps(dict(runs=results,refusals=refusals,wrong_slot_exit=77,other_mrs_supported=False,historical_backend_compared=frozen.is_file()),indent=2)+'\n')
    print('JNI_SLOT_INTEGRATION_PASS 3 layouts; C006 wrong-target before native call; TLS thread context unchanged')


if __name__=='__main__':main()
