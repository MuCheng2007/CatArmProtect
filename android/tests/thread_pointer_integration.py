#!/usr/bin/env python3
"""Native-thread TPIDR_EL0 semantics and a saved-canary mismatch gate."""
import copy
import os
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('calls',ROOT/'android/tests/call_integration.py')
calls=importlib.util.module_from_spec(spec);spec.loader.exec_module(calls)


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A07-thread-pointer';out.mkdir(parents=True,exist_ok=True)
    asm=['.text']
    def fn(name,body):
        asm.extend([f'.global {name}',f'.protected {name}',f'.type {name},%function',name+':',*body.splitlines(),f'.size {name},.-{name}'])
    fn('cp_tp','mrs x0,tpidr_el0\nret')
    fn('cp_tp_flags','cmp x0,#7\nmrs x9,tpidr_el0\ncset x0,eq\nret')
    fn('cp_tp_zr','mrs xzr,tpidr_el0\nmov x0,xzr\nret')
    fn('cp_tp_high','stp x28,x30,[sp,#-16]!\nmrs x28,tpidr_el0\nmov x0,x28\nldp x28,x30,[sp],#16\nret')
    fn('cp_canary_gate', '''stp x29,x30,[sp,#-32]!
mrs x9,tpidr_el0
ldr x10,[x9,#40]
str x10,[sp,#16]
cbz x0,1f
eor x10,x10,#1
str x10,[sp,#16]
1: mrs x9,tpidr_el0
ldr x10,[x9,#40]
ldr x11,[sp,#16]
cmp x10,x11
b.ne 2f
mov x0,#123
ldp x29,x30,[sp],#32
ret
2: bl cp_canary_fail''')
    # Other system registers and writes to TPIDR_EL0 must not acquire semantics.
    for name,word in [('cp_bad_ro',0xd53bd060),('cp_bad_counter',0xd53be040),('cp_bad_write',0xd51bd040)]:
        fn(name,f'.inst {word:#x}\nret')
    asm.append('.section .note.GNU-stack,"",%progbits')
    (out/'tp.S').write_text('\n'.join(asm)+'\n')
    (out/'bridge.c').write_text('''#include <stdint.h>
#include <unistd.h>
#include <stdlib.h>
extern uint64_t cp_tp(void),cp_tp_high(void),cp_tp_zr(void),cp_tp_flags(uint64_t),cp_canary_gate(uint64_t);
__attribute__((visibility("protected"))) void cp_canary_fail(void){if(!getenv("CP_TEST_RETURN"))_exit(77);}
__attribute__((visibility("protected"))) uint64_t bridge(unsigned kind,uint64_t x){
switch(kind){case 0:return cp_tp();case 1:return cp_tp_high();case 2:return cp_tp_zr();case 3:return cp_tp_flags(x);default:return cp_canary_gate(x);}}
''')
    (out/'host.c').write_text('''#define _GNU_SOURCE
#include <pthread.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
static void trap(int sig,siginfo_t* info,void* context){(void)sig;(void)info;uintptr_t pc=((ucontext_t*)context)->uc_mcontext.pc;_exit(*(uint32_t*)pc==0xd43800c0?78:79);}
static uint64_t(*bridge)(unsigned,uint64_t);
static pthread_barrier_t barrier;static uintptr_t pointers[5];
static void* worker(void* arg){unsigned id=(uintptr_t)arg;uintptr_t tp;__asm__ volatile("mrs %0,tpidr_el0":"=r"(tp));pointers[id]=tp;
pthread_barrier_wait(&barrier);
for(unsigned i=0;i<128;i++)if(bridge(0,0)!=tp||bridge(1,0)!=tp||bridge(2,0)!=0||bridge(3,i)!=(i==7)||bridge(4,0)!=123)return (void*)1;
return 0;}
int main(int argc,char** argv){void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 2;}bridge=dlsym(h,"bridge");if(!bridge)return 3;
if(argc>2){struct sigaction sa={0};sa.sa_sigaction=trap;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);sigaction(SIGTRAP,&sa,0);bridge(4,1);return 4;}
pthread_barrier_init(&barrier,0,5);pthread_t threads[4];for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,worker,(void*)(uintptr_t)(i+1)))return 5;
if(worker(0))return 6;for(unsigned i=0;i<4;i++){void* r;if(pthread_join(threads[i],&r)||r)return 7;}
for(unsigned i=0;i<5;i++)for(unsigned j=0;j<i;j++)if(!pointers[i]||pointers[i]==pointers[j])return 8;
puts("THREAD_POINTER_PASS checks=3200 distinct_live_threads=5 canary_normal=1");dlclose(h);return 0;}
''')
    original=out/'original.so';provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-fPIC','-Wl,-z,max-page-size=16384',out/'tp.S',out/'bridge.c','-o',original)
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2',out/'host.c','-pthread','-ldl','-o',out/'host')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'host',path)
    baseline=execute(original);data=original.read_bytes();sig=lambda n:dict(arguments=['u64']*n,result='u64')
    config=dict(schema=1,functions={n:dict(signature=sig(k),calls=[]) for n,k in [('cp_tp',0),('cp_tp_high',0),('cp_tp_zr',0),('cp_tp_flags',1),('cp_canary_gate',1)]},thread_entries={'bridge':sig(2)})
    elf=calls.lab.cp.Elf(data);va,size=elf.symbol('cp_canary_gate');off=elf.offset(va,size)
    branches=[i*4 for i,(w,) in enumerate(struct.iter_unpack('<I',data[off:off+size])) if w&0xfc000000==0x94000000]
    assert len(branches)==1
    config['functions']['cp_canary_gate']['calls']=[dict(offset=hex(branches[0]),target='cp_canary_fail',signature=dict(arguments=[],result='void'),noreturn=True)]
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n');results=[]
    paths=[original]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
        assert report['noreturn_calls']==1 and all(f.get('noreturn_contracts') and f.get('thread_pointer_read') for f in report['functions'])
        path=out/f'protected-{i}.so';path.write_bytes(protected);actual=execute(path);assert actual==baseline
        report['execution']=actual;results.append(report);paths.append(path);print(i,actual,flush=True)
    for path in paths:
        p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'host'),str(path),'fault'],capture_output=True,timeout=120)
        assert p.returncode==77,(path,p.returncode,p.stderr)
    for path in paths[1:]:
        p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'host'),str(path),'fault'],env=dict(os.environ,CP_TEST_RETURN='1'),capture_output=True,timeout=120)
        assert p.returncode==78,(path,p.returncode,p.stderr)
    refusals=[]
    for name in ('noreturn-type','noreturn-signature','missing-noreturn'):
        bad=copy.deepcopy(config);site=bad['functions']['cp_canary_gate']['calls'][0]
        if name=='noreturn-type':site['noreturn']=1
        if name=='noreturn-signature':site['signature']['result']='u64'
        if name=='missing-noreturn':del site['noreturn']
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:calls.lab.protect(data,bad,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as e:refusals.append(dict(name=name,reason=str(e)))
            else:raise AssertionError('accepted '+name)
    for name in ('cp_bad_ro','cp_bad_counter','cp_bad_write'):
        bad=dict(schema=1,functions={name:dict(signature=sig(0),calls=[])})
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:calls.lab.protect(data,bad,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as e:refusals.append(dict(name=name,reason=str(e)))
            else:raise AssertionError('accepted '+name)
    from android.guard_injector import inject_guard
    prepared,_=inject_guard(data,provider.read_bytes(),platform='linux');prepared_path=out/'prepared.so';prepared_path.write_bytes(prepared)
    elf=calls.lab.cp.Elf(prepared);va,size=elf.symbol('cp_canary_gate');target=elf.symbol('cp_canary_fail')[0]
    payload_va=calls.lab.cp.align(max(s[3]+s[6] for s in elf.loads),16384)
    for name,stack,flags in [('raw-flags',0,2),('raw-stack',8,1)]:
        contract=out/(name+'.tsv');contract.write_text(f'CATPROTECT_CALL_ABI_V3\nENTRY 0\n{va+branches[0]:x} {stack:x} {target:x} {flags:x}\n')
        p=subprocess.run(list(map(str,[calls.lab.cp.BACKEND,prepared_path,hex(va),hex(size),hex(payload_va),'7',out/(name+'.bin'),'integer-call-lab-v1',contract])),capture_output=True,text=True,timeout=120)
        assert p.returncode==2 and 'invalid or duplicate lab ABI call site' in p.stderr,(p.returncode,p.stderr)
        refusals.append(dict(name=name,reason=p.stderr.strip()))
    inspection=calls.lab.cp.inspect_bytes(data,[dict(symbol='cp_tp')],calls.lab.cp.BACKEND,out)
    assert not inspection['functions'][0]['eligible'] and 'thread context' in inspection['functions'][0]['reason']
    (out/'results.json').write_text(json.dumps(dict(runs=results,protected_checks=9600,distinct_live_threads=5,canary_mismatch_exits=[77]*4,unexpected_return_exits=[78]*3,refusals=refusals,formal_profile_enabled=False),indent=2)+'\n')
    print('THREAD_POINTER_INTEGRATION_PASS 3 layouts; flags/XZR/high GPR; mismatch exits=77; other MRS/MSR refused')


if __name__=='__main__':main()
