#!/usr/bin/env python3
"""Binary pthread import adaptation: workers never call the budget SDK."""
import importlib.util
import json
from pathlib import Path
import resource
import struct
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('calls',ROOT/'android/tests/call_integration.py')
calls=importlib.util.module_from_spec(spec);spec.loader.exec_module(calls)
from android.guard_injector import inject_guard


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=240)
    if p.returncode:raise RuntimeError(f'{args}: exit={p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A06-auto-pthread';out.mkdir(parents=True,exist_ok=True)
    calls.fixtures(out)
    (out/'workers.c').write_text(r'''
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sched.h>
extern uint64_t cp_callback(uint64_t),cp_recursive(uint64_t);
typedef int(*observer)(void);
struct work{observer check;unsigned mode;_Atomic int ready;};
#ifdef POINTER
static int(*volatile create_thread)(pthread_t*,const pthread_attr_t*,void*(*)(void*),void*)=pthread_create;
#else
#define create_thread pthread_create
#endif
static void* worker(void* p){
 struct work* w=p;
 if(w->check())return (void*)101;
 for(unsigned i=0;i<64;i++)if(cp_callback(i)!=i*3+27||cp_recursive(i%4)!=3+(i%4)*(i%4+1)/2)return (void*)102;
 if(w->check())return (void*)103;
 if(w->mode==1)pthread_exit((void*)73);
 if(w->mode==2){atomic_store(&w->ready,1);for(;;){pthread_testcancel();sched_yield();}}
 return (void*)73;
}
__attribute__((visibility("protected"))) int run_workers(observer check,unsigned mode,unsigned count){
 pthread_attr_t attr;if(pthread_attr_init(&attr))return 1;
 if(pthread_attr_setstacksize(&attr,mode==3?128*1024:2*1024*1024))return 2;
 for(unsigned i=0;i<count;i++){
  struct work w={check,mode,0};pthread_t thread;
  int error=create_thread(&thread,&attr,worker,&w);if(error)return 10+error;
  if(mode==2){while(!atomic_load(&w.ready))sched_yield();if(pthread_cancel(thread))return 3;}
  void* result;if(pthread_join(thread,&result))return 4;
  if(result!=(mode==2?PTHREAD_CANCELED:(void*)73))return 5;
 }
 pthread_attr_destroy(&attr);
 struct work w={check,0,0};pthread_t threads[16];
 for(unsigned i=0;i<16;i++)if(create_thread(threads+i,0,worker,&w))return 6;
 for(unsigned i=0;i<16;i++){void* result;if(pthread_join(threads[i],&result)||result!=(void*)73)return 7;}
 return 0;
}
''')
    (out/'auto-loader.c').write_text(r'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
struct status{uintptr_t low,high,floor,checkpoint;uint64_t budget,reserve;unsigned depth,max_depth;};
static int(*get_status)(struct status*);
static void trap(int signal,siginfo_t* info,void* context){
 (void)signal;(void)info;
 uintptr_t pc=((ucontext_t*)context)->uc_mcontext.pc;
 _exit(*(uint32_t*)pc==0xd43800e0?77:78);
}
static int observer(void){
 if(!get_status)return 0;
 struct status s;
 return get_status(&s)||s.depth||s.max_depth!=8||s.budget!=2*1024*1024||s.reserve!=16384||s.low>=s.high;
}
int main(int argc,char** argv){
 if(argc<2)return 2;unsigned mode=argc>2?atoi(argv[2]):0;
 struct sigaction action={0};action.sa_sigaction=trap;action.sa_flags=SA_SIGINFO;
 sigemptyset(&action.sa_mask);sigaction(SIGTRAP,&action,0);
 for(unsigned round=0;round<2;round++){
  void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
  get_status=dlsym(h,"catprotect_stack_status");
  if(mode==4)get_status=0; // Let the VM itself reject an unregistered worker.
  int(*workers)(int(*)(void),unsigned,unsigned)=dlsym(h,"run_workers");if(!workers)return 4;
  if(mode==3){int r=workers(observer,3,1);return r?r:5;}
  for(unsigned k=0;k<3;k++){int r=workers(observer,k,round?2:140);if(r){fprintf(stderr,"worker mode=%u error=%d\n",k,r);return 6;}}
  unsigned* registry=dlsym(h,"catprotect_stack_registry");
  if(registry){unsigned used=0;for(unsigned i=0;i<128;i++)if(registry[i*16])used++;if(used!=1)return 7;}
  if(dlclose(h))return 8;
 }
 puts("AUTO_PTHREAD_PASS threads=522 checks=66816");return 0;
}
''')
    provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2',out/'auto-loader.c','-ldl','-o',out/'auto-loader')
    (out/'create-failure.c').write_text(r'''
#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
#include "stack_guard.h"
extern int catprotect_pthread_create(pthread_t*,const pthread_attr_t*,void*(*)(void*),void*);
void* __real_malloc(size_t);void __real_free(void*);
static unsigned fail_alloc,allocations,releases,creates;
static pthread_t thread;static pthread_attr_t attr;
static void* entry(void* argument){return argument;}
void* __wrap_malloc(size_t size){if(fail_alloc)return 0;allocations++;return __real_malloc(size);}
void __wrap_free(void* value){releases++;__real_free(value);}
int __wrap_pthread_create(pthread_t* t,const pthread_attr_t* a,void*(*f)(void*),void* argument){
 if(t!=&thread||a!=&attr||!f||!argument)abort();creates++;return EAGAIN;
}
int main(void){
 fail_alloc=1;
 if(catprotect_pthread_create(&thread,&attr,entry,(void*)91)!=ENOMEM||creates||allocations||releases)return 1;
 fail_alloc=0;
 if(catprotect_pthread_create(&thread,&attr,entry,(void*)91)!=EAGAIN||creates!=1||allocations!=1||releases!=1)return 2;
 struct catprotect_stack_status s;if(catprotect_stack_status(&s)||s.depth)return 3;
 puts("PTHREAD_CREATE_FAILURE_PASS malloc=ENOMEM create=EAGAIN allocations=1 releases=1");return 0;
}
''')
    run('aarch64-linux-gnu-gcc','-O2','-pthread','-I'+str(ROOT/'android/runtime'),out/'create-failure.c',
        ROOT/'android/runtime/stack_guard.c','-Wl,--wrap=malloc,--wrap=free,--wrap=pthread_create','-o',out/'create-failure')
    creation_failure=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'create-failure')
    print(creation_failure,flush=True)
    command=lambda path,*extra:['qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'auto-loader',path,*extra]
    results=[];refusals=[]
    for variant,flags in [('plt',[]),('got',['-fno-plt']),('pointer',['-DPOINTER'])]:
        original=out/f'original-{variant}.so'
        run('aarch64-linux-gnu-gcc','-shared','-O2','-fPIC','-pthread','-Wl,-z,max-page-size=16384',*flags,
            out/'calls.S',out/'workers.c','-o',original)
        data=original.read_bytes();config=calls.config_for(data)
        baseline=run(*command(original));print(variant,'baseline',baseline,flush=True)
        elf=calls.lab.cp.Elf(data)
        types=sorted({r['type'] for r in elf.metadata.relocations if r['symbol'] and elf.metadata.symbols[r['symbol']]['name']=='pthread_create'})
        for layout in range(3):
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),
                    stack_provider=provider.read_bytes(),platform='linux',auto_pthread=True)
            path=out/f'{variant}-{layout}.so';path.write_bytes(protected)
            actual=run(*command(path));assert actual==baseline
            report.update(execution=actual,input_pthread_relocation_types=types)
            results.append(report);print(variant,layout,actual,flush=True)
        if variant=='plt':
            for name,enabled,mode in [('unregistered',False,4),('small-stack',True,3)]:
                with tempfile.TemporaryDirectory(dir=out) as tmp:
                    protected,_=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux',auto_pthread=enabled)
                path=out/f'negative-{name}.so';path.write_bytes(protected)
                p=subprocess.run(list(map(str,command(path,str(mode)))),capture_output=True,text=True,timeout=120,
                    preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_CORE,(0,0)))
                assert p.returncode==77,(name,p.returncode,p.stderr)
                refusals.append(dict(name=name,returncode=p.returncode))
            target=next(r for r in elf.metadata.relocations if r['symbol'] and elf.metadata.symbols[r['symbol']]['name']=='pthread_create')
            table=elf.metadata.tags[23] if target['format']=='JMPRELA' else elf.metadata.tags[7]
            offset=elf.metadata.location(table,24)
            while struct.unpack_from('<Q',data,offset)[0]!=target['target']:offset+=24
            for name,kind,addend in [('offset-import',target['type'],4),('narrow-pointer',258,0)]:
                bad=bytearray(data)
                struct.pack_into('<Qq',bad,offset+8,(target['symbol']<<32)|kind,addend)
                try:inject_guard(bad,provider.read_bytes(),platform='linux',auto_pthread=True)
                except ValueError as error:refusals.append(dict(name=name,reason=str(error)))
                else:raise AssertionError('accepted '+name)
    assert {257,1025,1026} <= {t for r in results for t in r['input_pthread_relocation_types']}
    no_pthread=out/'no-pthread.so'
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-Wl,-z,max-page-size=16384',out/'calls.S','-o',no_pthread)
    try:inject_guard(no_pthread.read_bytes(),provider.read_bytes(),platform='linux',auto_pthread=True)
    except ValueError as error:
        assert 'requires a pthread_create import' in str(error)
        refusals.append(dict(name='no-import',reason=str(error)))
    else:raise AssertionError('auto pthread accepted a DSO with no intercepted sites')
    (out/'results.json').write_text(json.dumps(dict(runs=results,refusals=refusals,
        creation_failure=creation_failure,automatic_registration_scope='target-pthread-create-only',external_jni_threads_registered=False),indent=2)+'\n')
    print('AUTO_PTHREAD_INTEGRATION_PASS 9 protected layouts; return, pthread_exit, cancellation, concurrent workers, reloads')


if __name__=='__main__':main()
