#!/usr/bin/env python3
"""Protected TLS destructors, key reuse, repeated passes and stable identities."""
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
    out=ROOT/'build/android-milestones/A06-tls-destructors';out.mkdir(parents=True,exist_ok=True)
    calls.fixtures(out)
    source=r'''
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sched.h>
#include <errno.h>
extern uint64_t cp_callback(uint64_t),cp_recursive(uint64_t);
static pthread_key_t current_key;
static _Atomic unsigned failures,callbacks,ready;
static int(*observe)(void);
void set_observer(int(*function)(void)){observe=function;}
static void dtor_a(void* value){
 uintptr_t n=(uintptr_t)value;
 if(!n||n>3||(observe&&observe())||cp_callback(n)!=n*3+27)atomic_fetch_add(&failures,1);
 atomic_fetch_add(&callbacks,1);
 if(n>1&&pthread_setspecific(current_key,(void*)(n-1)))atomic_fetch_add(&failures,1);
}
static void dtor_b(void* value){
 if(value!=(void*)3||(observe&&observe())||cp_recursive(3)!=9)atomic_fetch_add(&failures,1);
 atomic_fetch_add(&callbacks,1);
}
static void* worker(void* argument){
 if(pthread_setspecific(current_key,(void*)3))return (void*)1;
 uintptr_t mode=(uintptr_t)argument;
 if(mode==1)pthread_exit((void*)73);
 if(mode==2){atomic_store(&ready,1);for(;;){pthread_testcancel();sched_yield();}}
 return (void*)73;
}
static void* key_churn(void* unused){
 (void)unused;
 for(unsigned i=0;i<32;i++){pthread_key_t key;if(pthread_key_create(&key,dtor_a)||pthread_key_delete(key))return (void*)1;}
 return 0;
}
int run_tls(unsigned count){
 atomic_store(&failures,0);atomic_store(&callbacks,0);
 pthread_t churn[16];for(unsigned i=0;i<16;i++)if(pthread_create(churn+i,0,key_churn,0))return 11;
 for(unsigned i=0;i<16;i++){void* r;if(pthread_join(churn[i],&r)||r)return 12;}
 for(unsigned mode=0;mode<3;mode++)for(unsigned i=0;i<count;i++){
  pthread_t t;void* result;atomic_store(&ready,0);
  if(pthread_key_create(&current_key,i%2?dtor_b:dtor_a))return 1;
  if(pthread_create(&t,0,worker,(void*)(uintptr_t)mode))return 2;
  if(mode==2){while(!atomic_load(&ready))sched_yield();if(pthread_cancel(t))return 3;}
  if(pthread_join(t,&result)||result!=(mode==2?PTHREAD_CANCELED:(void*)73))return 4;
  if(pthread_key_delete(current_key))return 5;
 }
 if(pthread_key_create(&current_key,dtor_a))return 6;
 pthread_t threads[16];for(unsigned i=0;i<16;i++)if(pthread_create(threads+i,0,worker,0))return 7;
 for(unsigned i=0;i<16;i++){void* r;if(pthread_join(threads[i],&r)||r!=(void*)73)return 8;}
 if(pthread_key_delete(current_key))return 9;
 for(unsigned i=0;i<160;i++){pthread_key_t key;if(pthread_key_create(&key,0)||pthread_key_delete(key))return 10;}
 return atomic_load(&failures)||atomic_load(&callbacks)!=(count/2*4*3+48);
}
'''
    source+='\n'.join(f'static void unique_{i}(void* v){{(void)v;atomic_fetch_add(&failures,{i+1});}}' for i in range(127))
    source+='\nstatic void(*const unique_functions[])(void*)={'+','.join(f'unique_{i}' for i in range(127))+'};\n'
    source+=r'''
int run_capacity(void){
 for(unsigned i=0;i<127;i++){
  pthread_key_t key;int error=pthread_key_create(&key,unique_functions[i]);
  if(i==126)return error==EAGAIN?0:1;
  if(error||pthread_key_delete(key))return 2;
 }
 return 3;
}
'''
    (out/'tls.c').write_text(source)
    (out/'tls-host.c').write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <link.h>
#include <string.h>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
struct status{uintptr_t low,high,floor,checkpoint;uint64_t budget,reserve;unsigned depth,max_depth;};
static int(*get_status)(struct status*);
static int observe(void){struct status s;return get_status&&(get_status(&s)||s.depth||s.max_depth!=8);}
static int loaded_callback(struct dl_phdr_info* info,size_t n,void* name){(void)n;return strcmp(info->dlpi_name,name)==0;}
static int loaded(char* name){return dl_iterate_phdr(loaded_callback,name);}
static void trap(int signal,siginfo_t* info,void* context){(void)signal;(void)info;_exit(*(uint32_t*)((ucontext_t*)context)->uc_mcontext.pc==0xd43800e0?77:78);}
int main(int argc,char** argv){
 if(argc<2)return 2;struct sigaction sa={0};sa.sa_sigaction=trap;sa.sa_flags=SA_SIGINFO;sigemptyset(&sa.sa_mask);sigaction(SIGTRAP,&sa,0);
 for(unsigned round=0;round<2;round++){
  if(loaded(argv[1]))return 13;
  pthread_key_t dummy;if(pthread_key_create(&dummy,0))return 3;
  void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 4;}
  if(round&&pthread_key_delete(dummy))return 5; // user key below provider key
  get_status=dlsym(h,"catprotect_stack_status");
  void(*set)(int(*)(void))=dlsym(h,"set_observer");int(*test)(unsigned)=dlsym(h,"run_tls");int(*capacity)(void)=dlsym(h,"run_capacity");
  if(!set||!test||!capacity)return 6;set(argc>2?0:observe);int error=test(160);if(error){fprintf(stderr,"TLS error=%d\n",error);return 7;}
  if(get_status&&capacity())return 8;
  unsigned* registry=dlsym(h,"catprotect_stack_registry");if(registry){unsigned count=0;for(unsigned i=0;i<128;i++)count+=registry[i*16]!=0;if(count!=1)return 9;}
  if(dlclose(h)||loaded(argv[1]))return 10;if(!round&&pthread_key_delete(dummy))return 11;
 }
 puts("TLS_DTOR_PASS threads=1024 callbacks=2016 key_orders=2");return 0;
}
''')
    original=out/'original.so';provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-fPIC','-pthread','-Wl,-z,max-page-size=16384',out/'calls.S',out/'tls.c','-o',original)
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2',out/'tls-host.c','-pthread','-ldl','-o',out/'tls-host')
    (out/'identity.c').write_text(r'''
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
typedef void(*destructor)(void*);
extern int catprotect_pthread_key_create(pthread_key_t*,destructor);
int __real_pthread_key_create(pthread_key_t*,destructor);
static destructor captured;static unsigned fail_native,a,b,d;
int __wrap_pthread_key_create(pthread_key_t* key,destructor fn){captured=fn;return fail_native?EAGAIN:__real_pthread_key_create(key,fn);}
static void fa(void* v){if(v==(void*)17)a++;}
static void fb(void* v){if(v==(void*)19)b++;}
static void fc(void* v){(void)v;}
static void fd(void* v){if(v==(void*)23)d++;}
int main(void){
 pthread_key_t ka,kb,kd;
 if(catprotect_pthread_key_create(&ka,fa))return 1;destructor old=captured;
 if(pthread_key_delete(ka)||catprotect_pthread_key_create(&kb,fb))return 2;
 if(ka!=kb||old==captured)return 3;destructor current=captured;
 old((void*)17);current((void*)19);if(a!=1||b!=1)return 4;
 fail_native=1;if(catprotect_pthread_key_create(&kd,fc)!=EAGAIN)return 5;destructor failed=captured;
 fail_native=0;if(catprotect_pthread_key_create(&kd,fd)||captured!=failed)return 6;
 captured((void*)23);if(d!=1)return 7;
 if(pthread_key_delete(kb)||pthread_key_delete(kd))return 8;
 if(catprotect_pthread_key_create(&kd,0)||captured)return 9;
 if(pthread_key_delete(kd))return 10;
 puts("TLS_IDENTITY_PASS deleted_key_reused=1 stale_callback_preserved=1 failed_create_reclaimed=1");return 0;
}
''')
    run('aarch64-linux-gnu-gcc','-O2','-pthread',out/'identity.c',ROOT/'android/runtime/stack_guard.c',
        '-Wl,--wrap=pthread_key_create','-o',out/'identity')
    identity=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'identity');print(identity,flush=True)
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'tls-host',path)
    baseline=execute(original);data=original.read_bytes();config=calls.config_for(data)
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n');results=[]
    for combined in (False,True):
        for layout in range(3):
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),
                    stack_provider=provider.read_bytes(),platform='linux',auto_pthread=combined,auto_tls=True)
            path=out/f'protected-{int(combined)}-{layout}.so';path.write_bytes(protected)
            actual=execute(path);assert actual==baseline
            report.update(execution=actual,combined_auto_pthread=combined);results.append(report);print(combined,layout,actual,flush=True)
    refusals=[]
    for combined in (False,True):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,_=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux',auto_pthread=combined)
        path=out/f'no-tls-{int(combined)}.so';path.write_bytes(protected)
        p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'tls-host'),str(path),'negative'],capture_output=True,text=True,timeout=180)
        assert p.returncode==77,(p.returncode,p.stderr)
        refusals.append(dict(name='missing-tls-hook',combined_auto_pthread=combined,exit_code=p.returncode))
    absent=out/'no-import.so';run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-Wl,-z,max-page-size=16384',out/'calls.S','-o',absent)
    from android.guard_injector import inject_guard
    try:inject_guard(absent.read_bytes(),provider.read_bytes(),platform='linux',auto_tls=True)
    except ValueError as error:
        assert 'requires a pthread_key_create import' in str(error)
        refusals.append(dict(name='absent-key-import',reason=str(error)))
    else:raise AssertionError('TLS flag accepted no intercepted slots')
    (out/'results.json').write_text(json.dumps(dict(baseline=baseline,runs=results,identity=identity,refusals=refusals),indent=2)+'\n')
    print('TLS_DESTRUCTOR_INTEGRATION_PASS 6 layouts; return/exit/cancel, repeated passes, key reuse/order, capacity')


if __name__=='__main__':main()
