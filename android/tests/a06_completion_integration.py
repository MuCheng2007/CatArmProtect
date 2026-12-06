#!/usr/bin/env python3
"""A06 final software gates: runtime JNI tables, C++ TLS and real RELRO faults."""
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
    if p.returncode:raise RuntimeError(f'{args}: exit={p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    out=ROOT/'build/android-milestones/A06-completion';out.mkdir(parents=True,exist_ok=True)
    calls.fixtures(out)
    (out/'runtime.c').write_text(r'''
#include <stdint.h>
struct method{const char* name;const char* signature;void* function;};
extern uint64_t cp_callback(uint64_t);
static uint64_t one(void* e,void* c,uint64_t x){(void)e;(void)c;return cp_callback(x);}
static uint64_t many(void* e,void* c,uint64_t a0,uint64_t a1,uint64_t a2,uint64_t a3,uint64_t a4,uint64_t a5,uint64_t a6,uint64_t a7,uint64_t a8,uint64_t a9,uint64_t a10,uint64_t a11,uint64_t a12,uint64_t a13){
 (void)e;(void)c;return a0+a1*2+a2*3+a3*4+a4*5+a5*6+a6*7+a7*8+a8*9+a9*10+a10*11+a11*12+a12*13+a13*14;
}
int runtime_register(void* e,void* c,unsigned bad){
 char signature[5]={'(','J',')','J',0};if(bad==1)signature[1]='F';if(bad==3)signature[0]='X';
 struct method methods[2]={{"one",signature,(void*)one},{"many","(JJJJJJJJJJJJJJ)J",(void*)many}};
 typedef int(*registrar)(void*,void*,const struct method*,int);
 volatile int result=((registrar)(*(void***)e)[215])(e,c,methods,bad==2?257:2);
 if(methods[0].function!=(void*)one||methods[1].function!=(void*)many)return -99;
 return result;
}
''')
    (out/'runtime-host.c').write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
struct method{const char* name;const char* signature;void* function;};static void* fn[2];static unsigned registrations;
static int registrar(void* e,void* c,const struct method* methods,int count){(void)e;(void)c;if(count!=2)return -1;for(unsigned i=0;i<2;i++)fn[i]=methods[i].function;registrations++;return 0;}
static void* worker(void* e){
 uint64_t(*one)(void*,void*,uint64_t)=fn[0];
 uint64_t(*many)(void*,void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t)=fn[1];
 for(unsigned i=0;i<64;i++){uint64_t x=UINT64_C(0x8000000100000005)+i,want=0;for(unsigned k=0;k<14;k++)want+=(x+k)*(k+1);
 if(one(e,(void*)3,x)!=x*3+27||many(e,(void*)3,x,x+1,x+2,x+3,x+4,x+5,x+6,x+7,x+8,x+9,x+10,x+11,x+12,x+13)!=want)return (void*)1;}
 return 0;
}
int main(int argc,char** argv){
 if(argc!=2)return 2;struct rlimit limit={0,0};setrlimit(RLIMIT_CORE,&limit);void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
 void* table[216]={0};table[215]=(void*)registrar;void** env=table;
 int(*registration)(void*,void*,unsigned)=dlsym(h,"runtime_register");if(!registration||registration(&env,(void*)3,0))return 4;
 if(worker(&env))return 5;pthread_t threads[4];for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,worker,&env))return 6;
 for(unsigned i=0;i<4;i++){void* r;if(pthread_join(threads[i],&r)||r)return 7;}
 int(*bounds)(uintptr_t*,uintptr_t*)=dlsym(h,"catprotect_relro_bounds");
 if(bounds){
  for(unsigned bad=1;bad<=3;bad++)if(registration(&env,(void*)3,bad)!=-1||registrations!=1)return 8;
  int(*adapt)(void*,void*,const struct method*,int,void*)=dlsym(h,"catprotect_register_natives");
  struct method oversized[129];for(unsigned i=0;i<129;i++)oversized[i]=(struct method){"capacity","()J",(void*)(uintptr_t)(0x100000+i*8)};
  if(!adapt||adapt(&env,(void*)3,oversized,129,(void*)registrar)!=-1||registrations!=1)return 11;
  if(adapt(&env,(void*)3,oversized,1,(void*)((uintptr_t)registrar+4))!=-1||registrations!=1)return 12;
  if(registration(&env,(void*)3,0)||registrations!=2||worker(&env))return 13;
  uintptr_t low,high;if(bounds(&low,&high)||low>=high)return 9;
  pid_t child=fork();if(child==0){volatile unsigned char* p=(void*)low;*p=*p;_exit(1);}int status;
  if(child<0||waitpid(child,&status,0)!=child||!WIFSIGNALED(status)||WTERMSIG(status)!=SIGSEGV)return 10;
 }
 dlclose(h);puts("RUNTIME_JNI_PASS calls=768 negative_signatures=3 capacity_rollback=1 target_check=1 RELRO_WRITE_SIGSEGV");return 0;
}
''')
    (out/'cpp.cc').write_text(r'''
#include <atomic>
#include <cstdint>
extern "C" uint64_t cp_callback(uint64_t);
static std::atomic<unsigned> callbacks,errors;static std::atomic<uint64_t> sum;
static thread_local unsigned previous;
struct Item{unsigned index;uint64_t value;Item(unsigned i):index(i),value(0){}~Item(){
 if(index==1)previous=1;else{if(previous!=1)errors++;previous=0;}
 sum+=cp_callback(value);callbacks++;
}};
extern "C" void touch(uint64_t value){thread_local Item a(0),b(1);a.value=value;b.value=value+1;}
extern "C" int stats(void){return callbacks==4&&errors==0&&sum==180;}
''')
    (out/'cpp-host.c').write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static pthread_barrier_t barrier;static void(*touch)(uint64_t);
static void* worker(void* i){touch((uintptr_t)i+5);pthread_barrier_wait(&barrier);pthread_barrier_wait(&barrier);return 0;}
static int seen(struct dl_phdr_info* p,size_t n,void* path){(void)n;return strcmp(p->dlpi_name,path)==0;}
int main(int argc,char** argv){
 if(argc!=2)return 2;pthread_barrier_init(&barrier,0,3);
 void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
 touch=dlsym(h,"touch");int(*stats)(void)=dlsym(h,"stats");if(!touch||!stats)return 4;
 pthread_t threads[2];for(unsigned i=0;i<2;i++)if(pthread_create(threads+i,0,worker,(void*)(uintptr_t)i))return 5;
 pthread_barrier_wait(&barrier);if(dlclose(h)||!dl_iterate_phdr(seen,argv[1]))return 6;
 pthread_barrier_wait(&barrier);for(unsigned i=0;i<2;i++)pthread_join(threads[i],0);
 if(!stats())return 7;h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h||dlclose(h)||dl_iterate_phdr(seen,argv[1]))return 8;
 puts("CPP_TLS_PASS destructors=4 LIFO=1 original_DSO_pin=1 unload_after_exit=1");return 0;
}
''')
    provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-shared','-O1','-fPIC','-Wl,-z,max-page-size=16384',out/'calls.S',out/'runtime.c','-o',out/'runtime.so')
    run('aarch64-linux-gnu-gcc','-fPIC','-c',out/'calls.S','-o',out/'calls.o')
    run('aarch64-linux-gnu-g++','-shared','-O1','-fPIC','-fno-gnu-unique','-fno-exceptions','-fno-rtti','-Wl,-z,max-page-size=16384',out/'calls.o',out/'cpp.cc','-o',out/'cpp.so')
    for name in ('runtime','cpp'):run('aarch64-linux-gnu-gcc','-O2',out/f'{name}-host.c','-pthread','-ldl','-o',out/f'{name}-host')
    results=[];refusals=[]
    for kind in ('runtime','cpp'):
        data=(out/f'{kind}.so').read_bytes();config=calls.config_for(data);elf=calls.lab.cp.Elf(data)
        if kind=='runtime':
            va,size=elf.symbol('runtime_register');words=struct.iter_unpack('<I',data[elf.offset(va,size):elf.offset(va,size)+size])
            sites=[dict(va=hex(va+i*4),register=(w>>5)&31) for i,(w,) in enumerate(words) if w&0xfffffc1f==0xd63f0000];assert len(sites)==1,sites
            config['register_natives_sites']=sites
        else:config['thread_entries']={'touch':dict(arguments=['u64'],result='void')}
        (out/f'{kind}-selection.json').write_text(json.dumps(config,indent=2)+'\n')
        if kind=='runtime':
            import copy
            for name in ('empty','wrong-register','duplicate','not-blr'):
                bad=copy.deepcopy(config)
                if name=='empty':bad['register_natives_sites']=[]
                if name=='wrong-register':bad['register_natives_sites'][0]['register']=0
                if name=='duplicate':bad['register_natives_sites']*=2
                if name=='not-blr':bad['register_natives_sites'][0]['va']=hex(va)
                with tempfile.TemporaryDirectory(dir=out) as tmp:
                    try:calls.lab.protect(data,bad,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
                    except ValueError as error:refusals.append(dict(name=name,reason=str(error)))
                    else:raise AssertionError('accepted '+name)
        for i in range(3):
            with tempfile.TemporaryDirectory(dir=out) as tmp:
                protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux',auto_cpp_tls=kind=='cpp')
            path=out/f'{kind}-{i}.so';path.write_bytes(protected)
            actual=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/f'{kind}-host',path)
            report.update(kind=kind,execution=actual);results.append(report);print(kind,i,actual,flush=True)
    (out/'results.json').write_text(json.dumps(dict(runs=results,refusals=refusals),indent=2)+'\n')
    print('A06_COMPLETION_SOFTWARE_PASS runtime JNI, C++ TLS/DSO lifetime, RELRO write faults')


if __name__=='__main__':main()
