#!/usr/bin/env python3
"""Scoped exported entries on host-owned threads that outlive the DSO."""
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
    out=ROOT/'build/android-milestones/A06-thread-entries';out.mkdir(parents=True,exist_ok=True)
    calls.fixtures(out)
    with (out/'calls.S').open('a') as file:
        file.write('''.text
.global cp_gateway
.protected cp_gateway
.type cp_gateway,%function
cp_gateway:
 stp x29,x30,[sp,#-16]!
 bl helper_gateway
 add x0,x0,#5
 ldp x29,x30,[sp],#16
 ret
.size cp_gateway,.-cp_gateway
''')
    (out/'bridges.c').write_text(r'''
#include <stdint.h>
#define API __attribute__((visibility("protected")))
extern uint64_t cp_callback(uint64_t),helper16(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
struct pair{uint64_t a,b;};struct triple{uint64_t a,b,c;};
extern struct pair cp_paircall(uint64_t,uint64_t);extern struct triple cp_sretcall(uint64_t,uint64_t);
static int(*observe)(void);static uint64_t(*nested)(uint64_t);
API void set_bridges(int(*check)(void),uint64_t(*entry)(uint64_t)){observe=check;nested=entry;}
API uint64_t bridge_one(uint64_t x){if(observe&&observe())return 999;return cp_callback(x);}
API uint64_t bridge_nested(uint64_t x){if(observe&&observe())return 998;return nested(x)+7;}
API uint64_t helper_gateway(uint64_t x){return nested(x)+2;}
extern uint64_t cp_gateway(uint64_t);
API uint64_t bridge_active(uint64_t x){return cp_gateway(x);}
API uint64_t bridge16(uint64_t a0,uint64_t a1,uint64_t a2,uint64_t a3,uint64_t a4,uint64_t a5,uint64_t a6,uint64_t a7,uint64_t a8,uint64_t a9,uint64_t a10,uint64_t a11,uint64_t a12,uint64_t a13,uint64_t a14,uint64_t a15){
 return helper16(a0,a1,a2,a3,a4,a5,a6,a7,a8,a9,a10,a11,a12,a13,a14,a15);
}
API struct pair bridge_pair(uint64_t a,uint64_t b){return cp_paircall(a,b);}
API struct triple bridge_sret(uint64_t a,uint64_t b){return cp_sretcall(a,b);}
__attribute__((visibility("hidden"))) uint64_t hidden_entry(uint64_t x){return x;}
''')
    (out/'host.c').write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <link.h>
static int found(struct dl_phdr_info* info,size_t size,void* name){(void)size;return strcmp(info->dlpi_name,name)==0;}
static int loaded(char* name){return dl_iterate_phdr(found,name);}
struct status{uintptr_t low,high,floor,checkpoint;uint64_t budget,reserve;unsigned depth,max_depth;};
static int(*get_status)(struct status*),(*reg)(uint64_t,unsigned,uint64_t);
static pthread_barrier_t barrier;static unsigned stop,failures[4];
static uint64_t(*one)(uint64_t),(*nested)(uint64_t);
static uint64_t(*active)(uint64_t),(*probe)(void*,uint64_t);
static _Thread_local unsigned expected_depth;
static uint64_t(*many)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
struct pair{uint64_t a,b;};struct triple{uint64_t a,b,c;};
static struct pair(*pair)(uint64_t,uint64_t);static struct triple(*triple)(uint64_t,uint64_t);
static int observe(void){struct status s;return get_status&&(get_status(&s)||s.depth!=expected_depth);}
static unsigned check(unsigned count,int borrowed){
 for(unsigned i=0;i<count;i++){
  uint64_t x=UINT64_C(0x8000000100000005)+i,y=i*97;
  struct pair p=pair(x,y);struct triple t=triple(x,y);
  if(one(x)!=x*3+27||nested(x)!=x*3+34||p.a!=x+7||p.b!=(y^0x55)||t.a!=x||t.b!=y||t.c!=x+y)return 1;
  uint64_t expected=33;for(unsigned k=0;k<16;k++)expected+=(x+k)*(k+1);
  if(many(x,x+1,x+2,x+3,x+4,x+5,x+6,x+7,x+8,x+9,x+10,x+11,x+12,x+13,x+14,x+15)!=expected)return 2;
  if(probe((void*)one,x))return 4;
  expected_depth=1;uint64_t result=active(x);expected_depth=0;if(result!=x*3+34)return 5;
  struct status s;if(get_status){int result=get_status(&s);if(borrowed?result!=0:result!=-2)return 3;}
 }
 return 0;
}
static void* worker(void* p){unsigned id=(uintptr_t)p;for(;;){pthread_barrier_wait(&barrier);if(stop)break;failures[id]=check(64,0);pthread_barrier_wait(&barrier);}return 0;}
int main(int argc,char** argv){
 if(argc!=2)return 2;pthread_barrier_init(&barrier,0,5);pthread_t threads[4];
 for(unsigned i=0;i<4;i++)if(pthread_create(threads+i,0,worker,(void*)(uintptr_t)i))return 3;
 for(unsigned round=0;round<3;round++){
  if(loaded(argv[1]))return 12;
  void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());return 4;}
  if(!loaded(argv[1]))return 13;
  get_status=dlsym(h,"catprotect_stack_status");reg=dlsym(h,"catprotect_stack_register");
  one=dlsym(h,"bridge_one");nested=dlsym(h,"bridge_nested");many=dlsym(h,"bridge16");pair=dlsym(h,"bridge_pair");triple=dlsym(h,"bridge_sret");
  active=dlsym(h,"bridge_active");probe=dlsym(h,"cp_probe");
  void(*set)(int(*)(void),uint64_t(*)(uint64_t))=dlsym(h,"set_bridges");
  if(!set||!one||!nested||!many||!pair||!triple||!active||!probe)return 5;set(observe,one);
  struct status before={0},after={0};
  if(reg&&(reg(1024*1024,5,32768)||get_status(&before)))return 6;
  if(check(64,1))return 7;
  if(get_status&&(get_status(&after)||memcmp(&before,&after,sizeof before)))return 8;
  pthread_barrier_wait(&barrier);pthread_barrier_wait(&barrier);
  for(unsigned i=0;i<4;i++)if(failures[i]){fprintf(stderr,"worker failure=%u\n",failures[i]);return 9;}
  unsigned* registry=dlsym(h,"catprotect_stack_registry");
  if(registry){unsigned used=0;for(unsigned i=0;i<128;i++)used+=registry[i*16]!=0;if(used!=1)return 10;}
  if(dlclose(h))return 11; // all four foreign threads remain alive here
  if(loaded(argv[1]))return 14;
 }
 stop=1;pthread_barrier_wait(&barrier);for(unsigned i=0;i<4;i++)pthread_join(threads[i],0);
 puts("THREAD_ENTRY_PASS calls=6720 foreign_threads=4 unloads=3");return 0;
}
''')
    original=out/'original.so';provider=out/'provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-fPIC','-Wl,-z,max-page-size=16384',out/'calls.S',out/'bridges.c','-o',original)
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-O2','-fPIC','-mno-outline-atomics','-fno-stack-protector',
        '-fno-unwind-tables','-fno-asynchronous-unwind-tables','-Wall','-Wextra','-Werror',
        '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic',ROOT/'android/runtime/stack_guard.c','-o',provider)
    run('aarch64-linux-gnu-gcc','-O2',out/'host.c','-pthread','-ldl','-o',out/'host')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'host',path)
    baseline=execute(original);data=original.read_bytes();config=calls.config_for(data)
    sig=lambda n,result='u64':dict(arguments=['u64']*n,result=result)
    config['functions']['cp_gateway']=dict(signature=sig(1),calls=[dict(offset='0x4',target='helper_gateway',signature=sig(1))])
    config['thread_entries']={name:sig(n) for name,n in [('bridge_one',1),('bridge_nested',1),('bridge16',16),('bridge_active',1)]}
    config['thread_entries'].update(bridge_pair=sig(2,'pair_u64'),bridge_sret=dict(**sig(2,'sret'),sret_size=24))
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n')
    results=[]
    for i in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
        path=out/f'protected-{i}.so';path.write_bytes(protected)
        actual=execute(path);assert actual==baseline
        report['execution']=actual;results.append(report);print(i,actual,flush=True)
    refusals=[]
    for name in ('empty','fp','hidden','missing','overlap'):
        bad=copy.deepcopy(config)
        if name=='empty':bad['thread_entries']={}
        if name=='fp':bad['thread_entries']['bridge_one']['arguments']=['f64']
        if name=='hidden':bad['thread_entries']['hidden_entry']=sig(1)
        if name=='missing':bad['thread_entries']['absent']=sig(1)
        if name=='overlap':bad['thread_entries']['cp_callback']=sig(1)
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:calls.lab.protect(data,bad,calls.lab.cp.BACKEND,Path(tmp),stack_provider=provider.read_bytes(),platform='linux')
            except ValueError as error:refusals.append(dict(name=name,reason=str(error)))
            else:raise AssertionError('accepted '+name)
    (out/'results.json').write_text(json.dumps(dict(baseline=baseline,runs=results,refusals=refusals),indent=2)+'\n')
    print('THREAD_ENTRY_INTEGRATION_PASS 3 layouts; stack args, pair/sret, nested policy, foreign thread unload')


if __name__=='__main__':main()
