#!/usr/bin/env python3
"""Registered-thread budget, pre-frame faults and registry lifetime on AArch64."""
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
    out=ROOT/'build/android-milestones/A06-thread-budget';out.mkdir(parents=True,exist_ok=True)
    calls.fixtures(out)
    with (out/'calls.S').open('a') as file:
        file.write('''.text
.global guard_control
.protected guard_control
.type guard_control,%function
guard_control:
 stp x29,x30,[sp,#-16]!
 bl guard_control_helper
 add x0,x0,#3
 ldp x29,x30,[sp],#16
 ret
.size guard_control,.-guard_control
''')
    (out/'control.c').write_text('''#include "stack_guard.h"
#include <errno.h>
__attribute__((visibility("protected"))) unsigned long guard_control_helper(void){
 struct catprotect_stack_status status;
 if(catprotect_stack_status(&status)||status.depth!=1)return 900;
 if(catprotect_stack_register(2*1024*1024,8,16384)!=-EBUSY)return 901;
 if(catprotect_stack_unregister()!=-EBUSY)return 902;
 return 33;
}
extern unsigned long cp_leaf(unsigned long);
__attribute__((visibility("protected"))) unsigned long business_startup_result;
static unsigned long* shutdown_sink;
__attribute__((visibility("protected"))) void set_shutdown_sink(unsigned long* sink){shutdown_sink=sink;}
__attribute__((constructor)) static void business_startup(void){business_startup_result=cp_leaf(9);}
__attribute__((destructor)) static void business_shutdown(void){if(shutdown_sink)*shutdown_sink=cp_leaf(3);}
''')
    original=out/'original.so'
    run('aarch64-linux-gnu-gcc','-shared','-O2','-pthread','-I'+str(ROOT/'android/runtime'),'-Wl,-z,max-page-size=16384',out/'calls.S',out/'control.c',ROOT/'android/runtime/stack_guard.c','-o',original)
    (out/'capture.S').write_text('''.text
.global capture_call
.type capture_call,%function
capture_call:
 stp x29,x30,[sp,#-16]!
 mov x9,sp
 str x9,[x2]
 mov x16,x0
 mov x0,x1
 blr x16
 ldp x29,x30,[sp],#16
 ret
.section .note.GNU-stack,"",%progbits
''')
    with (out/'capture.S').open('a') as file:
        file.write('''.text
.global capture_misaligned
.type capture_misaligned,%function
capture_misaligned:
 stp x29,x30,[sp,#-16]!
 sub sp,sp,#8
 mov x9,sp
 str x9,[x2]
 mov x16,x0
 mov x0,x1
 blr x16
 add sp,sp,#8
 ldp x29,x30,[sp],#16
 ret
''')
    (out/'budget.c').write_text(r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>
#include <sys/syscall.h>
typedef uint64_t(*fn)(uint64_t);
static int(*reg)(uint64_t,unsigned,uint64_t),(*unreg)(void);
struct status{uintptr_t low,high,floor,checkpoint;uint64_t budget,reserve;unsigned depth,max_depth;};
static int(*get_status)(struct status*);
struct slot{unsigned tid,depth;uintptr_t low,high,floor;uint64_t max_depth;uintptr_t anchor;uint64_t budget,reserve;};
static struct slot*table;static fn reentry,callback;
static uint64_t(*control)(void);
static uintptr_t captured;static unsigned expected_level;static int expect_absent;
static volatile uint64_t* canary;
static int physical_case;
extern uint64_t capture_call(fn,uint64_t,uintptr_t*);
extern uint64_t capture_misaligned(fn,uint64_t,uintptr_t*);
static void trap(int signo,siginfo_t*info,void*context){
 (void)info;ucontext_t*uc=context;uintptr_t sp=uc->uc_mcontext.sp,pc=uc->uc_mcontext.pc;
 unsigned word=*(unsigned*)pc;unsigned tid=(unsigned)syscall(SYS_gettid);struct slot*s=0;
 for(unsigned i=0;i<128;i++)if(table[i].tid==tid)s=table+i;
 if(signo!=SIGTRAP||word!=0xd43800e0U)_exit(91);
 if(sp!=captured-(135984+80)*expected_level)_exit(92);
 if(canary&&*canary!=UINT64_C(0xa5a5a5a5a5a5a5a5))_exit(95);
 if(expect_absent){if(s)_exit(93);}else if(!s||sp<s->low||sp>s->high)_exit(94);
 static const char message[]="GUARD_PRE_FRAME_TRAP verified\n";
 write(1,message,sizeof(message)-1);_exit(77);
}
static void install_trap(void){
 stack_t alt={0};alt.ss_sp=malloc(65536);alt.ss_size=65536;if(!alt.ss_sp||sigaltstack(&alt,0))exit(20);
 struct sigaction action={0};action.sa_sigaction=trap;action.sa_flags=SA_SIGINFO|SA_ONSTACK;
 sigemptyset(&action.sa_mask);if(sigaction(SIGTRAP,&action,0))exit(21);
}
static void* small_worker(void*unused){
 (void)unused;install_trap();if(reg(physical_case?64*1024*1024:2*1024*1024,physical_case?128:8,16384))_exit(22);
 struct status s;if(get_status(&s)||s.high-s.low!=(physical_case?524288:131072))_exit(23);
 if(physical_case&&s.floor!=s.low+16384)_exit(25);
 capture_call(physical_case?reentry:callback,physical_case?1000:1,&captured);_exit(24);
}
static void* lifetime_worker(void*unused){
 (void)unused;if(reg(2*1024*1024,8,16384))return (void*)1;
 struct status s;if(get_status(&s)||s.depth)return (void*)2;
 // Intentionally omit unregister: the pthread-key destructor must release it.
 return 0;
}
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static unsigned ready,allowed,full;static int release_workers;
static void* capacity_worker(void*unused){
 (void)unused;int result=reg(2*1024*1024,8,16384);
 pthread_mutex_lock(&lock);if(result==0)allowed++;else if(result==-28)full++;else _exit(30);
 ready++;pthread_cond_broadcast(&changed);while(!release_workers)pthread_cond_wait(&changed,&lock);
 pthread_mutex_unlock(&lock);return 0;
}
int main(int argc,char**argv){
 if(argc!=3)return 2;void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 3;}
 reg=dlsym(h,"catprotect_stack_register");unreg=dlsym(h,"catprotect_stack_unregister");
 get_status=dlsym(h,"catprotect_stack_status");table=dlsym(h,"catprotect_stack_registry");
 reentry=dlsym(h,"cp_reentry");callback=dlsym(h,"cp_callback");if(!reg||!unreg||!get_status||!table||!reentry||!callback)return 4;
 control=dlsym(h,"guard_control");if(!control)return 17;
 uint64_t*startup=dlsym(h,"business_startup_result");if(!startup||*startup!=34)return 19;
 void(*set_sink)(uint64_t*)=dlsym(h,"set_shutdown_sink");if(!set_sink)return 26;
 const char*mode=argv[2];
 if(!strcmp(mode,"positive")){
  if(reg(0,8,16384)!=-22||reg(2*1024*1024,0,16384)!=-22||reg(2*1024*1024,129,16384)!=-22||reg(2*1024*1024,8,0)!=-22||get_status(0)!=-22)return 16;
  if(reg(2*1024*1024,4,16384))return 5;
  if(control()!=36)return 18;
  for(unsigned i=0;i<100;i++){if(reentry(3)!=14||callback(i)!=i*3+27)return 6;struct status s;if(get_status(&s)||s.depth)return 7;}
  if(reg(3*135984+16384+2048,32,16384)||reentry(2)!=11)return 8;
  if(reg(2*1024*1024,8,16384))return 9;
  pthread_attr_t attr;pthread_attr_init(&attr);pthread_attr_setstacksize(&attr,131072);
  for(unsigned i=0;i<160;i++){pthread_t t;void*result;if(pthread_create(&t,&attr,lifetime_worker,0)||pthread_join(t,&result)||result)return 10;}
  unsigned live=0;for(unsigned i=0;i<128;i++)live+=table[i].tid!=0;if(live!=1)return 11;
  pthread_t threads[129];for(unsigned i=0;i<129;i++)if(pthread_create(threads+i,&attr,capacity_worker,0))return 12;
  pthread_mutex_lock(&lock);while(ready<129)pthread_cond_wait(&changed,&lock);
  if(allowed!=127||full!=2)_exit(31);release_workers=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&lock);
  for(unsigned i=0;i<129;i++)if(pthread_join(threads[i],0))return 13;
  pthread_attr_destroy(&attr);if(unreg())return 14;
  if(reg(2*1024*1024,8,16384))return 27; // Business destructor still needs admission.
  uint64_t shutdown=0;set_sink(&shutdown);if(dlclose(h)||shutdown!=16)return 15;
  puts("THREAD_BUDGET_PASS calls=202 tls_cleanup_threads=160 capacity_success=127 capacity_refusals=2");return 0;
 }
 install_trap();
 if(!strcmp(mode,"unregistered")){if(unreg())return 40;expect_absent=1;capture_call(callback,1,&captured);}
 else if(!strcmp(mode,"depth")){if(reg(2*1024*1024,4,16384))return 41;expected_level=4;capture_call(reentry,4,&captured);}
 else if(!strcmp(mode,"bytes")){if(reg(3*135984+16384+2048,32,16384))return 42;expected_level=3;capture_call(reentry,3,&captured);}
 else if(!strcmp(mode,"callback")){if(reg(2*1024*1024,1,16384))return 43;expected_level=1;capture_call(callback,1,&captured);}
 else if(!strcmp(mode,"unaligned")){capture_misaligned(callback,1,&captured);}
 else if(!strcmp(mode,"small")||!strcmp(mode,"physical")){
  physical_case=!strcmp(mode,"physical");if(physical_case)expected_level=3;
  void* memory=0;if(posix_memalign(&memory,4096,2*1024*1024))return 46;memset(memory,0xa5,2*1024*1024);
  void*stack=(char*)memory+256*1024;canary=(uint64_t*)((char*)stack-8);
  pthread_attr_t attr;pthread_attr_init(&attr);if(pthread_attr_setstack(&attr,stack,physical_case?524288:131072))return 47;
  pthread_t t;if(pthread_create(&t,&attr,small_worker,0))return 44;pthread_join(t,0);
 }else return 45;
 return 99;
}
''')
    run('aarch64-linux-gnu-gcc','-O2',out/'budget.c',out/'capture.S','-pthread','-ldl','-o',out/'budget')
    data=original.read_bytes();config=calls.config_for(data)
    config['functions']={n:v for n,v in config['functions'].items() if n in ('cp_reentry','cp_callback','cp_leaf')}
    config['functions']['guard_control']=dict(signature=dict(arguments=[],result='u64'),calls=[
        dict(offset='0x4',target='guard_control_helper',signature=dict(arguments=[],result='u64'))])
    runs=[]
    for index in range(3):
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,Path(tmp))
        path=out/f'protected-{index}.so';path.write_bytes(protected)
        command=['qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'budget',path]
        actual=run(*command,'positive');print(index,actual,flush=True)
        negatives={}
        for mode in ('unregistered','depth','bytes','callback','small','physical','unaligned'):
            p=subprocess.run(list(map(str,[*command,mode])),capture_output=True,text=True,timeout=120)
            assert p.returncode==77,(mode,p.returncode,p.stdout,p.stderr)
            assert 'GUARD_PRE_FRAME_TRAP verified' in p.stdout
            negatives[mode]=dict(returncode=p.returncode,output=p.stdout.strip())
        runs.append(dict(report=report,positive=actual,negative=negatives))
    # Invalid/missing providers must be refused before emitting any payload.
    import struct
    cp=calls.lab.cp
    elf=cp.Elf(data)
    abi=next(s for s in elf.metadata.symbols if s['name']=='catprotect_stack_guard_abi')
    bad_abi=bytearray(data);struct.pack_into('<Q',bad_abi,elf.metadata.location(abi['value'],8),0)
    bad_size=bytearray(data)
    for section in elf.sections:
        if section[1] not in (2,11):continue
        strings_section=elf.sections[section[6]];strings=data[strings_section[4]:strings_section[4]+strings_section[5]]
        for off in range(section[4],section[4]+section[5],24):
            name=cp.SYM.unpack_from(data,off)[0]
            if strings[name:].split(b'\0',1)[0]==b'catprotect_stack_registry':struct.pack_into('<Q',bad_size,off+16,64)
    readonly=bytearray(data)
    relro=bytearray(data)
    registry=next(s for s in elf.metadata.symbols if s['name']=='catprotect_stack_registry')
    for index,p in enumerate(elf.phdrs):
        if p[0]==1 and p[3]<=registry['value']<p[3]+p[6]:
            row=p.copy();row[1]&=~2;cp.PH.pack_into(readonly,elf.header[5]+index*56,*row)
        if p[0]==0x6474e552:
            row=p.copy();row[3]=registry['value'];row[5]=0;row[6]=8192
            cp.PH.pack_into(relro,elf.header[5]+index*56,*row)
    no_provider=out/'no-provider.so'
    run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-Wl,-z,max-page-size=16384',out/'calls.S','-o',no_provider)
    provider_refusals={}
    simple=dict(schema=1,functions={n:v for n,v in config['functions'].items() if n!='guard_control'})
    for name,invalid in [('abi',bad_abi),('size',bad_size),('readonly',readonly),('relro',relro),('missing',no_provider.read_bytes())]:
        chosen=simple
        if name=='missing':
            missing_config=calls.config_for(invalid)
            chosen=dict(schema=1,functions={n:v for n,v in missing_config['functions'].items() if n in simple['functions']})
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            try:calls.lab.protect(invalid,chosen,cp.BACKEND,Path(tmp))
            except (ValueError,cp.Rejected) as error:provider_refusals[name]=str(error)
            else:raise AssertionError('invalid provider was accepted: '+name)
        expected={'abi':'ABI version','missing':'ABI version','size':'registry provider','readonly':'writable LOAD','relro':'RELRO'}[name]
        assert expected in provider_refusals[name],provider_refusals[name]
    (out/'results.json').write_text(json.dumps(dict(runs=runs,provider_refusals=provider_refusals,
        pre_frame_guard_word='0xd43800e0'),indent=2)+'\n')
    print('THREAD_BUDGET_INTEGRATION_PASS 3 layouts; 7 pre-frame denial cases; TLS cleanup and capacity')


if __name__=='__main__':main()
