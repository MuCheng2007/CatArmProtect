#!/usr/bin/env python3
"""Execute VM returns-twice, interrupted contexts and signal-stack reentry."""
import json,sys,itertools,re,subprocess,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from a06_regression import source_identity
from a10_state_integration import run
from android.guest_eh import native_calls,target_name
from android.nonlocal_context import CALLS
import protect_call_lab as lab

SOURCE=r'''
#define _GNU_SOURCE
#include "nonlocal.h"
#include "stack_guard.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <sys/time.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#ifdef __ANDROID__
#include <android/log.h>
#define TRACE(s) __android_log_write(ANDROID_LOG_INFO,"CatProtect",s)
#else
#define TRACE(s) ((void)0)
#endif
#define FN extern "C" __attribute__((noinline,visibility("protected")))
#ifdef BASELINE
#undef sigsetjmp
#define sigsetjmp catprotect_sigsetjmp
#undef setjmp
#define setjmp catprotect_setjmp
#endif
static sigjmp_buf buffer;
static jmp_buf plain;
static volatile sig_atomic_t delivered,nesting,recovering;
static volatile uint64_t total;
static void (*peer_jump)(void*,uint64_t);
static void (*peer_arm)(void);
static volatile sig_atomic_t admission_probe;
extern "C" void catprotect_context_enter(void*);
extern "C" void arm_admission(){admission_probe=1;}
FN void testing_enter(void* frame){if(admission_probe){admission_probe=0;raise(SIGWINCH);}catprotect_context_enter(frame);}
FN uint64_t guest_leaf(uint64_t n){return (n*17)^0x1234;}
static void simple_handler(int n){delivered+=n==SIGUSR2;}
FN void bounce(uint64_t n){if(n&1){if(peer_jump)peer_jump(buffer,n);catprotect_siglongjmp(buffer,(int)n);}}
FN void peer_recover(uint64_t n){if(peer_jump)peer_jump(buffer,n);catprotect_siglongjmp(buffer,(int)n);}
FN void guest_peer_jump(void* destination,uint64_t n){catprotect_siglongjmp(*(sigjmp_buf*)destination,(int)n);}
FN uint64_t guest_set(uint64_t n){volatile uint64_t live=9;int j=sigsetjmp(buffer,1);if(!j){live=n+31;bounce(n);}return live+1000*(uint64_t)j;}
FN void plain_bounce(uint64_t n){catprotect_longjmp(plain,(int)n);}
FN uint64_t guest_plain(uint64_t n){volatile uint64_t live=7;int j=setjmp(plain);if(!j){live=n+21;plain_bounce(n);}return live+1000*(uint64_t)j;}
FN void guest_escape(uint64_t n){if(n>1)guest_escape(n-1);else catprotect_siglongjmp(buffer,37);}
FN uint64_t outside_escape(uint64_t n){int j=catprotect_sigsetjmp(buffer,1);if(!j)guest_escape(n);return j;}
FN void guest_handler(int number,siginfo_t* info,void* context){(void)context;if(!info||info->si_signo!=number)_exit(41);++delivered;total+=guest_leaf((uint64_t)number);if(nesting==1){nesting=2;raise(number);}if(recovering)peer_recover(29);}
FN uint64_t trigger(uint64_t n){for(uint64_t i=0;i<n;++i)raise(SIGWINCH);return delivered;}
FN uint64_t guest_signal(uint64_t n){return trigger(n)+guest_leaf(n);}
FN uint64_t guest_fault(uint64_t n){int j=sigsetjmp(buffer,1);if(j)return (uint64_t)j;recovering=1;return *(volatile uint64_t*)(uintptr_t)n;}
FN uint64_t guest_spin(uint64_t n){uint64_t x=13;for(uint64_t i=0;i<n;++i)x=(x+i)*3;return x;}
extern "C" int exercise();
extern "C" int cross_exercise(void(*peer)(void*,uint64_t),void(*arm)(void)){
 if(catprotect_stack_register(4194304,32,16384))return 31;peer_jump=peer;
 for(unsigned n=1;n<32;n+=2)if(guest_set(n)!=n+31+1000*(uint64_t)n)return 32;
 peer_arm=arm;if(exercise())return 35;peer_jump=nullptr;peer_arm=nullptr;unsigned frames,signals,buffers;
 if(catprotect_context_status(&frames,&signals,&buffers)||frames||signals)return 33;
 if(catprotect_stack_unregister())return 34;puts("A19_CROSS_DSO_PASS jumps=16 signal_jumps=16 alternate_jumps=8 interrupted_admissions=16 frames=0 scopes=0");return 0;
}
extern "C" void negative(unsigned which){
 if(catprotect_stack_register(4194304,32,16384))abort();
 if(which==1){guest_set(2);catprotect_siglongjmp(buffer,1);}
 sigjmp_buf unknown;catprotect_siglongjmp(unknown,1);
}
extern "C" int exercise(){
 TRACE("A19 start");
 if(catprotect_stack_register(4194304,32,16384))return 2;
 sigset_t saved_mask,app_mask;sigemptyset(&app_mask);sigaddset(&app_mask,SIGWINCH);sigaddset(&app_mask,SIGUSR2);sigaddset(&app_mask,SIGALRM);if(sigprocmask(SIG_UNBLOCK,&app_mask,&saved_mask))return 44;
 unsigned checks=0;
 for(unsigned n=0;n<32;++n){uint64_t a=guest_set(n),e=n+31+1000*(uint64_t)((n&1)?n:0);if(a!=e){printf("set n=%u a=%llu e=%llu\n",n,(unsigned long long)a,(unsigned long long)e);return 3;}++checks;}
 TRACE("A19 sigsetjmp passed");
 for(unsigned n=0;n<32;++n){uint64_t a=guest_plain(n),e=n+21+1000*(uint64_t)(n?n:1);if(a!=e){printf("plain n=%u a=%llu e=%llu\n",n,(unsigned long long)a,(unsigned long long)e);return 4;}++checks;}
 TRACE("A19 setjmp passed");
 for(unsigned n=1;n<8;++n){if(outside_escape(n)!=37)return 5;++checks;}
 TRACE("A19 native escape passed");
 struct sigaction action{},old{},query{};action.sa_sigaction=guest_handler;action.sa_flags=SA_SIGINFO|SA_NODEFER;sigemptyset(&action.sa_mask);
 if(catprotect_sigaction(SIGWINCH,&action,&old)||catprotect_sigaction(SIGWINCH,nullptr,&query)||query.sa_sigaction!=guest_handler||query.sa_flags!=action.sa_flags)return 6;
 struct sigaction once{},prior{};once.sa_handler=simple_handler;once.sa_flags=SA_RESETHAND;sigemptyset(&once.sa_mask);
 delivered=0;if(catprotect_sigaction(SIGUSR2,&once,&prior))return 35;if(raise(SIGUSR2))return 36;if(delivered!=1)return 37;if(catprotect_sigaction(SIGUSR2,nullptr,&query))return 38;if(query.sa_handler!=SIG_DFL)return 39;if(catprotect_sigaction(SIGUSR2,&prior,nullptr))return 40;
 for(unsigned alt=0;alt<2;++alt){
  TRACE(alt?"A19 alternate signal stack":"A19 main signal stack");
  stack_t stack{},previous{};void* memory=nullptr;
  if(alt){memory=malloc(2097152);if(!memory)return 7;stack.ss_sp=memory;stack.ss_size=2097152;if(sigaltstack(&stack,&previous))return 8;action.sa_flags|=SA_ONSTACK;if(catprotect_sigaction(SIGWINCH,&action,nullptr))return 9;}
  delivered=0;total=0;nesting=1;
  uint64_t a=guest_signal(11);
#ifdef __ANDROID__
  __android_log_print(ANDROID_LOG_INFO,"CatProtect","A19 signal values delivered=%d actual=%llu total=%llu leaf=%llu",(int)delivered,(unsigned long long)a,(unsigned long long)total,(unsigned long long)guest_leaf(SIGWINCH));
#endif
  if(delivered!=12||a!=12+guest_leaf(11)||total!=12*guest_leaf(SIGWINCH))return 10;nesting=0;++checks;
  TRACE("A19 nested signals passed");
  struct sigaction fault=action;fault.sa_flags=SA_SIGINFO|(alt?SA_ONSTACK:0);
  struct sigaction prior_fault{};if(catprotect_sigaction(SIGSEGV,&fault,&prior_fault))return 11;
  for(unsigned i=0;i<8;++i){if(peer_arm)peer_arm();if(guest_fault(0)!=29)return 12;recovering=0;sigset_t mask;sigprocmask(SIG_SETMASK,nullptr,&mask);if(sigismember(&mask,SIGSEGV))return 13;++checks;}
  TRACE("A19 synchronous recovery passed");
  if(catprotect_sigaction(SIGSEGV,&prior_fault,nullptr))return 14;
  if(alt){if(sigaltstack(&previous,nullptr))return 15;free(memory);}
 }
 struct sigaction prior_timer{};action.sa_flags=SA_SIGINFO;if(catprotect_sigaction(SIGALRM,&action,&prior_timer))return 16;
 delivered=0;itimerval timer{};timer.it_value.tv_usec=1000;timer.it_interval.tv_usec=1000;if(setitimer(ITIMER_REAL,&timer,nullptr))return 17;
 uint64_t expected=13;for(uint64_t i=0;i<12000;++i)expected=(expected+i)*3;
 uint64_t actual=guest_spin(12000);timer={};setitimer(ITIMER_REAL,&timer,nullptr);
 if(actual!=expected)return 18;
 // Native baseline can finish before the first tick; VM target must receive.
 unsigned frames=99,signals=99,buffers=99;if(catprotect_context_status(&frames,&signals,&buffers)||frames||signals)return 19;
 struct catprotect_stack_status status{};if(catprotect_stack_status(&status)||status.depth)return 20;
 if(catprotect_sigaction(SIGWINCH,&old,nullptr)||catprotect_sigaction(SIGALRM,&prior_timer,nullptr)||sigprocmask(SIG_SETMASK,&saved_mask,nullptr))return 21;
 printf("A19_NONLOCAL_PASS checks=%u timer_signals=%d frames=%u scopes=%u depth=%u\n",checks+1,(int)delivered,frames,signals,status.depth);
 if(!peer_jump&&catprotect_stack_unregister())return 22;return 0;
}
#ifdef LOADER
int main(int argc,char**argv){if(argc<2)return 1;int visibility=(argc==4&&!strncmp(argv[3],"global",6))?RTLD_GLOBAL:RTLD_LOCAL;void* h=dlopen(argv[1],RTLD_NOW|visibility);if(!h){puts(dlerror());return 23;}
 if(argc==4&&argv[2][0]=='-'){((void(*)(unsigned))dlsym(h,"negative"))((unsigned)atoi(argv[3]));return 25;}
 if(argc==3||argc==4){void* peer=dlopen(argv[2],RTLD_NOW|visibility);if(!peer){puts(dlerror());return 26;}auto token=(void*(*)())dlsym(h,"catprotect_context_token");auto bind=(int(*)(void*))dlsym(peer,"catprotect_context_bind");if(!token||!bind)return 27;if(!(argc==4&&!strcmp(argv[3],"global-unbound"))&&bind(token()))return 27;auto cross=(int(*)(void(*)(void*,uint64_t),void(*)(void)))dlsym(h,"cross_exercise");int result=cross((void(*)(void*,uint64_t))dlsym(peer,"guest_peer_jump"),(void(*)(void))dlsym(peer,"arm_admission"));dlclose(h);dlclose(peer);return result;}
 auto f=(int(*)())dlsym(h,"exercise");if(!f)return 24;int result=f();if(result)printf("FAIL code=%d\n",result);dlclose(h);return result;}
#endif
'''
SIGNATURES={
 'guest_leaf':(['u64'],'u64'),'guest_set':(['u64'],'u64'),'guest_plain':(['u64'],'u64'),
 'guest_escape':(['u64'],'void'),'guest_handler':(['i64','pointer','pointer'],'void'),
 'guest_signal':(['u64'],'u64'),'guest_fault':(['u64'],'u64'),'guest_spin':(['u64'],'u64'),
 'guest_peer_jump':(['pointer','u64'],'void'),
}
BUSINESS={'bounce':(['u64'],'void'),'plain_bounce':(['u64'],'void'),'trigger':(['u64'],'u64'),
 'peer_recover':(['u64'],'void'),
 **SIGNATURES,'raise':(['i64'],'i64'),'_exit':(['i64'],'void'),'catprotect_siglongjmp':(['pointer','i64'],'void')}

def selection(data):
 elf=lab.cp.Elf(data);config={'schema':1,'nonlocal':True,'functions':{}}
 for name,(args,result) in SIGNATURES.items():
  va,size=elf.symbol(name);calls=[]
  for offset,target in native_calls(elf,va,size):
   called=(target_name(elf,target) or '').removesuffix('.localalias')
   if called in CALLS:continue
   if called not in BUSINESS:raise ValueError((name,offset,called,hex(target)))
   a,r=BUSINESS[called];calls.append(dict(offset=offset,target=hex(target),signature=dict(arguments=a,result=r),**({'noreturn':True} if called in ('_exit','catprotect_siglongjmp','plain_bounce','guest_escape','peer_recover') else {})))
  config['functions'][name]=dict(signature=dict(arguments=args,result=result),calls=calls)
 return config

def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A19-nonlocal';out.mkdir(parents=True,exist_ok=True);(out/'sample.cpp').write_text(SOURCE)
 for name in ('stack_guard','nonlocal'):
  run('aarch64-linux-gnu-gcc','-O2','-fPIC','-I'+str(ROOT/'android/runtime'),'-c',ROOT/f'android/runtime/{name}.c','-o',out/f'{name}.o')
 run('aarch64-linux-gnu-gcc','-fPIC','-c',ROOT/'android/runtime/nonlocal.S','-o',out/'nonlocal-asm.o')
 run('aarch64-linux-gnu-g++','-std=c++20','-O1','-fno-optimize-sibling-calls','-fno-tree-vectorize','-fPIC','-shared','-I'+str(ROOT/'android/runtime'),'-Wl,-z,max-page-size=16384',out/'sample.cpp',out/'stack_guard.o',out/'nonlocal.o',out/'nonlocal-asm.o','-o',out/'original.so')
 run('aarch64-linux-gnu-g++','-std=c++20','-O1','-DBASELINE','-fno-optimize-sibling-calls','-fno-tree-vectorize','-fPIC','-shared','-I'+str(ROOT/'android/runtime'),'-Wl,-z,max-page-size=16384',out/'sample.cpp',out/'stack_guard.o',out/'nonlocal.o',out/'nonlocal-asm.o','-o',out/'baseline.so')
 run('aarch64-linux-gnu-g++','-std=c++20','-O2','-DLOADER','-I'+str(ROOT/'android/runtime'),out/'sample.cpp',out/'stack_guard.o',out/'nonlocal.o',out/'nonlocal-asm.o','-ldl','-o',out/'loader')
 original=(out/'original.so').read_bytes();config=selection(original);(out/'selection.json').write_text(json.dumps(config,indent=2)+'\n')
 baseline=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/'baseline.so');print(baseline,flush=True);results=[]
 for a12,seed in itertools.product((False,True),(1,2,3)):
  work=out/f'work-{int(a12)}-{seed}';work.mkdir(exist_ok=True);saved=lab.cp.secrets.randbelow;lab.cp.secrets.randbelow=lambda _:seed-1
  try:data,report=lab.protect(original,config,lab.cp.BACKEND,work,a12=a12)
  finally:lab.cp.secrets.randbelow=saved
  file=out/f'protected-{int(a12)}-{seed}.so';file.write_bytes(data);(out/f'protected-{int(a12)}-{seed}.json').write_text(json.dumps(report,indent=2)+'\n');result=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',file);assert int(re.search(r'timer_signals=(\d+)',result)[1])>0;print(result,flush=True);results.append(result)
 peer=out/'peer.so';peer_data=bytearray((out/'protected-1-3.so').read_bytes());peer_report=json.loads((out/'protected-1-3.json').read_text());peer_elf=lab.cp.Elf(peer_data);hook=peer_elf.symbol('testing_enter')[0]
 import struct
 for f in peer_report['functions']:
  at=peer_data.find(struct.pack('<Q',0x4350475541524431),f['payload_offset'],f['payload_offset']+f['runtime_bytes']);assert at>=0
  struct.pack_into('<Q',peer_data,at+16,(hook-f['payload_va'])&((1<<64)-1))
 peer.write_bytes(peer_data);(out/'peer-hook.json').write_text(json.dumps(dict(schema=1,test_only=True,interrupt_before_frame_publication=True,hook_va=hook,sha256=lab.cp.sha(peer_data)),indent=2)+'\n')
 cross=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/'protected-1-1.so',peer);print(cross,flush=True)
 cross_global=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/'protected-1-1.so',peer,'global');print(cross_global,flush=True)
 negatives=[]
 for which in (0,1):
  p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(out/'protected-1-1.so'),'--negative',str(which)],capture_output=True,text=True)
  assert p.returncode==-6,(which,p.returncode,p.stdout,p.stderr);negatives.append(dict(case='unknown-buffer' if which==0 else 'expired-vm-buffer',exit_code=p.returncode,stderr=p.stderr))
 p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(out/'protected-1-1.so'),str(peer),'global-unbound'],capture_output=True,text=True)
 assert p.returncode==-6,(p.returncode,p.stdout,p.stderr);negatives.append(dict(case='global-dso-unbound',exit_code=p.returncode,stderr=p.stderr))
 assert source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,baseline=baseline,runs=results,cross_dso=cross,cross_dso_global=cross_global,negatives=negatives,hardware_verified=False),indent=2)+'\n')
if __name__=='__main__':main()
