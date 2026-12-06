#!/usr/bin/env python3
"""Execute translated catch/cleanup/throw/rethrow with original C++ personalities."""
import json,sys,itertools,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from a06_regression import source_identity
from a10_state_integration import run
import protect_call_lab as lab
from android.guest_eh import native_calls,target_name,EH_CALLS

SOURCE=r'''
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <initializer_list>
#include <signal.h>
#include <ucontext.h>
#include <unistd.h>
struct Error{std::uint64_t n;};struct Other{std::uint64_t n;};
static std::uint64_t order=0;
struct Scope{unsigned id;__attribute__((always_inline)) ~Scope(){order=order*33+id;}};
extern "C" __attribute__((noinline,visibility("protected"))) std::uint64_t throw_helper(std::uint64_t n){if(n&1)throw Error{n};if(n&2)throw Other{n};return n+7;}
extern "C" __attribute__((noinline)) std::uint64_t guest_catch(std::uint64_t n){try{return throw_helper(n);}catch(const Error&e){return e.n+101;}}
extern "C" __attribute__((noinline)) std::uint64_t guest_cleanup(std::uint64_t n){Scope s{1};return throw_helper(n);}
extern "C" __attribute__((noinline)) std::uint64_t guest_all(std::uint64_t n){Scope s{2};try{Scope t{3};return throw_helper(n);}catch(...){return n+201;}}
extern "C" __attribute__((noinline)) std::uint64_t guest_nested(std::uint64_t n){Scope s{4};try{Scope t{5};try{Scope u{6};return throw_helper(n);}catch(const Other&e){return e.n+301;}}catch(const Error&e){return e.n+401;}}
extern "C" __attribute__((noinline)) std::uint64_t guest_throw(std::uint64_t n){Scope s{7};try{if(n&1)throw Error{n};return n+8;}catch(const Error&e){Scope t{8};return e.n+501;}}
extern "C" __attribute__((noinline)) std::uint64_t guest_rethrow(std::uint64_t n){Scope s{9};try{return throw_helper(n);}catch(const Error&){Scope t{10};throw;}}
extern "C" __attribute__((noinline)) std::uint64_t guest_recursion(std::uint64_t n){Scope s{11};try{if(n>3)return guest_recursion(n-1)+1;return throw_helper(n);}catch(const Error&e){return e.n+601;}}
extern "C" void reset_order(){order=0;}
extern "C" std::uint64_t get_order(){return order;}
#ifdef LOADER
struct Result{std::uint64_t value,order;unsigned kind;};
using Fn=std::uint64_t(*)(std::uint64_t);
static void fault(int, siginfo_t*, void* p){auto&c=static_cast<ucontext_t*>(p)->uc_mcontext;fprintf(stderr,"FAULT pc=%llx sp=%llx x8=%llx x9=%llx x19=%llx x20=%llx x21=%llx\n",(unsigned long long)c.pc,(unsigned long long)c.sp,(unsigned long long)c.regs[8],(unsigned long long)c.regs[9],(unsigned long long)c.regs[19],(unsigned long long)c.regs[20],(unsigned long long)c.regs[21]);_exit(77);}
static int install_fault(){struct sigaction action{};action.sa_sigaction=fault;action.sa_flags=SA_SIGINFO;sigaction(SIGTRAP,&action,nullptr);sigaction(SIGSEGV,&action,nullptr);return 0;}static int fault_ready=install_fault();
static Result invoke(void*h,const char*name,unsigned n){auto reset=reinterpret_cast<void(*)()>(dlsym(h,"reset_order"));auto order_fn=reinterpret_cast<std::uint64_t(*)()>(dlsym(h,"get_order"));auto f=reinterpret_cast<Fn>(dlsym(h,name));if(!reset||!order_fn||!f)std::abort();reset();std::uint64_t value=0;unsigned kind=0;try{value=f(n);}catch(const Error&e){value=e.n;kind=1;}catch(const Other&e){value=e.n;kind=2;}return {value,order_fn(),kind};}
int main(int argc,char**argv){if(argc!=3)return 2;void*b=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),*h=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);if(!b||!h){puts(dlerror());return 3;}auto reg=reinterpret_cast<int(*)(std::uint64_t,unsigned,std::uint64_t)>(dlsym(h,"catprotect_stack_register"));auto unreg=reinterpret_cast<int(*)()>(dlsym(h,"catprotect_stack_unregister"));if(!reg||!unreg||reg(4194304,16,16384))return 4;unsigned checks=0;for(auto name:{"guest_catch","guest_cleanup","guest_all","guest_nested","guest_throw","guest_rethrow","guest_recursion"})for(unsigned n=0;n<24;++n){auto expected=invoke(b,name,n),actual=invoke(h,name,n);if(actual.value!=expected.value||actual.order!=expected.order||actual.kind!=expected.kind){printf("%s n=%u actual=%llu/%llu/%u expected=%llu/%llu/%u\n",name,n,(unsigned long long)actual.value,(unsigned long long)actual.order,actual.kind,(unsigned long long)expected.value,(unsigned long long)expected.order,expected.kind);return 5;}++checks;}if(unreg())return 6;dlclose(h);dlclose(b);printf("A18_GUEST_EH_PASS checks=%u catch_cleanup_throw_rethrow_recursion=exact guard_depth=0\n",checks);}
#endif
'''.replace('reg(4194304,16,16384)','reg(4194304,32,16384)')
NAMES=['guest_catch','guest_cleanup','guest_all','guest_nested','guest_throw','guest_rethrow','guest_recursion']
def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A18-guest-eh';out.mkdir(parents=True,exist_ok=True);(out/'sample.cpp').write_text(SOURCE)
 run('aarch64-linux-gnu-gcc','-O2','-fPIC','-c',ROOT/'android/runtime/stack_guard.c','-o',out/'guard.o')
 run('aarch64-linux-gnu-gcc','-O2','-fPIC','-c',ROOT/'android/runtime/nonlocal.c','-o',out/'nonlocal.o')
 run('aarch64-linux-gnu-gcc','-fPIC','-c',ROOT/'android/runtime/nonlocal.S','-o',out/'nonlocal-asm.o')
 run('aarch64-linux-gnu-g++','-std=c++20','-O1','-fno-reorder-blocks-and-partition','-fno-tree-vectorize','-fPIC','-fno-rtti','-shared','-Wl,-z,max-page-size=16384,--eh-frame-hdr',out/'sample.cpp',out/'guard.o',out/'nonlocal.o',out/'nonlocal-asm.o',ROOT/'android/runtime/unwind.cpp',ROOT/'android/runtime/guest_eh.cpp','-o',out/'original.so')
 run('aarch64-linux-gnu-g++','-std=c++20','-O2','-fno-rtti','-DLOADER',out/'sample.cpp','-ldl','-o',out/'loader')
 elf=lab.cp.Elf((out/'original.so').read_bytes());signature=dict(arguments=['u64'],result='u64',may_unwind=True);config=dict(schema=1,unwind=True,guest_eh=True,functions={})
 for name in NAMES:
  va,size=elf.symbol(name);calls=[]
  for offset,target in native_calls(elf,va,size):
   target_symbol=(target_name(elf,target) or '').removesuffix('.localalias')
   if target_symbol in EH_CALLS:continue
   if target_symbol not in ('throw_helper','guest_recursion'):raise ValueError((name,offset,target_symbol,hex(target)))
   calls.append(dict(offset=offset,target=hex(target),signature=signature))
  config['functions'][name]=dict(signature=signature,calls=calls)
 (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n');results=[]
 for a12,seed in itertools.product((False,True),(1,2,3)):
  work=out/f'work-{int(a12)}-{seed}';work.mkdir(exist_ok=True);saved=lab.cp.secrets.randbelow;lab.cp.secrets.randbelow=lambda _:seed-1
  try:data,report=lab.protect((out/'original.so').read_bytes(),config,lab.cp.BACKEND,work,a12=a12)
  finally:lab.cp.secrets.randbelow=saved
  file=out/f'protected-{int(a12)}-{seed}.so';file.write_bytes(data);(out/f'protected-{int(a12)}-{seed}.json').write_text(json.dumps(report,indent=2)+'\n');result=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/'original.so',file);print(result,flush=True);results.append(result)
 assert source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,runs=results,cases=NAMES,hardware_verified=False),indent=2)+'\n')
if __name__=='__main__':main()
