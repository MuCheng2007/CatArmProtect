#!/usr/bin/env python3
"""Real native throw/catch, RAII, nested reentry and backtrace through VM FDEs."""
import importlib.util,json,sys,struct,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from a06_regression import source_identity
from a10_state_integration import run
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py');lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
ASM=r'''
.text
.global cp_bridge
.type cp_bridge,%function
cp_bridge:
.cfi_startproc
stp x29,x30,[sp,#-32]!
.cfi_def_cfa_offset 32
.cfi_offset 29,-32
.cfi_offset 30,-24
stp x19,x20,[sp,#16]
.cfi_offset 19,-16
.cfi_offset 20,-8
mov x29,sp
mov x19,#0x1234
mov x20,#0x4567
bl helper
ldp x19,x20,[sp,#16]
ldp x29,x30,[sp],#32
.cfi_def_cfa_offset 0
ret
.cfi_endproc
.size cp_bridge,.-cp_bridge
.section .note.GNU-stack,"",@progbits
'''
SOURCE=r'''
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <unwind.h>
struct Error {std::uint64_t value;};
static unsigned destroyed=0,frames=0,hits=0;
static std::uintptr_t lower=0,upper=0;
struct Scope{~Scope(){++destroyed;}};
extern "C" std::uint64_t cp_bridge(std::uint64_t);
static _Unwind_Reason_Code trace(_Unwind_Context*c,void*){++frames;auto ip=_Unwind_GetIP(c);if(lower<=ip&&ip<upper)++hits;return _URC_NO_REASON;}
extern "C" __attribute__((visibility("protected"))) std::uint64_t helper(std::uint64_t n){
 Scope s;_Unwind_Backtrace(trace,nullptr);
 if(n>101&&n<=105)return cp_bridge(n-1)+1;
 if(n&1)throw Error{n};return n+7;
}
extern "C" std::uint64_t guest_cleanup(std::uint64_t n){Scope s;return helper(n);}
extern "C" std::uint64_t guest_catch(std::uint64_t n){try{return helper(n);}catch(const Error&){return 0;}}
extern "C" unsigned query(unsigned which){return which==0?destroyed:which==1?frames:hits;}
extern "C" void trace_range(std::uintptr_t lo,std::uintptr_t hi){lower=lo;upper=hi;}
#ifdef LOADER
struct Result{std::uint64_t value;unsigned cleanup;bool thrown;};
static Result call(std::uint64_t(*f)(std::uint64_t),unsigned(*q)(unsigned),unsigned n){
 unsigned before=q(0),local=0;std::uint64_t value=0;bool thrown=false;
 struct Local{unsigned&n;~Local(){++n;}};
 register std::uint64_t canary asm("x19")=0xcafef00d12345678ull;
 asm volatile("":"+r"(canary));
 try{Local scope{local};value=f(n);}catch(const Error&e){value=e.value;thrown=true;}
 asm volatile("":"+r"(canary));
 if(local!=1||canary!=0xcafef00d12345678ull)std::abort();
 return {value,q(0)-before,thrown};
}
int main(int argc,char**argv){
 if(argc!=5)return 2;
 void* original=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);void* protected_image=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);
 if(!original||!protected_image){puts(dlerror());return 3;}
 auto f=reinterpret_cast<std::uint64_t(*)(std::uint64_t)>(dlsym(protected_image,"cp_bridge"));
 auto baseline=reinterpret_cast<std::uint64_t(*)(std::uint64_t)>(dlsym(original,"cp_bridge"));
 auto q=reinterpret_cast<unsigned(*)(unsigned)>(dlsym(protected_image,"query"));auto qb=reinterpret_cast<unsigned(*)(unsigned)>(dlsym(original,"query"));
 auto range=reinterpret_cast<void(*)(std::uintptr_t,std::uintptr_t)>(dlsym(protected_image,"trace_range"));
 auto registration=reinterpret_cast<int(*)(std::uint64_t,unsigned,std::uint64_t)>(dlsym(protected_image,"catprotect_stack_register"));
 auto unregister=reinterpret_cast<int(*)()>(dlsym(protected_image,"catprotect_stack_unregister"));
 if(!f||!baseline||!q||!qb||!range||!registration||!unregister||registration(2097152,8,16384))return 4;
 Dl_info info{};if(!dladdr(reinterpret_cast<void*>(f),&info))return 5;
 range(reinterpret_cast<std::uintptr_t>(info.dli_fbase)+std::strtoull(argv[3],nullptr,0),reinterpret_cast<std::uintptr_t>(info.dli_fbase)+std::strtoull(argv[4],nullptr,0));
 unsigned checks=0,throws=0;
 for(unsigned round=0;round<8;++round)for(unsigned n=0;n<128;++n){auto a=call(f,q,n),b=call(baseline,qb,n);if(a.value!=b.value||a.cleanup!=b.cleanup||a.thrown!=b.thrown)return 6;++checks;throws+=a.thrown;}
 if(!q(2)||q(1)<checks*3||unregister())return 7;
 unsigned trace_hits=q(2);dlclose(protected_image);dlclose(original);
 printf("A16_UNWIND_NATIVE_PASS checks=%u throws=%u trace_hits=%u raii=exact guard_depth=0\n",checks,throws,trace_hits);
}
#endif
'''
def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A16-unwind';out.mkdir(parents=True,exist_ok=True)
    (out/'bridge.S').write_text(ASM);(out/'sample.cpp').write_text(SOURCE)
    run('aarch64-linux-gnu-gcc','-O2','-fPIC','-c',ROOT/'android/runtime/stack_guard.c','-o',out/'guard.o')
    run('aarch64-linux-gnu-g++','-std=c++20','-O2','-fPIC','-fno-rtti','-shared','-Wl,-z,max-page-size=16384,--eh-frame-hdr',out/'bridge.S',out/'sample.cpp',out/'guard.o',ROOT/'android/runtime/unwind.cpp','-pthread','-o',out/'original.so')
    run('aarch64-linux-gnu-g++','-std=c++20','-O2','-fno-rtti','-DLOADER',out/'sample.cpp',out/'bridge.S','-ldl','-o',out/'loader')
    sig=dict(arguments=['u64'],result='u64',may_unwind=True)
    config=dict(schema=1,unwind=True,functions={'cp_bridge':dict(signature=sig,calls=[dict(offset=20,target='helper',signature=sig)])})
    results=[];refusals=[]
    for name in ('guest_cleanup','guest_catch'):
        try:lab.protect((out/'original.so').read_bytes(),dict(schema=1,unwind=True,functions={name:dict(signature=sig,calls=[])}),lab.cp.BACKEND,out)
        except ValueError as e:
            assert 'LSDA/catch/cleanup' in str(e);refusals.append(dict(function=name,reason=str(e)))
        else:raise AssertionError('guest LSDA admitted without landing-pad translation')
    for a12 in (False,True):
      for seed in (1,2,3):
        work=out/f'work-{int(a12)}-{seed}';work.mkdir(exist_ok=True)
        # Seed only changes payload layout, not native behavior or exception type.
        saved=lab.cp.secrets.randbelow;lab.cp.secrets.randbelow=lambda _:seed-1
        try:data,report=lab.protect((out/'original.so').read_bytes(),config,lab.cp.BACKEND,work,a12=a12)
        finally:lab.cp.secrets.randbelow=saved
        file=out/f'protected-{int(a12)}-{seed}.so';file.write_bytes(data);(out/f'protected-{int(a12)}-{seed}.json').write_text(json.dumps(report,indent=2)+'\n')
        r=report['functions'][0];result=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/'original.so',file,r['payload_va'],r['payload_va']+r['runtime_bytes']);print(result,flush=True);results.append(result)
    broken=bytearray((out/'protected-0-1.so').read_bytes());magic=struct.pack('<Q',0x4350554e4c534431);assert broken.count(magic)==1;at=broken.index(magic)+16;value,=struct.unpack_from('<I',broken,at);struct.pack_into('<I',broken,at,value^1);bad=out/'bad-pc-map.so';bad.write_bytes(broken)
    r=json.loads((out/'protected-0-1.json').read_text())['functions'][0]
    fault=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(out/'original.so'),str(bad),str(r['payload_va']),str(r['payload_va']+r['runtime_bytes'])],capture_output=True,text=True,timeout=60)
    assert fault.returncode in (-6,134),(fault.returncode,fault.stderr)
    refusals.append(dict(case='corrupt-bytecode-to-guest-PC-LSDA',exit_code=fault.returncode,stderr=fault.stderr))
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,runs=results,refusals=refusals,guest_lsda=False,signal_longjmp=False,hardware_verified=False),indent=2)+'\n')
if __name__=='__main__':main()
