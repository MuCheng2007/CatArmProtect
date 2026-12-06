#!/usr/bin/env python3
"""Actual PAC authentication/faults, preserved BTI entry and hardened dispatch gates."""
import importlib.util,json,sys,struct,subprocess,itertools
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from a06_regression import source_identity
from a10_state_integration import run
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py');lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
LOADER=r'''
#include <cstdint>
#include <cstdio>
#include <dlfcn.h>
#include <thread>
#include <vector>
#include <sys/wait.h>
#include <unistd.h>
#include <signal.h>
int main(int argc,char**argv){
 if(argc!=2)return 2;void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 3;}
 auto reg=reinterpret_cast<int(*)(std::uint64_t,unsigned,std::uint64_t)>(dlsym(h,"catprotect_stack_register"));if(!reg||reg(2097152,8,16384))return 4;unsigned checks=0;
 for(auto name:{"pac_a","pac_b","retaa_a","retab_b"}){fprintf(stderr,"hardened %s\n",name);auto f=reinterpret_cast<std::uint64_t(*)(std::uint64_t)>(dlsym(h,name));if(!f)return 5;for(unsigned n=0;n<256;++n){if(f(n)!=n+7)return 6;++checks;}}
 auto fp=reinterpret_cast<double(*)(double,double)>(dlsym(h,"fp_add"));if(!fp)return 7;for(unsigned n=0;n<256;++n){if(fp(n,0.5)!=n+0.5)return 8;++checks;}
 auto inc=reinterpret_cast<void(*)(void*)>(dlsym(h,"atomic_inc"));alignas(64)std::uint64_t counter=0;std::vector<std::thread>threads;
 for(unsigned t=0;t<4;++t)threads.emplace_back([&]{if(reg(2097152,8,16384))_exit(9);for(unsigned n=0;n<1000;++n)inc(&counter);});for(auto&t:threads)t.join();if(counter!=4000)return 10;
 // Corrupted authenticated PCs may be unmapped, invalid or misaligned. Linux
 // reports those as SIGSEGV, SIGILL or SIGBUS; normal child exits still fail.
 for(auto name:{"pac_bad","pac_sp_bad"}){auto bad=reinterpret_cast<void(*)()>(dlsym(h,name));auto child=fork();if(child<0||!bad)return 11;if(!child){if(reg(2097152,8,16384))_exit(13);bad();_exit(0);}int status=0;if(waitpid(child,&status,0)!=child||!WIFSIGNALED(status))return 12;int fault=WTERMSIG(status);if(fault!=SIGSEGV&&fault!=SIGILL&&fault!=SIGBUS)return 12;fprintf(stderr,"expected PAC fault %s signal=%d\n",name,fault);}
 dlclose(h);printf("A15_HARDENED_NATIVE_PASS checks=%u atomic_increments=4000 bad_pac=fault\n",checks);
}
'''
def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A15-hardened';out.mkdir(parents=True,exist_ok=True);asm=['.arch armv8.3-a','.text'];config=dict(schema=1,fp=True,atomic=True,hardened=True,functions={})
 for name,sign,authenticate in [('pac_a','paciasp','autiasp\nret'),('pac_b','pacibsp','autibsp\nret'),('retaa_a','paciasp','retaa'),('retab_b','pacibsp','retab'),('pac_bad','paciasp','eor x30,x30,#1\nautiasp\nret'),('pac_sp_bad','paciasp','sub sp,sp,#16\nautiasp\nadd sp,sp,#16\nret')]:
  body=['bti c',sign,'stp x29,x30,[sp,#-16]!','mov x29,sp','add x0,x0,#7','ldp x29,x30,[sp],#16',authenticate]
  asm += [f'.global {name}',f'.type {name},%function',f'{name}:',*body,f'.size {name},.-{name}'];config['functions'][name]=dict(signature=dict(arguments=['u64'],result='u64'),calls=[])
 for name,body,sig in [('atomic_inc',['bti c','1: ldaxr x1,[x0]','add x1,x1,#1','stlxr w2,x1,[x0]','cbnz w2,1b','ret'],dict(arguments=['pointer'],result='void')),('fp_add',['bti c','fadd d0,d0,d1','ret'],dict(abi='aapcs64-fp-simd-v2',arguments=['f64','f64'],result='f64'))]:
  asm += [f'.global {name}',f'.type {name},%function',f'{name}:',*body,f'.size {name},.-{name}'];config['functions'][name]=dict(signature=sig,calls=[])
 asm+=['.section .note.GNU-stack,"",@progbits'];(out/'sample.S').write_text('\n'.join(asm)+'\n');(out/'loader.cpp').write_text(LOADER)
 run('aarch64-linux-gnu-gcc','-O2','-fPIC','-mbranch-protection=standard','-c',ROOT/'android/runtime/stack_guard.c','-o',out/'guard.o')
 run('aarch64-linux-gnu-gcc','-shared','-nostartfiles','-mbranch-protection=standard','-Wl,-z,max-page-size=16384,-z,force-bti',out/'sample.S',out/'guard.o','-pthread','-o',out/'original.so')
 run('aarch64-linux-gnu-g++','-std=c++20','-O2',out/'loader.cpp','-ldl','-pthread','-o',out/'loader');runs=[]
 for mode,a12,seed in itertools.product(('vm','ultra'),(False,True),(1,2,3)):
  prefix='' if mode=='vm' else 'ultra-';work=out/f'{prefix}work-{int(a12)}-{seed}';work.mkdir(exist_ok=True);saved=lab.cp.secrets.randbelow;lab.cp.secrets.randbelow=lambda _:seed-1
  try:data,report=lab.protect((out/'original.so').read_bytes(),config,lab.cp.BACKEND,work,a12=a12,mode=mode)
  finally:lab.cp.secrets.randbelow=saved
  file=out/f'{prefix}protected-{int(a12)}-{seed}.so';file.write_bytes(data);(out/f'{prefix}protected-{int(a12)}-{seed}.json').write_text(json.dumps(report,indent=2)+'\n')
  result=run('qemu-aarch64','-cpu','max','-L','/usr/aarch64-linux-gnu',out/'loader',file);print(result,flush=True);runs.append(result)
 faults=[]
 for kind in ('entry','gate'):
  broken=bytearray((out/'protected-0-2.so').read_bytes());report=json.loads((out/'protected-0-2.json').read_text());elf=lab.cp.Elf(broken,hardened=True)
  if kind=='entry':struct.pack_into('<I',broken,elf.offset(*elf.symbol('pac_a')),0xd503201f)
  else:
   for f in report['functions']:
    for gate in f['runtime_handlers']:struct.pack_into('<I',broken,f['payload_offset']+gate['gate'],0xd503201f)
  file=out/f'bad-bti-{kind}.so';file.write_bytes(broken);result=subprocess.run(['qemu-aarch64','-cpu','max','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(file)],capture_output=True,text=True,timeout=60)
  assert result.returncode in (-4,132),(kind,result.returncode,result.stderr);faults.append(dict(case='missing-BTI-'+kind,exit_code=result.returncode,stderr=result.stderr))
 assert source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,runs=runs,faults=faults,pac_authenticated=True,bti_entry_and_gate_structure=True,qemu_bti_enforced=True,physical_bti_enforcement=False),indent=2)+'\n')
if __name__=='__main__':main()
