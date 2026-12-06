#!/usr/bin/env python3
"""Compiler-marshalled scalar/HFA/HVA calls actually cross the VM gateway."""
import json,sys,importlib.util,itertools
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'android/tools'));sys.path.insert(0,str(ROOT))
from a06_regression import source_identity
from a10_state_integration import run
from android.abi_contract import FP_ABI,AbiSignature,NativeCallPlan
spec=importlib.util.spec_from_file_location('lab',ROOT/'android/tools/protect_call_lab.py');lab=importlib.util.module_from_spec(spec);spec.loader.exec_module(lab)
CASES=[('scalar32',['f32','f32'],'f32'),('scalar64',['f64','f64'],'f64'),('mixed',['u64','f64','f32','u64','v128'],'f64'),('ninth',['f64']*9,'f64'),('vectors',['v128']*9,'v128'),('hfa2',['hfa_f64_2'],'hfa_f64_2'),('hfa4',['hfa_f32_4'],'hfa_f32_4'),('hva4',['hva_v128_4'],'hva_v128_4'),('overflow',['f64']*7+['hfa_f64_2','f64'],'f64'),('hva_stack',['f64']*7+['hva_v128_4'],'v128')]
SOURCE=r'''
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
typedef std::uint32_t V __attribute__((vector_size(16)));struct H2{double a,b;};struct H4{float a,b,c,d;};struct HV4{V a,b,c,d;};
extern "C" {
__attribute__((visibility("protected"))) float helper_scalar32(float a,float b){return a*b+1;}
__attribute__((visibility("protected"))) double helper_scalar64(double a,double b){return a/b+3;}
__attribute__((visibility("protected"))) double helper_mixed(std::uint64_t a,double b,float c,std::uint64_t d,V v){return a+b+c+d+v[0]+v[3];}
__attribute__((visibility("protected"))) double helper_ninth(double a,double b,double c,double d,double e,double f,double g,double h,double i){return a+2*b+3*c+4*d+5*e+6*f+7*g+8*h+9*i;}
__attribute__((visibility("protected"))) V helper_vectors(V a,V b,V c,V d,V e,V f,V g,V h,V i){return a+b+c+d+e+f+g+h+i;}
__attribute__((visibility("protected"))) H2 helper_hfa2(H2 a){return {a.a+3,a.b*2};}
__attribute__((visibility("protected"))) H4 helper_hfa4(H4 a){return {a.d,a.c+1,a.b*2,a.a-3};}
__attribute__((visibility("protected"))) HV4 helper_hva4(HV4 a){return {a.d,a.c+a.b,a.b^a.a,a.a};}
__attribute__((visibility("protected"))) double helper_overflow(double a,double b,double c,double d,double e,double f,double g,H2 h,double i){return a+b+c+d+e+f+g+h.a+2*h.b+i;}
__attribute__((visibility("protected"))) V helper_hva_stack(double a,double b,double c,double d,double e,double f,double g,HV4 h){return h.a+h.b+h.c+h.d+(V){(unsigned)(a+b+c+d+e+f+g),0,0,0};}
}
#ifdef LOADER
int main(int argc,char**argv){if(argc!=2)return 2;void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h){puts(dlerror());return 3;}unsigned checks=0;
#define TEST(name,Type,...) {auto actual=reinterpret_cast<Type>(dlsym(h,"cp_" #name));auto expected=reinterpret_cast<Type>(dlsym(h,"helper_" #name));if(!actual||!expected)return 4;auto a=actual(__VA_ARGS__),b=expected(__VA_ARGS__);if(memcmp(&a,&b,sizeof(a))){printf("mismatch " #name " n=%u\n",n);return 5;}++checks;}
for(unsigned n=0;n<128;++n){double x=n+1;V v{n,n+1,n+2,0xffff0000u+n};H2 p{x,x+1};H4 q{(float)x,2,3,4};HV4 hv{v,v+v,v^v,v+(V){1,2,3,4}};
using S=float(*)(float,float);TEST(scalar32,S,(float)x,2.0f);using D=double(*)(double,double);TEST(scalar64,D,x,2.0);
using M=double(*)(std::uint64_t,double,float,std::uint64_t,V);TEST(mixed,M,n,x,3.0f,7,v);
using N=double(*)(double,double,double,double,double,double,double,double,double);TEST(ninth,N,x,2,3,4,5,6,7,8,9);
using VS=V(*)(V,V,V,V,V,V,V,V,V);TEST(vectors,VS,v,v,v,v,v,v,v,v,v);
using P=H2(*)(H2);TEST(hfa2,P,p);using Q=H4(*)(H4);TEST(hfa4,Q,q);using HV=HV4(*)(HV4);TEST(hva4,HV,hv);
using O=double(*)(double,double,double,double,double,double,double,H2,double);TEST(overflow,O,x,2,3,4,5,6,7,p,9);
using HVS=V(*)(double,double,double,double,double,double,double,HV4);TEST(hva_stack,HVS,x,2,3,4,5,6,7,hv);
}dlclose(h);printf("A14_FP_ABI_NATIVE_PASS checks=%u\n",checks);}
#endif
'''
def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A14-fp-abi';out.mkdir(parents=True,exist_ok=True);(out/'helper.cpp').write_text(SOURCE)
 assembly=['.text'];config=dict(schema=1,fp=True,functions={})
 for name,args,result in CASES:
  signature=dict(abi=FP_ABI,arguments=args,result=result);plan=NativeCallPlan.create(AbiSignature.parse(signature));frame=(plan.stack_bytes+31)&-16
  body=[f'sub sp,sp,#{frame}',f'stp x29,x30,[sp,#{frame-16}]']
  for offset in range(0,plan.stack_bytes,8):body += [f'ldr x9,[sp,#{frame+offset}]',f'str x9,[sp,#{offset}]']
  call_offset=len(body)*4;body += [f'bl helper_{name}',f'ldp x29,x30,[sp,#{frame-16}]',f'add sp,sp,#{frame}','ret']
  assembly += [f'.global cp_{name}',f'.protected cp_{name}',f'.type cp_{name},%function',f'cp_{name}:',*body,f'.size cp_{name},.-cp_{name}']
  config['functions']['cp_'+name]=dict(signature=signature,calls=[dict(offset=call_offset,target='helper_'+name,signature=signature)])
 assembly+=['.section .note.GNU-stack,"",%progbits'];(out/'calls.S').write_text('\n'.join(assembly)+'\n')
 run('aarch64-linux-gnu-gcc','-fPIC','-O2','-c',ROOT/'android/runtime/stack_guard.c','-o',out/'guard.o')
 run('aarch64-linux-gnu-g++','-std=c++20','-shared','-fPIC','-O1','-fno-exceptions','-fno-rtti','-Wl,-z,max-page-size=16384',out/'helper.cpp',out/'calls.S',out/'guard.o','-o',out/'original.so')
 run('aarch64-linux-gnu-g++','-std=c++20','-O2','-DLOADER',out/'helper.cpp','-ldl','-o',out/'loader')
 # The loader owns normal native code; guard registration is needed for protected gateways.
 loader=(out/'helper.cpp').read_text();loader=loader.replace('unsigned checks=0;','auto reg=reinterpret_cast<int(*)(std::uint64_t,unsigned,std::uint64_t)>(dlsym(h,"catprotect_stack_register"));if(!reg||reg(4*1024*1024,16,16384))return 6;unsigned checks=0;')
 (out/'loader.cpp').write_text(loader);run('aarch64-linux-gnu-g++','-std=c++20','-O2','-DLOADER',out/'loader.cpp','-ldl','-o',out/'loader')
 baseline=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/'original.so');results=[]
 for index,(mode,a12,layout) in enumerate(itertools.product(('vm','mutation','ultra'),(False,True),range(3))):
  work=out/f'work-{index}';work.mkdir(exist_ok=True);data,report=lab.protect((out/'original.so').read_bytes(),config,lab.cp.BACKEND,work,a12=a12,mode=mode)
  path=out/f'protected-{index}.so';path.write_bytes(data);execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',path);assert execution==baseline
  (out/f'protected-{index}.json').write_text(json.dumps(report,indent=2)+'\n');results.append(execution);print(index,execution,flush=True)
 assert source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,runs=results,native_checks=23040,modes=['vm','mutation','ultra'],a12_combinations=True,cases=[c[0] for c in CASES],abi=FP_ABI,release_eligible=False),indent=2)+'\n');print('A14_FP_ABI_INTEGRATION_PASS checks=23040')
if __name__=='__main__':main()
