#!/usr/bin/env python3
"""Native differential checks for compiler shapes needed by context translation."""
import json,sys,itertools,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from a06_regression import source_identity
from a10_state_integration import run
import protect_call_lab as lab

def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A20-compiler-shapes';out.mkdir(parents=True,exist_ok=True)
 assembly=['.text'];names=[]
 def add(body):
  name=f'shape_{len(names)}';names.append(name);assembly.extend([f'.global {name}',f'.type {name},%function',name+':',*body,'ret',f'.size {name},.-{name}'])
 for op in ('smaddl','umaddl','smsubl','umsubl'):
  for dst,lhs,rhs,acc in (('x3','w0','w1','x2'),('x0','w0','w1','x0'),('x1','w0','w1','x1'),('xzr','w0','w1','xzr')):
   add([f'{op} {dst},{lhs},{rhs},{acc}',*([f'mov x0,{dst}'] if dst!='xzr' else [])])
 for bits,op,(r,s) in itertools.product((32,64),('sbfm','ubfm'),((0,7),(7,15),(19,7),(31,15),(1,30))):
  reg='w0' if bits==32 else 'x0';add([f'{op} {reg},{reg},#{r},#{s}'])
 add(['cmp x0,x1','nop','csel x0,x0,x2,eq'])
 assembly.append('.section .note.GNU-stack,"",%progbits');(out/'sample.S').write_text('\n'.join(assembly)+'\n')
 source=r'''
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc,char**argv){if(argc!=2)return 1;void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);if(!h)return 2;
const char*names[]={NAMES};uint64_t v[]={0,1,0x7fffffff,0x80000000,0xffffffff,0x100000001,0x8000000000000000ULL,~0ULL};
for(unsigned n=0;n<sizeof(names)/sizeof(*names);++n){uint64_t(*f)(uint64_t,uint64_t,uint64_t)=dlsym(h,names[n]);if(!f)return 3;for(unsigned a=0;a<8;++a)for(unsigned b=0;b<8;++b)for(unsigned c=0;c<8;++c)printf("%016llx\n",(unsigned long long)f(v[a],v[b],v[c]));}dlclose(h);}
'''.replace('NAMES',','.join(json.dumps(x) for x in names));(out/'loader.c').write_text(source)
 run('aarch64-linux-gnu-gcc','-shared','-nostdlib','-Wl,-z,max-page-size=16384',out/'sample.S','-o',out/'original.so')
 run('aarch64-linux-gnu-gcc','-O2',out/'loader.c','-ldl','-o',out/'loader')
 baseline=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/'original.so');runs=[]
 for a12,seed in itertools.product((False,True),(1,2,3)):
  work=out/f'work-{int(a12)}-{seed}';work.mkdir(exist_ok=True);saved=lab.cp.secrets.randbelow;lab.cp.secrets.randbelow=lambda _:seed-1
  try:data,report=lab.cp.protect_bytes((out/'original.so').read_bytes(),[dict(symbol=n) for n in names],lab.cp.BACKEND,work,a12=a12)
  finally:lab.cp.secrets.randbelow=saved
  file=out/f'protected-{int(a12)}-{seed}.so';file.write_bytes(data);(out/f'protected-{int(a12)}-{seed}.json').write_text(json.dumps(report,indent=2)+'\n')
  actual=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',file);assert actual==baseline
  runs.append(dict(a12=a12,seed=seed,cases=len(baseline.splitlines()),sha256=hashlib.sha256(actual.encode()).hexdigest()));print('A20_COMPILER_SHAPES_PASS',runs[-1],flush=True)
 assert source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,functions=len(names),runs=runs),indent=2)+'\n')
if __name__=='__main__':main()
