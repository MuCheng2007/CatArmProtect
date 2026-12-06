#!/usr/bin/env python3
"""Target exclusive width/pair/failure/CAS matrix and release/acquire publication."""
import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'android/tools'),str(ROOT/'android/tests')]
from a06_regression import source_identity
from a10_state_integration import run
from a14_matrix_integration import sections

def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A15-matrix';out.mkdir(parents=True,exist_ok=True)
 rows=[];asm=['.arch armv8.3-a'];functions=[]
 for width in (1,2,4,8):
  for acquire in (False,True):
   for release in (False,True):
    for clear in (False,True):
     suffix={1:'b',2:'h',4:'',8:''}[width];reg='x' if width==8 else 'w'
     body=[f'1: ld{"a" if acquire else ""}xr{suffix} {reg}4,[x0]']
     if clear:body+=['clrex']
     body += [f'st{"l" if release else ""}xr{suffix} w6,{reg}1,[x0]']
     if not clear:body+=['cbnz w6,1b']
     functions.append(body+['str x4,[x3]','mov x0,x6','ret']);rows.append([0,width,int(clear)])
 for width in (4,8):
  for acquire in (False,True):
   for release in (False,True):
    for clear in (False,True):
     reg='x' if width==8 else 'w';body=[f'1: ld{"a" if acquire else ""}xp {reg}4,{reg}5,[x0]']
     if clear:body+=['clrex']
     body += [f'st{"l" if release else ""}xp w6,{reg}1,{reg}2,[x0]']
     if not clear:body+=['cbnz w6,1b']
     functions.append(body+['stp x4,x5,[x3]','mov x0,x6','ret']);rows.append([1,width,int(clear)])
 for width in (1,2,4,8):
  for acquire in (False,True):
   for release in (False,True):
    reg='x' if width==8 else 'w';suffix={1:'b',2:'h',4:'',8:''}[width]
    functions.append([f'cas{"a" if acquire else ""}{"l" if release else ""}{suffix} {reg}1,{reg}2,[x0]','mov x0,x1','ret']);rows.append([2,width,0])
 functions += [['str x2,[x0]','stlr x2,[x1]','ret'],['1: ldar x4,[x1]','cmp x4,x2','b.ne 1b','ldr x0,[x0]','ret']];rows += [[3,8,0],[4,8,0]]
 functions += [['str x2,[x0]',barrier,'ldr x0,[x1]','ret'] for barrier in ('dmb ish','dsb ish')];rows += [[5,8,0],[6,8,0]]
 for i,body in enumerate(functions):asm += [f'.section .text.op{i},"ax",@progbits',*body]
 (out/'oracle.S').write_text('\n'.join(asm)+'\n');run('aarch64-linux-gnu-gcc','-c',out/'oracle.S','-o',out/'oracle.o');raw=sections((out/'oracle.o').read_bytes())
 for i in range(len(functions)):(out/f'original-{i}.bin').write_bytes(raw[f'.text.op{i}'])
 (out/'rows.tsv').write_text(''.join('\t'.join(map(str,row))+'\n' for row in rows))
 flags=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend'),'-I'+str(ROOT/'android/vendor/myvmp/include')]
 run('g++',*flags,ROOT/'android/tests/a15_matrix_builder.cpp',*sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp')),'-o',out/'builder');print(run(out/'builder',out,len(rows)),flush=True)
 run('aarch64-linux-gnu-g++',*flags,'-pthread',ROOT/'android/tests/a15_matrix_loader.cpp','-o',out/'loader');execution=run('qemu-aarch64','-cpu','max','-L','/usr/aarch64-linux-gnu',out/'loader',out);print(execution,flush=True)
 assert source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,images=len(rows)*8,operation_cases=rows,execution=execution,physical_memory_order_verified=False),indent=2)+'\n')
if __name__=='__main__':main()
