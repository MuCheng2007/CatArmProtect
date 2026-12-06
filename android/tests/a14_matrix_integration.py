#!/usr/bin/env python3
"""Exact target oracle for every implemented scalar/128-bit SIMD operation family."""
import json, struct, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run

def operations():
    ops=[]
    for size in ('s','d'):
        for op in ('fadd','fsub','fmul','fdiv','fmin','fmax','fminnm','fmaxnm'):
            ops.append(f'{op} {size}0,{size}0,{size}1')
        ops += [f'fmadd {size}0,{size}0,{size}1,{size}2']
        for op in ('fcmp','fcmpe'): ops.append(f'{op} {size}0,{size}1')
        for op in ('fccmp','fccmpe'):
            for cond in ('eq','ne'): ops.append(f'{op} {size}0,{size}1,#9,{cond}')
        for cond in ('eq','ne'): ops.append(f'fcsel {size}0,{size}0,{size}1,{cond}')
        for op in ('fabs','fneg','fsqrt'): ops.append(f'{op} {size}0,{size}0')
        ops.append(f'fmov {size}0,#1.0')
        for integer in ('w','x'):
            for op in ('scvtf','ucvtf'): ops.append(f'{op} {size}0,{integer}5')
            for op in ('fcvtzs','fcvtzu'): ops.append(f'{op} {integer}5,{size}0')
    ops+=['fcvt d0,s0','fcvt s0,d0']
    for lane in ('16b','8h','4s','2d'):
        for op in ('add','sub','cmeq','cmgt'): ops.append(f'{op} v0.{lane},v0.{lane},v1.{lane}')
        bits={'16b':8,'8h':16,'4s':32,'2d':64}[lane]
        for shift in (0,bits-1): ops.append(f'shl v0.{lane},v0.{lane},#{shift}')
        for shift in (1,bits): ops.append(f'ushr v0.{lane},v0.{lane},#{shift}')
    for op in ('and','orr','eor','bsl'): ops.append(f'{op} v0.16b,v0.16b,v1.16b')
    for shift in (0,1,15): ops.append(f'ext v0.16b,v0.16b,v1.16b,#{shift}')
    for lane in ('4s','2d'):
        for op in ('fadd','fsub','fmul','fdiv'): ops.append(f'{op} v0.{lane},v0.{lane},v1.{lane}')
    ops+=['movz xzr,#1\nmsr fpsr,xzr','add xzr,x4,x4\nmsr fpsr,xzr','movz xzr,#1\nadd x5,xzr,x4']
    ops+=['movi v0.2d,#0','mrs x5,fpcr','mrs x5,fpsr','msr fpcr,x5','msr fpsr,x5','mrs xzr,fpcr','msr fpsr,xzr']
    return ops

def sections(data):
    h=struct.unpack_from('<16sHHIQQQIHHHHHH',data)
    rows=[struct.unpack_from('<IIQQQQIIQQ',data,h[6]+i*h[11]) for i in range(h[12])]
    n=rows[h[13]]; names=data[n[4]:n[4]+n[5]]
    return {names[s[0]:].split(b'\0',1)[0].decode():data[s[4]:s[4]+s[5]] for s in rows}

def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A14-matrix';out.mkdir(parents=True,exist_ok=True)
    ops=operations();asm=[]
    for i,op in enumerate(ops):
        asm += [f'.section .text.op{i},"ax",@progbits','ldr q0,[x0]','ldr q1,[x1]','ldr q2,[x2]','mov x5,x4','cmp x4,#0',op,
                'str q0,[x3]','str x5,[x3,#16]','mrs x6,fpcr','str x6,[x3,#24]','mrs x6,fpsr','str x6,[x3,#32]']
        for n,cond in enumerate(('mi','eq','hs','vs')): asm += [f'cset x6,{cond}',f'str x6,[x3,#{40+n*8}]']
        asm+=['ret']
    (out/'oracle.S').write_text('\n'.join(asm)+'\n');run('aarch64-linux-gnu-gcc','-c',out/'oracle.S','-o',out/'oracle.o')
    raw=sections((out/'oracle.o').read_bytes())
    for i in range(len(ops)): (out/f'original-{i}.bin').write_bytes(raw[f'.text.op{i}'])
    # Encodings are produced by GNU as rather than guessed constants.
    negatives=['ptrue p0.b','add z0.s,z0.s,z1.s','fadd z0.s,p0/m,z0.s,z1.s','ld1b {z0.b},p0/z,[x0]',
               'smstart sm','smstop sm','zero {za}','mrs x0,zcr_el1','mrs x0,svcr',
               'add v0.8b,v0.8b,v1.8b','fadd v0.2s,v0.2s,v1.2s']
    (out/'negative.S').write_text('.arch armv9-a+sve+sme\n.text\n'+'\n'.join(negatives)+'\n')
    run('aarch64-linux-gnu-gcc','-c',out/'negative.S','-o',out/'negative.o')
    (out/'negative.bin').write_bytes(sections((out/'negative.o').read_bytes())['.text'])
    flags=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend'),'-I'+str(ROOT/'android/vendor/myvmp/include')]
    run('g++',*flags,ROOT/'android/tests/a14_matrix_builder.cpp',*sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp')),'-o',out/'builder')
    print(run(out/'builder',out,len(ops)),flush=True)
    run('aarch64-linux-gnu-g++',*flags,ROOT/'android/tests/a14_matrix_loader.cpp','-o',out/'loader')
    result=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out,len(ops));print(result,flush=True)
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,operations=ops,negative_operations=negatives,images=len(ops)*8,execution=result,hardware_verified=False),indent=2)+'\n')
if __name__=='__main__':main()
