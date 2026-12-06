#!/usr/bin/env python3
"""Independent assembler reference for production native HandlerPlan stubs."""
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'android/tools'))
from android.native_codegen import stub
from a06_regression import source_identity


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise AssertionError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def references(base):
    cases=[]
    def call(code,target):
        pc=base+len(code)*4
        if -(1<<27)<=target-pc<(1<<27):code.extend([f'bl .{target-pc:+d}','nop','nop'])
        else:code.extend([f'adrp x16, .{(target&~4095)-(pc&~4095):+d}',f'add x16,x16,#{target&4095}','blr x16'])
    targets=[base+0x1000,base-0x8000]
    code=['sub sp,sp,#48','str x29,[sp]','str x30,[sp,#8]','str x0,[sp,#16]','str x1,[sp,#24]','str x2,[sp,#32]','str x18,[sp,#40]']
    for target in targets:
        code.extend(['ldr x0,[sp,#16]','ldr x1,[sp,#24]','ldr x2,[sp,#32]']);call(code,target);code.append('ldr x18,[sp,#40]')
    code.extend(['ldr x29,[sp]','ldr x30,[sp,#8]','add sp,sp,#48','ret'])
    cases.append(('constructor',targets,code))
    for business in (base+0x2000,base+0x9000124):
        code=['sub sp,sp,#256']+[f'str x{n},[sp,#{64+n*8}]' for n in range(18)]+['str x18,[sp,#208]','str x30,[sp,#216]']
        call(code,base+0x1000);code.append('str w0,[sp,#224]')
        for n in range(0,64,8):code.extend([f'ldr x9,[sp,#{256+n}]',f'str x9,[sp,#{n}]'])
        code.extend(f'ldr x{n},[sp,#{64+n*8}]' for n in range(18));code.append('ldr x18,[sp,#208]')
        call(code,business);code.extend(['str x0,[sp,#232]','str x1,[sp,#240]','ldr w0,[sp,#224]']);call(code,base+0x3000)
        code.extend(['ldr x0,[sp,#232]','ldr x1,[sp,#240]','ldr x18,[sp,#208]','ldr x30,[sp,#216]','add sp,sp,#256','ret'])
        cases.append(('gateway',[base+0x1000,business,base+0x3000,64],code))
    code=['sub sp,sp,#32','str x29,[sp]','str x30,[sp,#8]','str x18,[sp,#16]']
    code.append(f'adr x0, .{0x5000-len(code)*4:+d}')
    code.extend(['movz x1,#16384','movk x1,#0,lsl #16','movk x1,#0,lsl #32','movk x1,#0,lsl #48']);call(code,base+0x1000)
    code.extend(['ldr x18,[sp,#16]','ldr x29,[sp]','ldr x30,[sp,#8]','add sp,sp,#32','ret'])
    cases.append(('relro',[base+0x1000,base+0x5000,16384],code))
    cases.append(('jni',[13,base+0x1000],['mov x4,x13',f'b .{0x1000-4:+d}']))
    cases.append(('call',[base+0x1000],[f'bl .+{0x1000}']))
    return cases


def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A08-handler';out.mkdir(parents=True,exist_ok=True)
    source=ROOT/'android/tests/a08_handler_probe.cpp'
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend')]
    run('g++',*common,source,'-o',out/'host-probe');host=run(out/'host-probe','--selftest');print(host,flush=True)
    run('aarch64-linux-gnu-g++',*common,source,'-o',out/'target-probe')
    assert run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target-probe','--selftest')==host
    execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target-probe','--execute');print(execution,flush=True)
    rows=[];base=0x100000000
    for index,(kind,args,code) in enumerate(references(base)):
        directory=out/str(index);directory.mkdir(exist_ok=True)
        (directory/'reference.S').write_text('.text\n.global _start\n_start:\n'+'\n'.join(code)+'\n')
        run('aarch64-linux-gnu-as',directory/'reference.S','-o',directory/'reference.o')
        run('aarch64-linux-gnu-ld','-Ttext='+hex(base),directory/'reference.o','-o',directory/'reference.elf')
        run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',directory/'reference.elf',directory/'reference.bin')
        actual=stub(kind,base,*args);(directory/'generated.bin').write_bytes(actual)
        assert actual==(directory/'reference.bin').read_bytes(),kind+' reference mismatch'
        rows.append(dict(kind=kind,args=args,bytes=len(actual),instructions=len(code)))
    assert source_identity()==identity,'source/backend changed during handler validation'
    (out/'results.json').write_text(json.dumps(dict(schema=1,source_identity=identity,host_selftest=host,aarch64_execution=execution,assembler_cases=rows,physical_device=False),indent=2)+'\n')
    print('A08_HANDLER_INTEGRATION_PASS production_stub_references=6')


if __name__=='__main__':main()
