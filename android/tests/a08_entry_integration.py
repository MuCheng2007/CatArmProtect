#!/usr/bin/env python3
"""Typed entry boundary tests and real far ELF/dlopen execution under AArch64."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
sys.path.insert(0,str(ROOT/'android/tools'))
from android import catprotect_android as cp
from a06_regression import source_identity


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise AssertionError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    identity=source_identity()
    out=ROOT/'build/android-milestones/A08-entry';out.mkdir(parents=True,exist_ok=True)
    source=ROOT/'android/tests/a08_entry_probe.cpp'
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend')]
    run('g++',*common,source,'-o',out/'host-probe')
    host=run(out/'host-probe','--selftest');print(host,flush=True)
    run('aarch64-linux-gnu-g++',*common,source,'-o',out/'target-probe')
    assert run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target-probe','--selftest')==host
    execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target-probe','--execute');print(execution,flush=True)
    # Independent assembler: both page directions and both ABI scratch registers.
    cases=[]
    for target in (0x109000124,0xf7000124):
        for scratch in (16,17):
            # CLI deliberately chooses IP0; the IP1 encoding is tested by execution above.
            if scratch==17:continue
            fields=json.loads(run(cp.BACKEND,'--entry',hex(0x100000000),hex(target),'12','pie'))
            assembly=f'.text\n.global _start\n_start:\nadrp x{scratch}, .{(target & ~4095)-0x100000000:+d}\nadd x{scratch},x{scratch},#{target & 4095}\nbr x{scratch}\n'
            (out/'reference.S').write_text(assembly)
            run('aarch64-linux-gnu-as',out/'reference.S','-o',out/'reference.o')
            run('aarch64-linux-gnu-ld','-Ttext=0x100000000',out/'reference.o','-o',out/'reference.elf')
            run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/'reference.elf',out/'reference.bin')
            assert (out/'reference.bin').read_bytes()==cp.validate_entry(fields,0x100000000,target,12)
            cases.append(fields)
    # NOBITS far LOAD forces runtime placement >128 MiB without a huge file.
    (out/'far.S').write_text('''.text
.global far_leaf
.type far_leaf,%function
far_leaf:
add x0,x0,#7
add x0,x0,#0
add x0,x0,#0
ret
.size far_leaf,.-far_leaf
.global short_leaf
.type short_leaf,%function
short_leaf:
add x0,x0,#7
ret
.size short_leaf,.-short_leaf
.section .far,"aw",%nobits
.space 16384
.section .note.GNU-stack,"",%progbits
''')
    run('aarch64-linux-gnu-as',out/'far.S','-o',out/'far.o')
    (out/'loader.c').write_text('''#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
int main(int argc,char**argv){if(argc!=2&&argc!=3)return 2;void*h=dlopen(argv[1],RTLD_NOW);if(!h){puts(dlerror());return 3;}
uint64_t(*fn)(uint64_t)=dlsym(h,argc==3?argv[2]:"far_leaf");if(!fn)return 4;for(uint64_t i=0;i<4096;i++)if(fn(i)!=i+7)return 5;
dlclose(h);puts("FAR_ELF_PASS cases=4096");return 0;}
''')
    run('aarch64-linux-gnu-gcc','-O2',out/'loader.c','-ldl','-o',out/'loader')
    execute=lambda path,*args:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',path,*args)
    runs=[];refusals=[]
    for address in (0x9000000,0x140000000):
        original=out/f'original-{address:x}.so'
        run('aarch64-linux-gnu-ld','-shared','-z','max-page-size=16384',f'--section-start=.far={address:#x}',out/'far.o','-o',original)
        data=original.read_bytes();assert len(data)<65536
        if address==0x9000000:
            baseline=execute(original)
            for i in range(3):
                with tempfile.TemporaryDirectory(dir=out) as tmp:
                    protected,report=cp.protect_bytes(data,[dict(symbol='far_leaf')],cp.BACKEND,Path(tmp))
                record=report['functions'][0];assert record['entry_kind']=='adrp-add-br' and record['entry_size']==12
                assert record['payload_va']-record['va']>=1<<27
                assert protected[record['offset']:record['offset']+12]==bytes.fromhex(record['entry_hex'])
                word,=struct.unpack_from('<I',protected,record['offset']+12);assert word&0xffe0001f==0xd4200000
                path=out/f'protected-{i}.so';path.write_bytes(protected)
                assert execute(path)==baseline
                runs.append(report);print('far ELF',i,baseline,flush=True)
            near_selection=[dict(symbol='short_leaf')]
        else:near_selection=[dict(symbol='far_leaf'),dict(symbol='short_leaf')]
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            protected,report=cp.protect_bytes(data,near_selection,cp.BACKEND,Path(tmp))
        path=out/f'near-{address:x}.so';path.write_bytes(protected)
        for function in report['functions']:
            assert function['placement']=='near-rx-payload' and function['entry_kind']=='b26'
            assert abs(function['payload_va']-function['va'])<1<<27
            assert execute(path,function['name'])=='FAR_ELF_PASS cases=4096'
        runs.append(report)
        print('near RX',hex(address),'functions='+str(len(report['functions'])),flush=True)
    for va,occupied in [(0x1000,[(0,0x9000000)]),((1<<64)-4096,[(0,(1<<64)-1)])]:
        try:cp.allocate_near(va,1<<20,occupied)
        except cp.Rejected as error:refusals.append(str(error))
        else:raise AssertionError('occupied/overflowing near placement accepted')
    # Corrupt metadata must not be accepted by the independently decoding writer.
    valid=cases[0];bad=[]
    for key,value in [('entry_size',4),('entry_scratch',18),('entry_position_independent',False),('entry_hex','00'*12),('entry_kind','literal-br-absolute')]:
        try:cp.validate_entry(dict(valid,**{key:value}),0x100000000,0x109000124,12)
        except cp.Rejected as error:bad.append(str(error))
        else:raise AssertionError('invalid backend entry accepted')
    assert source_identity()==identity,'source/backend changed during entry tests'
    report=dict(schema=1,source_identity=identity,host_selftest=host,aarch64_execution=execution,
                assembler_cases=cases,runs=runs,refusals=refusals,metadata_refusals=bad,physical_device=False)
    (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    print('A08_ENTRY_INTEGRATION_PASS page_layouts=3 near_layouts=2 calls=24576')


if __name__=='__main__':main()
