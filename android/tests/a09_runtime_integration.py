#!/usr/bin/env python3
"""Same native IR across seeds, real handler pruning and corrupted dispatch faults."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/'android/tools'))
from android import catprotect_android as cp
from a06_regression import source_identity


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise AssertionError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A09-runtime';out.mkdir(parents=True,exist_ok=True)
    (out/'fixture.S').write_text('''.text
.global cp_small
.type cp_small,%function
cp_small: add x0,x0,#7
ret
.size cp_small,.-cp_small
.global cp_branch
.type cp_branch,%function
cp_branch: cmp x0,#7
b.hi 1f
add x0,x0,#3
ret
1: eor x0,x0,#255
ret
.size cp_branch,.-cp_branch
.global cp_memory
.type cp_memory,%function
cp_memory: ldr x2,[x0]
add x2,x2,x1
str x2,[x0]
mov x0,x2
ret
.size cp_memory,.-cp_memory
.section .note.GNU-stack,"",%progbits
''')
    run('aarch64-linux-gnu-gcc','-shared','-fPIC','-Wl,-z,max-page-size=16384',out/'fixture.S','-o',out/'original.so')
    (out/'loader.c').write_text('''#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ucontext.h>
#include <unistd.h>
static void trap(int s,siginfo_t*i,void*c){(void)s;(void)i;uintptr_t pc=((ucontext_t*)c)->uc_mcontext.pc;_exit(*(uint32_t*)pc==0xd43800c0?77:78);}
int main(int argc,char**argv){if(argc<2)return 2;if(argc==3){struct sigaction a={.sa_sigaction=trap,.sa_flags=SA_SIGINFO};sigaction(SIGTRAP,&a,0);}
for(unsigned repeat=0;repeat<3;repeat++){void*h=dlopen(argv[1],RTLD_NOW);if(!h){puts(dlerror());return 3;}
uint64_t(*small)(uint64_t)=dlsym(h,"cp_small"),(*branch)(uint64_t)=dlsym(h,"cp_branch"),(*memory)(uint64_t*,uint64_t)=dlsym(h,"cp_memory");if(!small||!branch||!memory)return 4;
for(uint64_t n=0;n<4096;n++){uint64_t x=n%2?(UINT64_C(0x100000005)*n):n%16;if(small(x)!=x+7)return 5;if(branch(x)!=(x>7?(x^255):x+3))return 6;uint64_t v=x;if(memory(&v,n)!=x+n||v!=x+n)return 7;}
dlclose(h);}puts("A09_RUNTIME_PASS checks=36864 unloads=3");return 0;}
''')
    run('aarch64-linux-gnu-gcc','-O2',out/'loader.c','-ldl','-o',out/'loader')
    execute=lambda path:run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',path)
    baseline=execute(out/'original.so');data=(out/'original.so').read_bytes();runs=[];structures=[]
    for index,seed in enumerate((1,7,0x12345678,0xffffffff)):
        with tempfile.TemporaryDirectory(dir=out) as tmp,patch.object(cp.secrets,'randbelow',return_value=seed-1):
            protected,report=cp.protect_bytes(data,[dict(symbol=name) for name in ('cp_small','cp_branch','cp_memory')],cp.BACKEND,Path(tmp))
        path=out/f'protected-{index}.so';path.write_bytes(protected);assert execute(path)==baseline
        for function in report['functions']:
            begin=function['payload_offset'];blob=protected[begin:begin+function['payload_bytes']];cp.validate_runtime_layout(function,blob)
            assert function['runtime_bytes']<function['runtime_template_bytes']
            assert function['runtime_kept_instructions']<function['runtime_original_instructions']-200
            assert not any('fp_' in h['name'] or 'vector_' in h['name'] for h in function['runtime_handlers'])
            assert struct.unpack_from('<I',blob,function['runtime_bytes']+8)[0]==function['runtime_variant_mask']
            assert all(struct.unpack_from('<i',blob,function['dispatch_table_offset']+h['physical']*4)[0]<0 for h in function['runtime_handlers'])
        small=report['functions'][0]
        structures.append(dict(seed=seed,variant_mask=small['runtime_variant_mask'],logical_handlers=sorted(set(h['logical'] for h in small['runtime_handlers'])),gates=len(small['runtime_handlers']),instructions=small['runtime_kept_instructions'],bytes=small['runtime_bytes'],code_sha256=hashlib.sha256(protected[small['payload_offset']:small['payload_offset']+small['dispatch_gates_begin']]).hexdigest()))
        (out/f'protected-{index}.json').write_text(json.dumps(report,indent=2)+'\n');runs.append(report);print('seed',seed,baseline,'runtime='+str(small['runtime_bytes']),flush=True)
    assert len({row['variant_mask'] for row in structures})>1 and len({row['code_sha256'] for row in structures})>1
    assert len({(row['instructions'],tuple(row['logical_handlers'])) for row in structures})>1
    assert any(len(f['runtime_handlers'])>len(set(h['logical'] for h in f['runtime_handlers'])) for r in runs for f in r['functions'])
    original=(out/'protected-0.so').read_bytes();function=runs[0]['functions'][0];start=function['payload_offset'];table=start+function['dispatch_table_offset'];slot=function['runtime_first_slot'];gate=next(h['gate'] for h in function['runtime_handlers'] if h['physical']==slot)
    faults=[]
    for name,target in [('table-base',function['dispatch_table_offset']),('middle-of-gate',gate+4),('below-code',-4),('gate-end',function['dispatch_gates_end'])]:
        changed=bytearray(original);struct.pack_into('<i',changed,table+slot*4,target-function['dispatch_table_offset']);faults.append((name,changed))
        try:cp.validate_runtime_layout(function,changed[start:start+function['payload_bytes']])
        except cp.Rejected:pass
        else:raise AssertionError('writer accepted corrupt '+name)
    changed=bytearray(original);header=start+function['runtime_bytes'];struct.pack_into('<I',changed,header+16,function['dispatch_index_xor']^256);faults.append(('index-over-255',changed))
    sizes=header+32+function['blocks']*4;assigned={h['physical'] for h in function['runtime_handlers']}
    missing=next(n for n in range(256) if n not in assigned and original[sizes+n]==0)
    changed=bytearray(original);struct.pack_into('<I',changed,header+16,function['dispatch_index_xor']^slot^missing);faults.append(('unassigned-opcode',changed))
    fault_results=[]
    for name,changed in faults:
        path=out/(name+'.so');path.write_bytes(changed)
        p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(path),'fault'],capture_output=True,text=True,timeout=60)
        assert p.returncode==77,(name,p.returncode,p.stdout,p.stderr)
        fault_results.append(dict(name=name,exit_code=p.returncode));print(name,'C006',flush=True)
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,source_identity=identity,pass_=True,baseline=baseline,seeds=structures,runs=runs,faults=fault_results,protected_checks=147456,physical_device=False),indent=2)+'\n')
    print('A09_RUNTIME_INTEGRATION_PASS seeds=4 checks=147456 native_faults=6')


if __name__=='__main__':main()
