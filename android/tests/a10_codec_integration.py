#!/usr/bin/env python3
"""Independent Python arithmetic reference and the actual generated A64 codec."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise AssertionError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def reference(data,seed,spec):
    mask64=(1<<64)-1
    def rol(value,r,bits):
        r%=bits;return ((value<<r)|(value>>(bits-r if r else bits)))&((1<<bits)-1)
    fields=[];at=0
    while at<len(data):
        n=8
        while n>len(data)-at:n//=2
        fields.append((at,n));at+=n
    if seed&1:fields.reverse()
    out=bytearray(data);state=(seed<<32)|seed
    for at,n in fields:
        bits=n*8;mask=(1<<bits)-1;value=int.from_bytes(data[at:at+n],'little')
        for step in spec['steps']:
            if step=='xor_key':value^=state
            elif step=='add_rotated_key':value+=rol(state,spec['bias_rotation'],64)
            elif step=='rotate_key':value=rol(value&mask,state&(bits-1),bits)
            else:raise AssertionError(step)
            value&=mask
        out[at:at+n]=value.to_bytes(n,'big' if seed&2 else 'little')
        state=rol((state&(~mask&mask64))|((value^state)&mask),spec['state_rotation'],64)^int(spec['state_constant'],0)
    return bytes(out)


def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A10-codec';out.mkdir(parents=True,exist_ok=True)
    run(sys.executable,ROOT/'android/tools/generate_field_codec.py','--check')
    source=ROOT/'android/tests/a10_codec_probe.cpp';common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend')]
    run('g++',*common,source,'-o',out/'host');host=run(out/'host','--selftest');print(host,flush=True)
    rows=run(out/'host','--cases');(out/'cases.tsv').write_text(rows+'\n');spec=json.loads((ROOT/'android/backend/codec/spec.json').read_text())
    cases=rows.splitlines()
    for row in cases:
        seed,plain,cipher=row.split('\t');assert reference(bytes.fromhex(plain),int(seed),spec)==bytes.fromhex(cipher)
    (out/'probe.S').write_text('''.text
.global cp_codec_probe
.type cp_codec_probe,%function
cp_codec_probe:
stp x29,x30,[sp,#-16]!
mov x11,x0
mov w12,w1
mov w13,w2
mov w6,w3
bl myvmp_field_codec
ldp x29,x30,[sp],#16
ret
#include "aarch64_field_codec.inc"
.section .note.GNU-stack,"",%progbits
''')
    run('aarch64-linux-gnu-g++',*common,'-I'+str(ROOT/'android/vendor/myvmp/runtime'),source,out/'probe.S','-o',out/'target')
    assert run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target','--selftest')==host
    execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target','--execute');print(execution,flush=True)
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,host_selftest=host,aarch64_selftest=host,aarch64_execution=execution,independent_cases=len(cases),spec_sha256=hashlib.sha256((ROOT/'android/backend/codec/spec.json').read_bytes()).hexdigest()),indent=2)+'\n')
    print('A10_CODEC_INTEGRATION_PASS independent_cases='+str(len(cases)))


if __name__=='__main__':main()
