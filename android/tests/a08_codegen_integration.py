#!/usr/bin/env python3
"""Compare the independent encoder with GNU as/ld and execute generated A64."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise RuntimeError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    identity=source_identity()
    out=ROOT/'build/android-milestones/A08-codegen';out.mkdir(parents=True,exist_ok=True)
    source=ROOT/'android/tests/a08_codegen_probe.cpp';include=ROOT/'android/backend'
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(include)]
    host=out/'host';native=out/'aarch64-probe'
    run('g++',*common,source,'-o',host)
    selftest=run(host,'--selftest');print(selftest,flush=True)
    cases=run(host,'--cases');(out/'cases.tsv').write_text(cases+'\n')
    rows=[line.split('\t',1) for line in cases.splitlines()]
    expected=b''.join(struct.pack('<I',int(word,16)) for word,_ in rows)
    (out/'expected.bin').write_bytes(expected)
    (out/'reference.S').write_text('.text\n.global _start\n_start:\n'+'\n'.join(text for _,text in rows)+'\n')
    run('aarch64-linux-gnu-as',out/'reference.S','-o',out/'reference.o')
    run('aarch64-linux-gnu-ld','-Ttext=0x100000000',out/'reference.o','-o',out/'reference.elf')
    run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/'reference.elf',out/'reference.bin')
    actual=(out/'reference.bin').read_bytes()
    if actual!=expected:
        bad=[dict(index=i,assembly=rows[i][1],expected=hex(struct.unpack_from('<I',expected,i*4)[0]),actual=hex(struct.unpack_from('<I',actual,i*4)[0])) for i in range(min(len(actual),len(expected))//4) if actual[i*4:i*4+4]!=expected[i*4:i*4+4]]
        raise AssertionError(json.dumps(bad[:12],indent=2))
    run('aarch64-linux-gnu-g++',*common,source,'-o',native)
    target_selftest=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',native,'--selftest')
    assert target_selftest==selftest
    execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',native,'--execute');print(execution,flush=True)
    assert source_identity()==identity,'source/backend changed during codegen tests'
    report=dict(schema=1,source_identity=identity['sha256'],assembler_cases=len(rows),assembler_match=True,reference_sha256=hashlib.sha256(actual).hexdigest(),host_selftest=selftest,
        aarch64_selftest=target_selftest,aarch64_execution=execution,physical_device=False,compiler=run('g++','-dumpfullversion'),
        cross_compiler=run('aarch64-linux-gnu-g++','-dumpfullversion'),assembler=run('aarch64-linux-gnu-as','--version').splitlines()[0])
    (out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print('A08_CODEGEN_INTEGRATION_PASS cases='+str(len(rows)))


if __name__=='__main__':main()
