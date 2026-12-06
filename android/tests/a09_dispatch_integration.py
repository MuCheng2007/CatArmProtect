#!/usr/bin/env python3
"""Independent branch relocation and real template/alias/table constraints."""
import hashlib
import json
from pathlib import Path
import struct
import re
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=180)
    if p.returncode:raise AssertionError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A09-dispatch';out.mkdir(parents=True,exist_ok=True)
    source=ROOT/'android/tests/a09_dispatch_probe.cpp';common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend')]
    run('g++',*common,source,'-o',out/'host');host=run(out/'host','--selftest');print(host,flush=True)
    run('aarch64-linux-gnu-g++',*common,source,'-o',out/'target');assert run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target','--selftest')==host
    rows=[line.split('\t') for line in run(out/'host','--cases').splitlines()]
    expected=b''.join(struct.pack('<I',int(word,16)) for word,_ in rows);(out/'expected.bin').write_bytes(expected)
    (out/'reference.S').write_text('.text\n.global _start\n_start:\n'+'\n'.join(row[1] for row in rows)+'\n')
    run('aarch64-linux-gnu-as',out/'reference.S','-o',out/'reference.o');run('aarch64-linux-gnu-ld','-Ttext=0x100000000',out/'reference.o','-o',out/'reference.elf')
    run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/'reference.elf',out/'reference.bin')
    assert (out/'reference.bin').read_bytes()==expected
    # An independently assembled signed table includes negative and positive entries.
    (out/'relative.S').write_text('.text\nback: nop\ntable: .word back-table\n.word forward-table\nforward: nop\n')
    run('aarch64-linux-gnu-as',out/'relative.S','-o',out/'relative.o');run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/'relative.o',out/'relative.bin')
    assert struct.unpack_from('<ii',(out/'relative.bin').read_bytes(),4)==(-4,8)
    template=ROOT/'android/vendor/myvmp/runtime/aarch64_vm.S'
    run('aarch64-linux-gnu-gcc','-c',template,'-o',out/'template.o')
    run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/'template.o',out/'template.bin')
    expected_template=bytes(int(x,16) for x in re.findall(r'0x([0-9a-f]{2})\b',(ROOT/'android/vendor/myvmp/include/myvmp/runtime/aarch64_blob.inc').read_text()))
    assert (out/'template.bin').read_bytes()==expected_template,'GNU and LLVM runtime template mismatch'
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,source_identity=identity,host_selftest=host,aarch64_selftest=host,assembler_cases=len(rows),relative_table=[-4,8],template_bytes=len(expected_template),gnu_llvm_template_match=True,reference_sha256=hashlib.sha256(expected).hexdigest(),pass_=True),indent=2)+'\n')
    print('A09_DISPATCH_INTEGRATION_PASS branch_reference_cases='+str(len(rows)))


if __name__=='__main__':main()
