#!/usr/bin/env python3
"""GNU assembly and target self-tests for native equivalences and PC fixups."""
import json,sys,struct,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run

def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A13-mutation';out.mkdir(parents=True,exist_ok=True)
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend')];source=ROOT/'android/tests/a13_mutation_probe.cpp'
    run('g++',*common,source,'-o',out/'host');host=run(out/'host');print(host,flush=True)
    run('aarch64-linux-gnu-g++',*common,source,'-o',out/'target');assert run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target')==host
    rows=[line.split('\t',1) for line in run(out/'host','--cases').splitlines()];expected=b''.join(struct.pack('<I',int(w,16)) for w,_ in rows)
    (out/'reference.S').write_text('.text\n.global _start\n_start:\n'+'\n'.join(a for _,a in rows)+'\n');run('aarch64-linux-gnu-as',out/'reference.S','-o',out/'reference.o');run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/'reference.o',out/'reference.bin');assert (out/'reference.bin').read_bytes()==expected
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,host=host,aarch64=host,assembler_cases=len(rows),assembler_match=True,reference_sha256=hashlib.sha256(expected).hexdigest()),indent=2)+'\n');print('A13_MUTATION_INTEGRATION_PASS assembler_cases='+str(len(rows)),flush=True)
if __name__=='__main__':main()
