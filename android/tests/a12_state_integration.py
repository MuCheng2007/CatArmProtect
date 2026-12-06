#!/usr/bin/env python3
"""Compare actual A64 state codecs with the independent host architectural model."""
import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run

def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A12-state';out.mkdir(parents=True,exist_ok=True)
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-Wno-misleading-indentation','-fno-rtti','-I'+str(ROOT/'android/vendor/myvmp/include')]
    sources=sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp'))
    run('g++',*common,'-I'+str(ROOT/'android/backend'),ROOT/'android/tests/a12_state_probe.cpp',*sources,'-o',out/'host');host=run(out/'host');print(host,flush=True)
    assembly='.arch armv8.1-a\n.text\n.global myvmp_state_encode,myvmp_state_decode,myvmp_state_transform\n'+(ROOT/'android/vendor/myvmp/runtime/aarch64_state_bridge.inc').read_text()+'\n.p2align 3\nmyvmp_bytecode: .space 32\n.section .note.GNU-stack,"",%progbits\n'
    (out/'reference.S').write_text(assembly)
    run('aarch64-linux-gnu-g++',*common,'-I'+str(ROOT/'android/backend'),ROOT/'android/tests/a12_state_probe.cpp',*sources,out/'reference.S','-o',out/'target')
    target=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target');assert target==host
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,host=host,aarch64=target,cases=8192,refusals=3,scope='GPR33/SP/NZCV projection; FP/vector host only'),indent=2)+'\n');print('A12_STATE_INTEGRATION_PASS native_cases=8192',flush=True)
if __name__=='__main__':main()
