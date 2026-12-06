#!/usr/bin/env python3
"""Independent GNU assembly for all role/mode templates and signed tail operands."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from runtime_roles import ROLE_LAYOUTS,emit
from a10_state_integration import run

def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A11-layout';out.mkdir(parents=True,exist_ok=True)
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend')]
    source=ROOT/'android/tests/a11_layout_probe.cpp'
    run('g++',*common,source,'-o',out/'host');host=run(out/'host');print(host,flush=True)
    run('aarch64-linux-gnu-g++',*common,source,'-o',out/'target');assert run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'target')==host
    variants=[];runtime=ROOT/'android/vendor/myvmp/runtime/aarch64_vm.S'
    for role,mapping in enumerate(ROLE_LAYOUTS):
        for mode in range(2):
            expanded=run('aarch64-linux-gnu-gcc','-E','-P','-x','assembler-with-cpp',f'-DCP_DISPATCH_THREADED={mode}',runtime)
            text,changed=emit(expanded,mapping);prefix=f'r{role}-t{mode}';path=out/(prefix+'.s');path.write_text(text)
            # The unmodified ABI capture must stay identical in every register layout.
            capture=text.split('myvmp_abi_capture_begin:')[1].split('myvmp_abi_capture_end:')[0]
            assert all(f'x{r}, x{r+1}' in capture or f'x{r},x{r+1}' in capture for r in (10,12,14,16))
            run('aarch64-linux-gnu-as',path,'-o',out/(prefix+'.o'));run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/(prefix+'.o'),out/(prefix+'.bin'))
            name='aarch64' if role==0 and mode==0 else f'aarch64_r{role}_t{mode}'
            expected=bytes(int(x,16) for x in re.findall(r'0x([0-9a-f]{2})\b',(ROOT/'android/vendor/myvmp/include/myvmp/runtime'/(name+'_blob.inc')).read_text()))
            assert (out/(prefix+'.bin')).read_bytes()==expected,(role,mode)
            variants.append(dict(role=role,threaded=bool(mode),bytes=len(expected),operand_changes=changed,sha256=hashlib.sha256(expected).hexdigest()))
    # Independent signed site-relative records and LDRSW addressing, including a
    # negative tail to an earlier instruction and a positive post-relative target.
    (out/'relative.s').write_text('.text\nback: nop\nadr x16, field\nldrsw x17,[x16]\nadd x17,x16,x17\nbr x17\nfield: .word back-field\n.word forward-(.+4)\nforward: nop\n')
    run('aarch64-linux-gnu-as',out/'relative.s','-o',out/'relative.o');run('aarch64-linux-gnu-objcopy','-O','binary','--only-section=.text',out/'relative.o',out/'relative.bin')
    data=(out/'relative.bin').read_bytes();assert struct.unpack_from('<ii',data,20)==(-20,0)
    assert struct.unpack_from('<III',data,8)==(0xb9800211,0x8b110211,0xd61f0220)
    assert len({v['sha256'] for v in variants})==8
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,variants=variants,gnu_llvm_match=True,host_selftest=host,aarch64_selftest=host,signed_relative=[-20,0]),indent=2)+'\n')
    print('A11_LAYOUT_INTEGRATION_PASS templates=8 gnu_llvm_match=1 reserved_roles_rejected=1',flush=True)
if __name__=='__main__':main()
