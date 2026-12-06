#!/usr/bin/env python3
"""All eight layouts, CFG scenarios, live slot/transfer corruption and ABI sentinels."""
import json
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run

def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A11-matrix';out.mkdir(parents=True,exist_ok=True)
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend'),'-I'+str(ROOT/'android/vendor/myvmp/include')]
    sources=sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp'))
    run('g++',*common,ROOT/'android/tests/a11_matrix_builder.cpp',*sources,'-o',out/'builder')
    images=run(out/'builder',out);print(images,flush=True)
    run('aarch64-linux-gnu-g++',*common,ROOT/'android/tests/a11_matrix_loader.cpp','-o',out/'loader')
    results=[]
    for row in (out/'matrix.tsv').read_text().splitlines():
        name,kind,function,payload,key,poison=row.split('\t')
        execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/name,kind,function,payload)
        assert 'checks=256' in execution
        results.append(dict(name=name,key=int(key),kind=int(kind),unused_table_poisoned=bool(int(poison)),execution=execution))
    faults=[]
    for row in (out/'faults.tsv').read_text().splitlines():
        name,key,field=row.split('\t');p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(out/name),'0','0','0','fault'],capture_output=True,text=True,timeout=60)
        assert p.returncode==77,(row,p.returncode,p.stdout,p.stderr)
        faults.append(dict(name=name,key=int(key),field=field,exit_code=p.returncode))
    assert len(results)==92 and len(faults)==24
    assert {r['key'] for r in results}==set(range(8)) and sum(r['unused_table_poisoned'] for r in results)==4
    assert source_identity()==identity
    report=dict(schema=1,pass_=True,source_identity=identity,runs=results,faults=faults,layouts=8,native_checks=92*256,abi_sentinels=list(range(18,30)),placements=2,physical_device=False)
    (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    print('A11_MATRIX_INTEGRATION_PASS images=92 native_checks=23552 faults=24 layouts=8 abi_sentinels=18..29',flush=True)
if __name__=='__main__':main()
