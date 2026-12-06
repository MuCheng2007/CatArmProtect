#!/usr/bin/env python3
"""Execute canonical CFG states: joins, loops, recursive CallVM and two profiles."""
import json
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity


def run(*args):
    p=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=240)
    if p.returncode:raise AssertionError(f'{args}: {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout.strip()


def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A10-state';out.mkdir(parents=True,exist_ok=True)
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend'),'-I'+str(ROOT/'android/vendor/myvmp/include')]
    sources=sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp'))
    run('g++',*common,ROOT/'android/tests/a10_state_builder.cpp',*sources,'-o',out/'builder')
    images=run(out/'builder',out);print(images,flush=True)
    run('aarch64-linux-gnu-g++',*common,ROOT/'android/tests/a10_state_loader.cpp','-o',out/'loader')
    results=[]
    for row in (out/'images.tsv').read_text().splitlines():
        name,kind,function,payload,bridges=row.split('\t');execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/name,kind,function,payload)
        assert 'checks=256' in execution
        results.append(dict(name=name,kind=int(kind),function_va=int(function),payload_va=int(payload),bridges=int(bridges),execution=execution))
    faults=[]
    for name in ('bad-bitmap','bad-format','bad-window','bad-target'):
        p=subprocess.run(['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(out/'loader'),str(out/(name+'.bin')),'1' if name=='bad-target' else '0','0','0','fault'],capture_output=True,text=True,timeout=60)
        assert p.returncode==77,(name,p.returncode,p.stdout,p.stderr);faults.append(dict(name=name,exit_code=p.returncode));print(name,'C006',flush=True)
    assert len(results)==36 and sum(r['bridges'] for r in results)>0
    assert source_identity()==identity
    (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,images=images,runs=results,faults=faults,native_checks=36*256,physical_device=False),indent=2)+'\n')
    print('A10_STATE_INTEGRATION_PASS images=36 native_checks=9216 faults=4')


if __name__=='__main__':main()
