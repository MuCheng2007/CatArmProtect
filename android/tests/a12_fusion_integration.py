#!/usr/bin/env python3
"""Fused/unfused native results, flags, memory, recursive returns and observed bridges."""
import json,re,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run

def main():
    identity=source_identity();out=ROOT/'build/android-milestones/A12-fusion';out.mkdir(parents=True,exist_ok=True)
    common=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend'),'-I'+str(ROOT/'android/vendor/myvmp/include')]
    sources=sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp'))
    run('g++',*common,ROOT/'android/tests/a12_fusion_builder.cpp',*sources,'-o',out/'builder');print(run(out/'builder',out),flush=True)
    run('aarch64-linux-gnu-g++',*common,ROOT/'android/tests/a12_fusion_loader.cpp','-o',out/'loader')
    results=[]
    for row in (out/'images.tsv').read_text().splitlines():
        name,kind,key,fusion,sibling,trace,fused=row.split('\t');execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/name,kind,trace)
        assert 'checks=256' in execution
        transitions=int(re.search(r'transitions=(\d+)',execution)[1]);assert (int(sibling)==0 or transitions>0)
        results.append(dict(name=name,kind=int(kind),key=int(key),fusion=bool(int(fusion)),sibling=bool(int(sibling)),fused_handlers=int(fused),transitions=transitions,execution=execution))
    assert len(results)==160 and sum(r['fused_handlers']>0 for r in results)==64
    assert source_identity()==identity
    report=dict(schema=1,pass_=True,source_identity=identity,runs=results,images=160,native_checks=40960,observed_transitions=sum(r['transitions'] for r in results),fused_images=64,flags_memory_differential=True)
    (out/'results.json').write_text(json.dumps(report,indent=2)+'\n');print('A12_FUSION_INTEGRATION_PASS images=160 native_checks=40960 transitions='+str(report['observed_transitions']),flush=True)
if __name__=='__main__':main()
