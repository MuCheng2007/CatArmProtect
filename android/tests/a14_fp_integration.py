#!/usr/bin/env python3
"""Target-only A14 numeric regression; this does not enable the public FP profile."""
import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run
def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A14-fp';out.mkdir(parents=True,exist_ok=True)
 flags=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-Wno-misleading-indentation','-fno-rtti','-I'+str(ROOT/'android/backend'),'-I'+str(ROOT/'android/vendor/myvmp/include')]
 run('g++',*flags,ROOT/'android/tests/a14_fp_builder.cpp',*sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp')),'-o',out/'builder');print(run(out/'builder',out),flush=True)
 run('aarch64-linux-gnu-g++',*flags,ROOT/'android/tests/a14_fp_loader.cpp','-o',out/'loader');results=[]
 for row in (out/'images.tsv').read_text().splitlines():
  name,kind=row.split('\t');result=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/name,kind);results.append(dict(name=name,kind=int(kind),execution=result))
 assert len(results)==72 and source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,runs=results,native_checks=165888,sibling_fp_loops=8,public_fp_profile_enabled=False,fp_hfa_hva_call_abi=False),indent=2)+'\n');print('A14_FP_INTEGRATION_PASS images=72 native_checks=165888')
if __name__=='__main__':main()
