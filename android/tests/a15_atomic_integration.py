#!/usr/bin/env python3
"""QEMU contention regression, deliberately not physical memory-order admission."""
import json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'android/tools'))
from a06_regression import source_identity
from a10_state_integration import run
def main():
 identity=source_identity();out=ROOT/'build/android-milestones/A15-atomic';out.mkdir(parents=True,exist_ok=True)
 flags=['-std=c++20','-O2','-Wall','-Wextra','-Werror','-fno-rtti','-I'+str(ROOT/'android/backend'),'-I'+str(ROOT/'android/vendor/myvmp/include')]
 run('g++',*flags,ROOT/'android/tests/a15_atomic_builder.cpp',*sorted((ROOT/'android/vendor/myvmp/src').rglob('*.cpp')),'-o',out/'builder');run(out/'builder',out)
 run('aarch64-linux-gnu-g++',*flags,'-pthread',ROOT/'android/tests/a15_atomic_loader.cpp','-o',out/'loader');results=[]
 for name in (out/'images.tsv').read_text().splitlines():results.append(dict(name=name,execution=run('qemu-aarch64','-L','/usr/aarch64-linux-gnu',out/'loader',out/name)))
 assert len(results)==16 and source_identity()==identity
 (out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,source_identity=identity,runs=results,increments=64000,physical_memory_order_verified=False,bti_pac_verified=False,public_atomic_profile_enabled=False),indent=2)+'\n');print('A15_ATOMIC_INTEGRATION_PASS images=16 increments=64000 physical_admission=0')
if __name__=='__main__':main()
