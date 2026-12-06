#!/usr/bin/env python3
"""Self-contained source validation: bootstrap fixtures, then quick or full tests.

SPDX-License-Identifier: GPL-3.0-only
"""
import argparse
from concurrent.futures import ThreadPoolExecutor,as_completed
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from a06_regression import ROOT,source_identity
from check_architecture import CHECKS

BASE=['call_integration','stack_boundary_integration','thread_budget_integration','guard_injection_integration',
      'pthread_integration','thread_entry_integration','jni_table_integration','tls_destructor_integration','a06_completion_integration']
EXTRA=['jni_slot_integration','thread_pointer_integration','indexed_stack_integration','tst_immediate_regression',
       'jni_utf_integration','jni_bytes_integration','a08_codegen_integration','a08_entry_integration','a08_handler_integration',
       'a09_dispatch_integration','a09_runtime_integration','a10_codec_integration','a10_state_integration',
       'a11_layout_integration','a11_matrix_integration','a12_state_integration','a12_fusion_integration',
       'a13_mutation_integration','a13_modes_integration','a14_fp_integration','a15_atomic_integration',
       'a14_fp_abi_integration','a14_matrix_integration','a15_matrix_integration','a15_hardened_integration',
       'a16_unwind_integration','a18_guest_eh_integration','a19_nonlocal_integration','a20_compiler_shapes_integration']

def bootstrap():
    """All fixtures are built from public source; no local evidence is required."""
    directory=ROOT/'build/android-demo-v1';directory.mkdir(parents=True,exist_ok=True)
    subprocess.run(['aarch64-linux-gnu-gcc','-shared','-nostdlib','-O1','-fno-builtin','-fno-stack-protector',
                    '-fno-asynchronous-unwind-tables','-Wl,-z,max-page-size=16384,-soname,libcatprotectdemo.so',
                    str(ROOT/'android/examples/native.S'),str(ROOT/'android/examples/portable.c'),
                    '-o',str(directory/'libcatprotectdemo.so')],cwd=ROOT,check=True)
    legacy=ROOT/'build/android-milestones/A02-demo';legacy.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(directory/'libcatprotectdemo.so',legacy/'libcatprotectdemo.so')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--full',action='store_true');p.add_argument('--bootstrap-only',action='store_true');p.add_argument('--jobs',type=int,choices=range(1,5),default=1);p.add_argument('--output',type=Path);a=p.parse_args()
    if sys.platform=='win32':p.error('run this driver in Linux or WSL; Windows APK tools are separate')
    if not a.bootstrap_only and a.output is None:p.error('--output is required')
    if a.output is not None and a.output.exists():p.error('use a new output directory')
    subprocess.run(['sh',str(ROOT/'android/backend/build.sh')],cwd=ROOT,check=True)
    bootstrap()
    if a.bootstrap_only:print('PUBLIC_FIXTURES_BUILT');return
    out=a.output.resolve();out.mkdir(parents=True);identity=source_identity();runs=[]
    jobs=[('architecture-'+name,[sys.executable,str(ROOT/'android/tools/check_architecture.py'),'--check',name]) for name in CHECKS]
    jobs += [('python-units',[sys.executable,'-m','unittest','discover','-s','android/tests','-p','test_*.py'])]
    names=[*BASE,*EXTRA] if a.full else ['a18_guest_eh_integration','a19_nonlocal_integration','a20_compiler_shapes_integration']
    jobs += [(name,[sys.executable,str(ROOT/'android/tests'/(name+'.py'))]) for name in names]
    jobs += [('width',[sys.executable,str(ROOT/'android/tests/width_regression.py'),'--output',str(out/'width')]),
             ('leaf',[sys.executable,str(ROOT/'android/tests/elf_integration.py'),'--demo-dir',str(ROOT/'build/android-demo-v1')])]
    assert len(jobs)==(45 if a.full else 10)
    def execute(job):
        name,command=job
        before=time.monotonic()
        with (out/(name+'.log')).open('w',encoding='utf-8') as log:
            try:code=subprocess.run(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=3600).returncode
            except subprocess.TimeoutExpired:log.write('\nSUITE_TIMEOUT\n');code=124
        return dict(name=name,command=command,exit_code=code,seconds=round(time.monotonic()-before,3))
    order={name:index for index,(name,_) in enumerate(jobs)};stable=True
    # Suites have independent output directories. Build shared inputs/backend
    # once above; workers only execute tests against that fixed source identity.
    with ThreadPoolExecutor(max_workers=a.jobs) as pool:
        for future in as_completed([pool.submit(execute,job) for job in jobs]):
            run=future.result();runs.append(run);runs.sort(key=lambda row:order[row['name']])
            stable=stable and identity==source_identity()
            record=dict(schema=1,complete=False,pass_=False,mode='full' if a.full else 'quick',workers=a.jobs,source_identity=identity,source_unchanged=stable,runs=runs,hardware_verified=False)
            (out/'results.json').write_text(json.dumps(record,indent=2)+'\n')
            print(run['name'],'PASS' if run['exit_code']==0 else 'FAIL',flush=True)
    units=re.search(r'Ran (\d+) tests', (out/'python-units.log').read_text())
    passed=stable and all(run['exit_code']==0 for run in runs)
    record.update(complete=True,pass_=passed,suite_count=len(jobs),python_units=int(units[1]) if units else None)
    (out/'results.json').write_text(json.dumps(record,indent=2)+'\n')
    if not passed:raise RuntimeError('source changed or suites failed; inspect '+str(out/'results.json'))
    print('PUBLIC_SOURCE_REGRESSION_PASS suites='+str(len(jobs)),flush=True)
if __name__=='__main__':main()
