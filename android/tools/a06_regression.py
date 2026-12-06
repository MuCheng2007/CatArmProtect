#!/usr/bin/env python3
"""Run the complete A06 software suite with a fixed source/backend identity."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[2]


def source_identity():
    paths=sorted(p for p in (ROOT/'android').rglob('*') if p.suffix in ('.py','.c','.h','.hpp','.cpp','.S','.inc'))
    codec_spec=ROOT/'android/backend/codec/spec.json'
    if codec_spec.is_file():paths.append(codec_spec)
    layout_spec=ROOT/'android/backend/codegen/layout_spec.json'
    if layout_spec.is_file():paths.append(layout_spec)
    paths.append(ROOT/'build/android-native/catprotect-arm64')
    records={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    return dict(files=records,sha256=hashlib.sha256(json.dumps(records,sort_keys=True).encode()).hexdigest())


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve()
    if out.exists():raise ValueError('use a new regression output directory')
    out.mkdir(parents=True);identity=source_identity();results=[]
    scripts=['call_integration.py','stack_boundary_integration.py','thread_budget_integration.py',
        'guard_injection_integration.py','pthread_integration.py','thread_entry_integration.py',
        'jni_table_integration.py','tls_destructor_integration.py','a06_completion_integration.py']
    commands=[(name,[sys.executable,str(ROOT/'android/tests'/name)]) for name in scripts]
    commands += [('width',[sys.executable,str(ROOT/'android/tests/width_regression.py'),'--output',str(out/'width')]),
        ('leaf',[sys.executable,str(ROOT/'android/tests/elf_integration.py'),'--demo-dir',str(ROOT/'build/android-milestones/A02-demo')]),
        ('python-units',[sys.executable,'-m','unittest','discover','-s','android/tests','-p','test_*.py'])]
    commands += [(name,[sys.executable,str(ROOT/'tools'/name)]) for name in (
        'check_nonvirtual.py','check_pe_concrete.py','check_module_boundaries.py','check_dependencies.py')]
    for name,command in commands:
        before=time.monotonic();log=out/(name+'.log')
        with log.open('w',encoding='utf-8') as stream:
            process=subprocess.run(command,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT,timeout=600)
        record=dict(name=name,command=command,exit_code=process.returncode,seconds=round(time.monotonic()-before,3),log=str(log))
        results.append(record)
        stable=source_identity()==identity
        report=dict(schema=1,source_identity=identity,source_unchanged=stable,runs=results,complete=False,pass_=False)
        (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
        print(name,'PASS' if process.returncode==0 else 'FAIL',record['seconds'],flush=True)
        if process.returncode or not stable:raise RuntimeError('regression failed or source changed; inspect '+str(log))
    report.update(complete=True,pass_=True)
    (out/'results.json').write_text(json.dumps(report,indent=2)+'\n')
    print('A06_FULL_SOFTWARE_REGRESSION_PASS suites='+str(len(results)),flush=True)


if __name__=='__main__':main()
