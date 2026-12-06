#!/usr/bin/env python3
"""A14-A17 software: 35 compatibility suites plus seven advanced target suites."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
import time
from a07_evidence import ROOT,source_identity,require,write,digest,manifest,snapshot


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();require(not out.exists(),'use a new REMAINING regression directory');out.mkdir(parents=True)
    identity=source_identity();runs=[]
    for path in (ROOT/'android/backend/codec').glob('*.hpp'):
        source=re.sub(r'//[^\n]*|/\*.*?\*/','',path.read_text(),flags=re.S)
        require(not re.search(r'\b(virtual|override|dynamic_cast|typeid)\b',source),'virtual dispatch/RTTI in '+str(path))
    jobs=[('compatibility',[sys.executable,str(ROOT/'android/tools/a13_regression.py'),'--output',str(out/'compatibility')],None)]
    jobs += [('fp',[sys.executable,str(ROOT/'android/tests/a14_fp_integration.py')],'A14-fp'),('atomic',[sys.executable,str(ROOT/'android/tests/a15_atomic_integration.py')],'A15-atomic')]
    jobs += [(name,[sys.executable,str(ROOT/'android/tests'/script)],directory) for name,script,directory in (
        ('fp-abi','a14_fp_abi_integration.py','A14-fp-abi'),('fp-matrix','a14_matrix_integration.py','A14-matrix'),
        ('atomic-matrix','a15_matrix_integration.py','A15-matrix'),('hardened','a15_hardened_integration.py','A15-hardened'),
        ('unwind','a16_unwind_integration.py','A16-unwind'))]
    for name,command,directory in jobs:
        begin=time.monotonic()
        with (out/(name+'.log')).open('w',encoding='utf-8') as log:
            process=subprocess.run(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=2400)
        stable=source_identity()==identity;runs.append(dict(name=name,exit_code=process.returncode,seconds=round(time.monotonic()-begin,3)))
        report=dict(schema=1,complete=False,pass_=False,source_identity=identity,source_unchanged=stable,no_virtual_rtti=True,runs=runs)
        write(out/'results.json',report);print(name,'PASS' if process.returncode==0 else 'FAIL',flush=True)
        require(process.returncode==0 and stable,'REMAINING regression failed/source changed: '+str(out/(name+'.log')))
        if directory:snapshot(ROOT/'build/android-milestones'/directory,out/name)
    write(out/'manifest.json',manifest(out,[name for name,_,_ in jobs]+[name+'.log' for name,_,_ in jobs]))
    report.update(complete=True,pass_=True,suite_count=42,manifest_sha256=digest(out/'manifest.json'))
    write(out/'results.json',report);print('REMAINING_FULL_SOFTWARE_REGRESSION_PASS suites=42',flush=True)


if __name__=='__main__':main()
