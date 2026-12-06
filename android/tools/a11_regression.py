#!/usr/bin/env python3
"""A11: prior 29 suites plus role/dispatch references and eight-layout native matrix."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
import time
from a07_evidence import ROOT,source_identity,require,write,digest,manifest,snapshot


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();require(not out.exists(),'use a new A11 regression directory');out.mkdir(parents=True)
    identity=source_identity();runs=[]
    for path in (ROOT/'android/backend/codec').glob('*.hpp'):
        source=re.sub(r'//[^\n]*|/\*.*?\*/','',path.read_text(),flags=re.S)
        require(not re.search(r'\b(virtual|override|dynamic_cast|typeid)\b',source),'virtual dispatch/RTTI in '+str(path))
    jobs=[('compatibility',[sys.executable,str(ROOT/'android/tools/a10_regression.py'),'--output',str(out/'compatibility')],None)]
    jobs += [(name,[sys.executable,str(ROOT/'android/tests'/('a11_'+name+'_integration.py'))],'A11-'+name) for name in ('layout','matrix')]
    for name,command,directory in jobs:
        begin=time.monotonic()
        with (out/(name+'.log')).open('w',encoding='utf-8') as log:
            process=subprocess.run(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=2400)
        stable=source_identity()==identity;runs.append(dict(name=name,exit_code=process.returncode,seconds=round(time.monotonic()-begin,3)))
        report=dict(schema=1,complete=False,pass_=False,source_identity=identity,source_unchanged=stable,no_virtual_rtti=True,runs=runs)
        write(out/'results.json',report);print(name,'PASS' if process.returncode==0 else 'FAIL',flush=True)
        require(process.returncode==0 and stable,'A11 regression failed/source changed: '+str(out/(name+'.log')))
        if directory:snapshot(ROOT/'build/android-milestones'/directory,out/name)
    write(out/'manifest.json',manifest(out,['compatibility','layout','matrix','compatibility.log','layout.log','matrix.log']))
    report.update(complete=True,pass_=True,suite_count=31,manifest_sha256=digest(out/'manifest.json'))
    write(out/'results.json',report);print('A11_FULL_SOFTWARE_REGRESSION_PASS suites=31',flush=True)


if __name__=='__main__':main()
