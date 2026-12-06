#!/usr/bin/env python3
"""A08: complete 22-suite compatibility plus encoder, entry and handler execution."""
import argparse
from pathlib import Path
import re
import subprocess
import sys
import time
from a07_evidence import ROOT,source_identity,require,write,digest,manifest,snapshot


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();require(not out.exists(),'use a new A08 regression directory');out.mkdir(parents=True)
    identity=source_identity();runs=[]
    for path in (ROOT/'android/backend/codegen').glob('*.hpp'):
        source=re.sub(r'//[^\n]*|/\*.*?\*/','',path.read_text(),flags=re.S)
        require(not re.search(r'\b(virtual|override|dynamic_cast|typeid)\b',source),'virtual dispatch/RTTI in '+str(path))
    jobs=[('compatibility',[sys.executable,str(ROOT/'android/tools/a07_regression.py'),'--output',str(out/'compatibility')],None)]
    jobs += [(name,[sys.executable,str(ROOT/'android/tests'/('a08_'+name+'_integration.py'))],'A08-'+name) for name in ('codegen','entry','handler')]
    for name,command,directory in jobs:
        begin=time.monotonic()
        with (out/(name+'.log')).open('w',encoding='utf-8') as stream:
            process=subprocess.run(command,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT,timeout=1800)
        stable=source_identity()==identity
        runs.append(dict(name=name,exit_code=process.returncode,seconds=round(time.monotonic()-begin,3)))
        report=dict(schema=1,complete=False,pass_=False,source_identity=identity,source_unchanged=stable,no_virtual_rtti=True,runs=runs)
        write(out/'results.json',report);print(name,'PASS' if process.returncode==0 else 'FAIL',flush=True)
        require(process.returncode==0 and stable,'A08 regression failed/source changed: '+str(out/(name+'.log')))
        if directory:snapshot(ROOT/'build/android-milestones'/directory,out/name)
    write(out/'manifest.json',manifest(out,['compatibility','codegen','entry','handler']+[name+'.log' for name,_,_ in jobs]))
    report.update(complete=True,pass_=True,suite_count=25,manifest_sha256=digest(out/'manifest.json'))
    write(out/'results.json',report);print('A08_FULL_SOFTWARE_REGRESSION_PASS suites=25',flush=True)


if __name__=='__main__':main()
