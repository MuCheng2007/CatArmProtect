#!/usr/bin/env python3
"""Complete A09 regression: A08's 25 suites plus dispatch and seeded runtime execution."""
import argparse
from pathlib import Path
import subprocess
import sys
import time
from a07_evidence import ROOT,source_identity,require,write,digest,manifest,snapshot


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();require(not out.exists(),'use a new A09 regression directory');out.mkdir(parents=True)
    identity=source_identity();runs=[]
    jobs=[('compatibility',[sys.executable,str(ROOT/'android/tools/a08_regression.py'),'--output',str(out/'compatibility')],None)]
    jobs += [(name,[sys.executable,str(ROOT/'android/tests'/('a09_'+name+'_integration.py'))],'A09-'+name) for name in ('dispatch','runtime')]
    for name,command,directory in jobs:
        start=time.monotonic()
        with (out/(name+'.log')).open('w',encoding='utf-8') as log:
            process=subprocess.run(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=1800)
        stable=source_identity()==identity;runs.append(dict(name=name,exit_code=process.returncode,seconds=round(time.monotonic()-start,3)))
        report=dict(schema=1,complete=False,pass_=False,source_identity=identity,source_unchanged=stable,runs=runs)
        write(out/'results.json',report);print(name,'PASS' if process.returncode==0 else 'FAIL',flush=True)
        require(process.returncode==0 and stable,'A09 regression failed/source changed: '+str(out/(name+'.log')))
        if directory:snapshot(ROOT/'build/android-milestones'/directory,out/name)
    write(out/'manifest.json',manifest(out,['compatibility','dispatch','runtime','compatibility.log','dispatch.log','runtime.log']))
    report.update(complete=True,pass_=True,suite_count=27,manifest_sha256=digest(out/'manifest.json'))
    write(out/'results.json',report);print('A09_FULL_SOFTWARE_REGRESSION_PASS suites=27',flush=True)


if __name__=='__main__':main()
