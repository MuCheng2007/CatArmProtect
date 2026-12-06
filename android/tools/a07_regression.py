#!/usr/bin/env python3
"""Run and snapshot the complete A07 software suite against one source identity."""
import argparse
from pathlib import Path
import subprocess
import sys
import time
from a07_evidence import ROOT,EXTRA_SUITES,source_identity,write,digest,manifest,snapshot,require


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve();require(not out.exists(),'use a new regression output directory');out.mkdir(parents=True)
    (out/'suites').mkdir();identity=source_identity();runs=[]
    jobs=[('base',[sys.executable,str(ROOT/'android/tools/a06_regression.py'),'--output',str(out/'base')],None)]
    jobs += [(name,[sys.executable,str(ROOT/'android/tests'/name)],directory) for name,directory in EXTRA_SUITES]
    for name,command,directory in jobs:
        start=time.monotonic();log=out/(name+'.log')
        with log.open('w',encoding='utf-8') as stream:
            process=subprocess.run(command,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT,timeout=1200)
        stable=source_identity()==identity
        runs.append(dict(name=name,command=command,exit_code=process.returncode,seconds=round(time.monotonic()-start,3)))
        report=dict(schema=1,complete=False,pass_=False,source_identity=identity,source_unchanged=stable,runs=runs)
        write(out/'results.json',report)
        print(name,'PASS' if process.returncode==0 else 'FAIL',flush=True)
        require(process.returncode==0 and stable,'suite failed or source changed: '+str(log))
        if directory:snapshot(ROOT/'build/android-milestones'/directory,out/'suites'/name)
    write(out/'manifest.json',manifest(out,['base','suites']+[name+'.log' for name,_,_ in jobs]))
    report.update(complete=True,pass_=True,manifest_sha256=digest(out/'manifest.json'),suite_count=22)
    write(out/'results.json',report)
    print('A07_SOFTWARE_REGRESSION_PASS suites=22')


if __name__=='__main__':main()
