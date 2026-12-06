#!/usr/bin/env python3
"""42 compatibility suites plus guest EH, nonlocal/signal and compiler shapes."""
import argparse,subprocess,sys,time
from pathlib import Path
from a07_evidence import ROOT,source_identity,require,write,digest,manifest,snapshot

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve();require(not out.exists(),'use a new regression directory');out.mkdir(parents=True);identity=source_identity();runs=[]
 jobs=[('compatibility',[sys.executable,ROOT/'android/tools/remaining_regression.py','--output',out/'compatibility'],None)]
 jobs += [(name,[sys.executable,ROOT/'android/tests'/script],directory) for name,script,directory in (
  ('guest-eh','a18_guest_eh_integration.py','A18-guest-eh'),('nonlocal','a19_nonlocal_integration.py','A19-nonlocal'),('compiler-shapes','a20_compiler_shapes_integration.py','A20-compiler-shapes'))]
 for name,command,directory in jobs:
  begin=time.monotonic()
  with (out/(name+'.log')).open('w',encoding='utf-8') as log:process=subprocess.run(list(map(str,command)),cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=3600)
  stable=source_identity()==identity;runs.append(dict(name=name,exit_code=process.returncode,seconds=round(time.monotonic()-begin,3)))
  report=dict(schema=1,complete=False,pass_=False,source_identity=identity,source_unchanged=stable,runs=runs)
  write(out/'results.json',report);print(name,'PASS' if not process.returncode else 'FAIL',flush=True);require(not process.returncode and stable,'context regression failed/source changed: '+str(out/(name+'.log')))
  if directory:snapshot(ROOT/'build/android-milestones'/directory,out/name)
 write(out/'manifest.json',manifest(out,[n for n,_,_ in jobs]+[n+'.log' for n,_,_ in jobs]));report.update(complete=True,pass_=True,suite_count=45,manifest_sha256=digest(out/'manifest.json'));write(out/'results.json',report);print('CONTEXT_FULL_SOFTWARE_REGRESSION_PASS suites=45',flush=True)
if __name__=='__main__':main()
