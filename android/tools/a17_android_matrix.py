#!/usr/bin/env python3
"""Build, execute, replay and seal current project APKs in all three modes."""
import argparse,json,shutil,subprocess,sys
from pathlib import Path
from a07_evidence import ROOT,source_identity,require,write,digest,manifest
from a07_acceptance import seal_android
from a13_acceptance import replay_mode

from tool_paths import java_home_default,sdk_default

def run_logged(args,path):
 with path.open('w',encoding='utf-8') as log:p=subprocess.run(list(map(str,args)),cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=1800)
 require(p.returncode==0,'Android matrix failed: '+str(path))

def binding(directory,identity):
 write(directory/'source-binding.json',dict(schema=1,source_identity=identity,artifacts={p.relative_to(directory).as_posix():digest(p) for p in directory.rglob('*') if p.is_file() and p.name!='source-binding.json'}))

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);p.add_argument('--serial',required=True);p.add_argument('--sdk',type=Path,default=sdk_default(),required=sdk_default() is None);p.add_argument('--java-home',type=Path,default=java_home_default(),required=java_home_default() is None);a=p.parse_args();out=a.output.resolve();require(not out.exists(),'Android matrix output must be new');out.mkdir(parents=True);identity=source_identity();sealed=out/'sealed';sealed.mkdir()
 subprocess.run([str(a.sdk/'platform-tools/adb.exe'),'-s',a.serial,'shell','setprop','debug.checkjni','1'],check=True)
 common=['--serial',a.serial,'--sdk',a.sdk,'--java-home',a.java_home]
 for mode in ('mutation','vm','ultra'):
  raw=out/('raw-'+mode)
  command=[sys.executable,ROOT/'android/tests/build_call_apk.py','--output',raw,*common,'--binary-guard','--dynamic-jni','--runtime-jni','--auto-pthread','--auto-tls','--auto-cpp-tls','--protected-jni','--protected-canary','--indexed-canary','--protected-utf','--protected-bytes','--mode',mode]
  if mode!='mutation':command+=['--a12']
  run_logged(command,out/(mode+'.log'));require(source_identity()==identity,'Android matrix source changed')
  seal_android(raw,sealed/mode);replay_mode(sealed/mode,mode);binding(sealed/mode,identity);print('A17_ANDROID_MODE_PASS '+mode,flush=True)
 raw=out/'raw-extended';run_logged([sys.executable,ROOT/'android/tests/build_extended_apk.py','--output',raw,*common],out/'extended.log');require(source_identity()==identity,'extended Android source changed')
 destination=sealed/'extended';destination.mkdir()
 files=['device-results.json','selection.json','baseline.so','baseline.apk']
 for i in range(3):files += [f'protected-{i}.so',f'protected-{i}.json',f'protected-{i}.apk',f'protected-{i}.apk.protection.json']
 for name in files:shutil.copyfile(raw/name,destination/name)
 binding(destination,identity);print('A17_ANDROID_EXTENDED_PASS',flush=True)
 write(out/'results.json',dict(schema=1,pass_=True,source_identity=identity,software_only=True,physical_device_verified=False,project_apk_runs=32,sealed_manifest=manifest(sealed,['mutation','vm','ultra','extended'])))
if __name__=='__main__':main()
