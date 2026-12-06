#!/usr/bin/env python3
"""Build the full A07 CheckJNI corpus only after a physical ARM64 preflight."""
import argparse
from pathlib import Path
import subprocess
import sys
from a07_evidence import ROOT,source_identity,write,require


from tool_paths import adb_default

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--serial',required=True);p.add_argument('--page-size',type=int,choices=[4096,16384],required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve()
    require(not out.exists(),'use a new hardware evidence directory');out.mkdir(parents=True);identity=source_identity()
    command=[sys.executable,str(ROOT/'android/tools/device_preflight.py'),'--serial',a.serial,'--report',str(out/'preflight.json'),
        '--require-native-arm64','--require-page-size',str(a.page_size)]
    result=subprocess.run(command,cwd=ROOT)
    if result.returncode:return result.returncode
    adb=adb_default()
    previous=subprocess.run([str(adb),'-s',a.serial,'shell','getprop','debug.checkjni'],capture_output=True,text=True,check=True,timeout=30).stdout.strip()
    command=[sys.executable,str(ROOT/'android/tests/build_call_apk.py'),'--output',str(out/'corpus'),'--serial',a.serial,
        '--binary-guard','--dynamic-jni','--runtime-jni','--auto-pthread','--auto-tls','--auto-cpp-tls',
        '--protected-jni','--protected-canary','--indexed-canary','--protected-utf','--protected-bytes']
    try:
        subprocess.run([str(adb),'-s',a.serial,'shell','setprop','debug.checkjni','1'],check=True,timeout=30)
        result=subprocess.run(command,cwd=ROOT)
    finally:
        subprocess.run([str(adb),'-s',a.serial,'shell','setprop','debug.checkjni',previous],check=True,timeout=30)
    if result.returncode:return result.returncode
    require(source_identity()==identity,'source/backend changed during hardware execution');write(out/'identity.json',identity)
    print('A07_HARDWARE_EXECUTION_PASS '+str(out));return 0


if __name__=='__main__':raise SystemExit(main())
