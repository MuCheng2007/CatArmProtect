#!/usr/bin/env python3
"""Run the exact final A06 APK corpus on a native ARM64 physical device."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[2]


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--serial',required=True);p.add_argument('--page-size',type=int,choices=[4096,16384],required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args();out=a.output.resolve()
    if out.exists():raise ValueError('use a new hardware evidence directory')
    out.mkdir(parents=True)
    command=[sys.executable,str(ROOT/'android/tools/device_preflight.py'),'--serial',a.serial,
        '--report',str(out/'preflight.json'),'--require-native-arm64','--require-page-size',str(a.page_size)]
    result=subprocess.run(command,cwd=ROOT)
    if result.returncode:return result.returncode
    command=[sys.executable,str(ROOT/'android/tests/build_call_apk.py'),'--output',str(out/'corpus'),
        '--serial',a.serial,'--binary-guard','--dynamic-jni','--runtime-jni','--auto-pthread','--auto-tls','--auto-cpp-tls']
    result=subprocess.run(command,cwd=ROOT)
    if result.returncode:return result.returncode
    evidence=json.loads((out/'corpus/device-results.json').read_text())
    (out/'device-results.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print('A06_HARDWARE_EXECUTION_PASS '+str(out));return 0


if __name__=='__main__':raise SystemExit(main())
