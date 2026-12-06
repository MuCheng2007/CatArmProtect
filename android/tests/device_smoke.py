#!/usr/bin/env python3
"""Install only our demo package and require its JNI result checks to pass."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--adb',type=Path,required=True)
    p.add_argument('--serial',required=True)
    p.add_argument('--baseline',type=Path,required=True)
    p.add_argument('--protected',type=Path,required=True)
    p.add_argument('--report',type=Path,required=True)
    p.add_argument('--runs',type=int,default=2)
    p.add_argument('--reset-demo',action='store_true',help='remove only org.catprotect.demo test data before installation')
    a=p.parse_args()
    def adb(*args):
        r=subprocess.run([str(a.adb),'-s',a.serial,*args],capture_output=True,
                         text=True,encoding='utf-8',errors='replace',timeout=60)
        if r.returncode: raise RuntimeError(r.stdout+r.stderr)
        return r.stdout.strip()
    if a.reset_demo:
        # This is the fixed local fixture package, never a caller-supplied app ID.
        subprocess.run([str(a.adb),'-s',a.serial,'uninstall','org.catprotect.demo'],
                       capture_output=True,timeout=30)
    report={'serial':a.serial,'abi':adb('shell','getprop','ro.product.cpu.abilist'),
            'native_bridge':adb('shell','getprop','ro.dalvik.vm.native.bridge'),
            'page_size':adb('shell','getconf','PAGE_SIZE'),'runs':[]}
    for kind,apk in [('baseline',a.baseline),('protected',a.protected)]:
        print(adb('install','-r',str(apk.resolve())),flush=True)
        for index in range(a.runs):
            adb('shell','am','force-stop','org.catprotect.demo')
            adb('logcat','-c')
            launch=adb('shell','am','start','-W','-n','org.catprotect.demo/.MainActivity')
            deadline=time.monotonic()+25
            while True:
                logs=adb('logcat','-d','-s','CatProtectTest:I','AndroidRuntime:E','libc:F','DEBUG:F')
                if ('CATPROTECT_NATIVE cases=256 failures=0' in logs and
                    'CATPROTECT_WIDTH cases=8 failures=0' in logs): break
                if 'FATAL EXCEPTION' in logs or time.monotonic()>deadline:
                    a.report.parent.mkdir(parents=True,exist_ok=True)
                    a.report.with_suffix('.failure.log').write_text(launch+'\n'+logs,encoding='utf-8')
                    raise AssertionError(kind+' JNI test failed: '+logs)
                time.sleep(1)
            entry={'kind':kind,'run':index,'apk_sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),
                   'cases':256,'width_cases':8,'failures':0,'launch':launch,'log':logs}
            report['runs'].append(entry)
            print(f'{kind} run={index} JNI PASS cases=256',flush=True)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps(report,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print('ANDROID_JNI_PASS',a.report)


if __name__=='__main__': main()
