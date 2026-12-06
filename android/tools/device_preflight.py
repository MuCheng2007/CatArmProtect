#!/usr/bin/env python3
"""Read-only Android execution eligibility report; never installs or changes apps."""
import argparse
import json
from pathlib import Path
import subprocess


from tool_paths import adb_default

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--adb',type=Path,default=adb_default())
    p.add_argument('--serial',required=True)
    p.add_argument('--report',type=Path,required=True)
    p.add_argument('--require-native-arm64',action='store_true')
    p.add_argument('--require-page-size',type=int,choices=(4096,16384))
    a=p.parse_args()
    def read(*args):
        result=subprocess.run([str(a.adb),'-s',a.serial,'shell',*args],capture_output=True,
                              text=True,encoding='utf-8',errors='replace',timeout=30)
        if result.returncode:raise RuntimeError(result.stdout+result.stderr)
        return result.stdout.strip()
    keys=['ro.product.cpu.abi','ro.product.cpu.abilist','ro.dalvik.vm.native.bridge',
          'ro.kernel.qemu','ro.boot.qemu','ro.build.version.sdk','ro.build.fingerprint','sys.boot_completed']
    properties={key:read('getprop',key) for key in keys}
    page_size=int(read('getconf','PAGE_SIZE'))
    abi=properties['ro.product.cpu.abi']
    bridge=properties['ro.dalvik.vm.native.bridge']
    emulator=any(properties[k]=='1' for k in ('ro.kernel.qemu','ro.boot.qemu'))
    native_arm64=abi=='arm64-v8a' and bridge in ('','0')
    reasons=[]
    if properties['sys.boot_completed']!='1':reasons.append('device boot incomplete')
    if a.require_native_arm64:
        if not native_arm64:reasons.append('requires primary arm64-v8a without a native translation bridge')
        if emulator:reasons.append('hardware-device validation cannot use an emulator')
    if a.require_page_size and page_size!=a.require_page_size:
        reasons.append(f'requires {a.require_page_size}-byte pages; observed {page_size}')
    report=dict(schema=1,serial=a.serial,properties=properties,page_size=page_size,
                native_arm64=native_arm64,emulator=emulator,
                hardware_candidate=native_arm64 and not emulator,
                property_based_classification=True,execution_verified=False,
                requirements=dict(native_arm64_hardware=a.require_native_arm64,page_size=a.require_page_size),
                eligible=not reasons,reasons=reasons)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(eligible=report['eligible'],primary_abi=abi,page_size=page_size,
                          native_bridge=bridge,reasons=reasons,report=str(a.report))))
    return 0 if report['eligible'] else 2


if __name__=='__main__':raise SystemExit(main())
