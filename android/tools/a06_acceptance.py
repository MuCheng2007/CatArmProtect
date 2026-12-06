#!/usr/bin/env python3
"""Record A06 admission; real ARM64 4K/16K execution is mandatory for release."""
import argparse
import json
from pathlib import Path
from a06_regression import source_identity


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--regression',type=Path,required=True);p.add_argument('--android',type=Path,required=True)
    p.add_argument('--hardware',type=Path,action='append',default=[])
    p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    regression=json.loads(a.regression.read_text());android=json.loads(a.android.read_text())
    software=regression.get('complete') is True and regression.get('pass_') is True and regression.get('source_unchanged') is True
    software=software and regression['source_identity']==source_identity() and len(regression['runs'])==16
    software=software and all(r['exit_code']==0 for r in regression['runs'])
    software=software and all(android.get(k) is True for k in ('binary_guard','runtime_jni','auto_pthread','auto_tls','auto_cpp_tls'))
    software=software and len(android['runs'])==8 and all(r['failures']==0 and r.get('cpp_tls_destructors')==32 for r in android['runs'])
    hardware=[];pages=set()
    for directory in a.hardware:
        preflight=json.loads((directory/'preflight.json').read_text());execution=json.loads((directory/'device-results.json').read_text())
        valid=preflight.get('eligible') is True and preflight.get('native_arm64') is True and preflight.get('emulator') is False
        valid=valid and preflight['serial']==execution['serial'] and str(preflight['page_size'])==str(execution['page_size'])
        valid=valid and all(execution.get(k) is True for k in ('runtime_jni','auto_tls','auto_cpp_tls','auto_pthread'))
        valid=valid and len(execution['runs'])==8 and all(r['failures']==0 for r in execution['runs'])
        hardware.append(dict(directory=str(directory),valid=valid,page_size=preflight['page_size']))
        if valid:pages.add(preflight['page_size'])
    missing=[page for page in (4096,16384) if page not in pages]
    allowed=software and not missing
    report=dict(schema=1,candidate_profile='integer-call-v1',software_admission_pass=software,
        formal_profile_enabled=False,release_eligible=allowed,
        decision='eligible-for-release-review' if allowed else 'needs-device' if software else 'software-failed',
        hardware=hardware,missing_hardware_page_sizes=missing,
        source_identity=regression['source_identity']['sha256'],regression=str(a.regression),android=str(a.android),
        scope=dict(arguments='0..16 integer/pointer machine words',native_stack_arguments_max=64,
            fp_simd=False,variadic=False,cross_vm_unwinding=False,critical_native=False,register_natives='declared BLR sites or static tables',
            destructor_binding_limit=128,runtime_jni_binding_limit=128,runtime_jni_method_count_limit=256))
    a.report.parent.mkdir(parents=True,exist_ok=True)
    a.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    return 0 if allowed else 2


if __name__=='__main__':raise SystemExit(main())
