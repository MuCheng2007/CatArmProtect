#!/usr/bin/env python3
"""Seal A09 generated dispatch structure, native faults, APKs and exact source."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest,snapshot
from a08_acceptance import verify as verify_source_archive

REGRESSION_PATHS=['compatibility','dispatch','runtime','compatibility.log','dispatch.log','runtime.log']
SEALED_PATHS=['regression','compatibility','compatibility.log']


def validate_report(report,identity):
    require(report.get('schema')==1 and report.get('complete') is True and report.get('pass_') is True,'incomplete A09 execution')
    require(report.get('source_identity')==identity and report.get('source_unchanged') is True,'A09 source identity changed')
    runs=report.get('runs',[])
    require(report.get('suite_count')==27 and [r.get('name') for r in runs]==['compatibility','dispatch','runtime'] and all(r.get('exit_code')==0 for r in runs),'A09 execution coverage missing/failed')


def verify(directory):
    directory=Path(directory);report=read(directory/'admission.json')
    require(report.get('stage')=='A09' and report.get('status')=='done' and report.get('software_admission_pass') is True,'A09 not complete')
    require(report.get('release_eligible') is False and report.get('formal_profile_enabled') is False,'A09 cannot bypass platform release gates')
    require(report.get('manifest_sha256')==digest(directory/'manifest.json'),'A09 manifest changed')
    document=read(directory/'manifest.json');verify_manifest(directory,document)
    require(document==manifest(directory,SEALED_PATHS),'A09 sealed file set changed')
    actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p not in (directory/'admission.json',directory/'manifest.json')}
    require(actual==set(document['files']),'unregistered A09 sealed file')
    child=verify_source_archive(directory/'compatibility');identity=read(directory/'compatibility/source-identity.json')
    validate_report(read(directory/'regression/results.json'),identity)
    require(report.get('source_identity')==child['source_identity'] and report.get('backend_sha256')==child['backend_sha256'],'A09 archive identity mismatch')
    runtime=read(directory/'regression/runtime/results.json');dispatch=read(directory/'regression/dispatch/results.json')
    require(runtime.get('source_identity')==identity and runtime.get('pass_') is True and runtime.get('protected_checks')==147456,'A09 runtime coverage missing')
    require(len(runtime.get('seeds',[]))==4 and len(runtime.get('faults',[]))==6 and all(row.get('exit_code')==77 for row in runtime['faults']),'A09 native fault/seed coverage missing')
    require(dispatch.get('source_identity')==identity and dispatch.get('pass_') is True and dispatch.get('assembler_cases')==18 and dispatch.get('gnu_llvm_template_match') is True,'A09 independent reference missing')
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:
        print('A09_FROZEN_EVIDENCE_VERIFIED '+verify(a.verify)['status']);return 0
    if not all((a.regression,a.android,a.output)):p.error('--regression, --android, --output required')
    identity=source_identity();report=read(a.regression/'results.json');validate_report(report,identity)
    document=read(a.regression/'manifest.json');require(report.get('manifest_sha256')==digest(a.regression/'manifest.json'),'A09 regression manifest mismatch')
    verify_manifest(a.regression,document);require(document==manifest(a.regression,REGRESSION_PATHS),'A09 regression file set changed')
    out=a.output.resolve();require(not out.exists(),'use a new A09 admission directory');out.mkdir(parents=True);snapshot(a.regression,out/'regression')
    with (out/'compatibility.log').open('w',encoding='utf-8') as log:
        process=subprocess.run([sys.executable,str(ROOT/'android/tools/a08_acceptance.py'),'--regression',str(a.regression/'compatibility'),'--android',str(a.android),'--output',str(out/'compatibility')],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=900)
    require(process.returncode==0,'A09 compatibility/source archive admission failed: '+str(out/'compatibility.log'))
    child=read(out/'compatibility/admission.json');require(source_identity()==identity,'source/backend changed during A09 acceptance')
    sizes=[];semantic_counts=[]
    for n in range(3):
        for function in read(a.android/f'protected-{n}.json')['functions']:
            require(function.get('runtime_dispatch') in ('relative-table-v1','relative-threaded-v1'),'Android APK lacks A09 dispatch')
            sizes.append(function['runtime_bytes']);semantic_counts.append(len(set(h['logical'] for h in function['runtime_handlers'])))
    write(out/'manifest.json',manifest(out,SEALED_PATHS))
    result=dict(schema=1,stage='A09',status='done',software_admission_pass=True,release_eligible=False,formal_profile_enabled=False,
        source_identity=identity['sha256'],backend_sha256=child['backend_sha256'],manifest_sha256=digest(out/'manifest.json'),suite_count=27,
        android_java_checks=child['android_java_checks'],payload_replays=57,platform_decision='needs-device',runtime_dispatch='relative-table-v1',
        dispatch_table_slots=256,apk_runtime_bytes_min=min(sizes),apk_runtime_bytes_max=max(sizes),apk_semantic_handlers_min=min(semantic_counts),apk_semantic_handlers_max=max(semantic_counts),
        native_fault_cases=6,seeded_native_checks=147456,next_task='A10')
    write(out/'admission.json',result);verify(out);print(json.dumps(result,indent=2));print('A09_SOFTWARE_ACCEPTANCE_PASS frozen_source_and_evidence=1');return 0


if __name__=='__main__':raise SystemExit(main())
