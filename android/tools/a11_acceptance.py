#!/usr/bin/env python3
"""Freeze A11 layout specification, eight-layout execution, current APKs and exact source."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest,snapshot
from a10_acceptance import verify as verify_previous_protocol

REGRESSION_PATHS=['compatibility','layout','matrix','compatibility.log','layout.log','matrix.log']
SEALED_PATHS=['regression','compatibility','compatibility.log']


def validate_report(report,identity):
    require(report.get('schema')==1 and report.get('complete') is True and report.get('pass_') is True,'incomplete A11 execution')
    require(report.get('source_identity')==identity and report.get('source_unchanged') is True,'A11 source identity changed')
    require(report.get('suite_count')==31 and report.get('no_virtual_rtti') is True,'A11 suite/architecture coverage missing')
    runs=report.get('runs',[])
    require([r.get('name') for r in runs]==['compatibility','layout','matrix'] and all(r.get('exit_code')==0 for r in runs),'A11 native execution coverage missing/failed')


def verify(directory):
    directory=Path(directory);report=read(directory/'admission.json')
    require(report.get('stage')=='A11' and report.get('status')=='done' and report.get('software_admission_pass') is True,'A11 not complete')
    require(report.get('release_eligible') is False and report.get('formal_profile_enabled') is False,'A11 cannot bypass platform release gates')
    require(report.get('suite_count')==31 and report.get('manifest_sha256')==digest(directory/'manifest.json'),'A11 coverage/manifest changed')
    document=read(directory/'manifest.json');verify_manifest(directory,document)
    require(document==manifest(directory,SEALED_PATHS),'A11 sealed file set changed')
    actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p not in (directory/'admission.json',directory/'manifest.json')}
    require(actual==set(document['files']),'unregistered A11 sealed file')
    child=verify_previous_protocol(directory/'compatibility')
    identity=read(directory/'regression/results.json')['source_identity'];validate_report(read(directory/'regression/results.json'),identity)
    require(report.get('source_identity')==child['source_identity']==identity['sha256'] and report.get('backend_sha256')==child['backend_sha256'],'A11 archived identity mismatch')
    layout=read(directory/'regression/layout/results.json');matrix=read(directory/'regression/matrix/results.json')
    require(layout.get('source_identity')==identity and layout.get('pass_') is True and len(layout.get('variants',[]))==8 and layout.get('gnu_llvm_match') is True,'A11 independent template references missing')
    require(matrix.get('source_identity')==identity and matrix.get('pass_') is True and matrix.get('layouts')==8 and matrix.get('native_checks')==23552 and len(matrix.get('runs',[]))==92,'A11 native layout coverage missing')
    require(len(matrix.get('faults',[]))==24 and all(row.get('exit_code')==77 for row in matrix['faults']),'A11 native transfer faults missing')
    require(report.get('layout_spec_sha256')==identity['files']['android/backend/codegen/layout_spec.json'],'A11 layout specification is not bound to source')
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:print('A11_FROZEN_EVIDENCE_VERIFIED '+verify(a.verify)['status']);return 0
    if not all((a.regression,a.android,a.output)):p.error('--regression, --android, --output required')
    identity=source_identity();report=read(a.regression/'results.json');validate_report(report,identity)
    document=read(a.regression/'manifest.json');require(report.get('manifest_sha256')==digest(a.regression/'manifest.json'),'A11 regression manifest mismatch')
    verify_manifest(a.regression,document);require(document==manifest(a.regression,REGRESSION_PATHS),'A11 regression file set changed')
    out=a.output.resolve();require(not out.exists(),'use a new A11 admission directory');out.mkdir(parents=True);snapshot(a.regression,out/'regression')
    with (out/'compatibility.log').open('w',encoding='utf-8') as log:
        process=subprocess.run([sys.executable,str(ROOT/'android/tools/a10_acceptance.py'),'--regression',str(a.regression/'compatibility'),'--android',str(a.android),'--output',str(out/'compatibility')],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=1200)
    require(process.returncode==0,'A11 APK/source archive admission failed: '+str(out/'compatibility.log'))
    child=read(out/'compatibility/admission.json');require(source_identity()==identity,'source/backend changed during A11 admission')
    spec=digest(ROOT/'android/backend/codegen/layout_spec.json')
    for n in range(3):
        for f in read(a.android/f'protected-{n}.json')['functions']:require(f.get('dispatch_banks')==4 and f.get('runtime_layout_spec_sha256')==spec and f.get('runtime_dispatch') in ('relative-table-v1','relative-threaded-v1'),'APK lacks current A11 dispatch')
    write(out/'manifest.json',manifest(out,SEALED_PATHS))
    result=dict(schema=1,stage='A11',status='done',software_admission_pass=True,release_eligible=False,formal_profile_enabled=False,
        source_identity=identity['sha256'],backend_sha256=child['backend_sha256'],manifest_sha256=digest(out/'manifest.json'),layout_spec_sha256=spec,
        suite_count=31,android_java_checks=child['android_java_checks'],payload_replays=57,dispatch_modes=2,role_layouts=4,native_checks=23552,images=92,native_faults=24,platform_decision='needs-device',next_task='A12')
    write(out/'admission.json',result);verify(out);print(json.dumps(result,indent=2));print('A11_SOFTWARE_ACCEPTANCE_PASS frozen_source_and_evidence=1');return 0


if __name__=='__main__':raise SystemExit(main())
