#!/usr/bin/env python3
"""Freeze A10 codec specification, CFG states, current APKs and exact source."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest,snapshot
from a09_acceptance import verify as verify_previous_protocol

REGRESSION_PATHS=['compatibility','codec','state','compatibility.log','codec.log','state.log']
SEALED_PATHS=['regression','compatibility','compatibility.log']


def validate_report(report,identity):
    require(report.get('schema')==1 and report.get('complete') is True and report.get('pass_') is True,'incomplete A10 execution')
    require(report.get('source_identity')==identity and report.get('source_unchanged') is True,'A10 source identity changed')
    require(report.get('suite_count')==29 and report.get('no_virtual_rtti') is True,'A10 suite/architecture coverage missing')
    runs=report.get('runs',[])
    require([r.get('name') for r in runs]==['compatibility','codec','state'] and all(r.get('exit_code')==0 for r in runs),'A10 native execution coverage missing/failed')


def verify(directory):
    directory=Path(directory);report=read(directory/'admission.json')
    require(report.get('stage')=='A10' and report.get('status')=='done' and report.get('software_admission_pass') is True,'A10 not complete')
    require(report.get('release_eligible') is False and report.get('formal_profile_enabled') is False,'A10 cannot bypass platform release gates')
    require(report.get('suite_count')==29 and report.get('manifest_sha256')==digest(directory/'manifest.json'),'A10 coverage/manifest changed')
    document=read(directory/'manifest.json');verify_manifest(directory,document)
    require(document==manifest(directory,SEALED_PATHS),'A10 sealed file set changed')
    actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p not in (directory/'admission.json',directory/'manifest.json')}
    require(actual==set(document['files']),'unregistered A10 sealed file')
    child=verify_previous_protocol(directory/'compatibility')
    identity=read(directory/'regression/results.json')['source_identity'];validate_report(read(directory/'regression/results.json'),identity)
    require(report.get('source_identity')==child['source_identity']==identity['sha256'] and report.get('backend_sha256')==child['backend_sha256'],'A10 archived identity mismatch')
    codec=read(directory/'regression/codec/results.json');state=read(directory/'regression/state/results.json')
    require(codec.get('source_identity')==identity and codec.get('pass_') is True and codec.get('independent_cases')==78 and 'transforms=32768' in codec.get('aarch64_execution',''),'A10 field codec coverage missing')
    require(state.get('source_identity')==identity and state.get('pass_') is True and state.get('native_checks')==9216 and len(state.get('runs',[]))==36,'A10 CFG state coverage missing')
    require(len(state.get('faults',[]))==4 and all(row.get('exit_code')==77 for row in state['faults']),'A10 native faults missing')
    require(report.get('codec_spec_sha256')==codec['spec_sha256']==identity['files']['android/backend/codec/spec.json'],'A10 codec specification is not bound to source')
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:print('A10_FROZEN_EVIDENCE_VERIFIED '+verify(a.verify)['status']);return 0
    if not all((a.regression,a.android,a.output)):p.error('--regression, --android, --output required')
    identity=source_identity();report=read(a.regression/'results.json');validate_report(report,identity)
    document=read(a.regression/'manifest.json');require(report.get('manifest_sha256')==digest(a.regression/'manifest.json'),'A10 regression manifest mismatch')
    verify_manifest(a.regression,document);require(document==manifest(a.regression,REGRESSION_PATHS),'A10 regression file set changed')
    out=a.output.resolve();require(not out.exists(),'use a new A10 admission directory');out.mkdir(parents=True);snapshot(a.regression,out/'regression')
    with (out/'compatibility.log').open('w',encoding='utf-8') as log:
        process=subprocess.run([sys.executable,str(ROOT/'android/tools/a09_acceptance.py'),'--regression',str(a.regression/'compatibility'),'--android',str(a.android),'--output',str(out/'compatibility')],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=1200)
    require(process.returncode==0,'A10 APK/source archive admission failed: '+str(out/'compatibility.log'))
    child=read(out/'compatibility/admission.json');require(source_identity()==identity,'source/backend changed during A10 admission')
    spec=digest(ROOT/'android/backend/codec/spec.json')
    for n in range(3):
        for f in read(a.android/f'protected-{n}.json')['functions']:require(f.get('field_codec')=='arx-field-v1' and f.get('codec_spec_sha256')==spec,'APK lacks current A10 codec')
    write(out/'manifest.json',manifest(out,SEALED_PATHS))
    result=dict(schema=1,stage='A10',status='done',software_admission_pass=True,release_eligible=False,formal_profile_enabled=False,
        source_identity=identity['sha256'],backend_sha256=child['backend_sha256'],manifest_sha256=digest(out/'manifest.json'),codec_spec_sha256=spec,
        suite_count=29,android_java_checks=child['android_java_checks'],payload_replays=57,field_codec='arx-field-v1',codec_native_transforms=32768,
        cfg_native_checks=9216,cfg_images=36,cfg_faults=4,platform_decision='needs-device',next_task='A11')
    write(out/'admission.json',result);verify(out);print(json.dumps(result,indent=2));print('A10_SOFTWARE_ACCEPTANCE_PASS frozen_source_and_evidence=1');return 0


if __name__=='__main__':raise SystemExit(main())
