#!/usr/bin/env python3
"""Freeze A12 integer state bridges, native fusion, actual APKs and exact source."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest,snapshot
from a11_acceptance import verify as verify_previous_protocol

REGRESSION_PATHS=['compatibility','state','fusion','compatibility.log','state.log','fusion.log']
SEALED_PATHS=['regression','compatibility','compatibility.log']


def validate_report(report,identity):
    require(report.get('schema')==1 and report.get('complete') is True and report.get('pass_') is True,'incomplete A12 execution')
    require(report.get('source_identity')==identity and report.get('source_unchanged') is True,'A12 source identity changed')
    require(report.get('suite_count')==33 and report.get('no_virtual_rtti') is True,'A12 suite/architecture coverage missing')
    runs=report.get('runs',[])
    require([r.get('name') for r in runs]==['compatibility','state','fusion'] and all(r.get('exit_code')==0 for r in runs),'A12 native execution coverage missing/failed')


def verify(directory):
    directory=Path(directory);report=read(directory/'admission.json')
    require(report.get('stage')=='A12' and report.get('status')=='done' and report.get('software_admission_pass') is True,'A12 not complete')
    require(report.get('release_eligible') is False and report.get('formal_profile_enabled') is False,'A12 cannot bypass platform release gates')
    require(report.get('suite_count')==33 and report.get('manifest_sha256')==digest(directory/'manifest.json'),'A12 coverage/manifest changed')
    document=read(directory/'manifest.json');verify_manifest(directory,document)
    require(document==manifest(directory,SEALED_PATHS),'A12 sealed file set changed')
    actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p not in (directory/'admission.json',directory/'manifest.json')}
    require(actual==set(document['files']),'unregistered A12 sealed file')
    child=verify_previous_protocol(directory/'compatibility')
    identity=read(directory/'regression/results.json')['source_identity'];validate_report(read(directory/'regression/results.json'),identity)
    require(report.get('source_identity')==child['source_identity']==identity['sha256'] and report.get('backend_sha256')==child['backend_sha256'],'A12 archived identity mismatch')
    state=read(directory/'regression/state/results.json');fusion=read(directory/'regression/fusion/results.json')
    require(state.get('source_identity')==identity and state.get('pass_') is True and state.get('cases')==8192 and state.get('refusals')==3,'A12 native state projection missing')
    require(fusion.get('source_identity')==identity and fusion.get('pass_') is True and fusion.get('images')==160 and fusion.get('native_checks')==40960 and fusion.get('fused_images')==64,'A12 fused/unfused execution missing')
    require(fusion.get('observed_transitions',0)>0 and fusion.get('flags_memory_differential') is True,'A12 actual cross-profile transitions missing')
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:print('A12_FROZEN_EVIDENCE_VERIFIED '+verify(a.verify)['status']);return 0
    if not all((a.regression,a.android,a.output)):p.error('--regression, --android, --output required')
    identity=source_identity();report=read(a.regression/'results.json');validate_report(report,identity)
    document=read(a.regression/'manifest.json');require(report.get('manifest_sha256')==digest(a.regression/'manifest.json'),'A12 regression manifest mismatch')
    verify_manifest(a.regression,document);require(document==manifest(a.regression,REGRESSION_PATHS),'A12 regression file set changed')
    out=a.output.resolve();require(not out.exists(),'use a new A12 admission directory');out.mkdir(parents=True);snapshot(a.regression,out/'regression')
    with (out/'compatibility.log').open('w',encoding='utf-8') as log:
        process=subprocess.run([sys.executable,str(ROOT/'android/tools/a11_acceptance.py'),'--regression',str(a.regression/'compatibility'),'--android',str(a.android),'--output',str(out/'compatibility')],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=1200)
    require(process.returncode==0,'A12 APK/source archive admission failed: '+str(out/'compatibility.log'))
    child=read(out/'compatibility/admission.json');require(source_identity()==identity,'source/backend changed during A12 admission')
    for n in range(3):
        functions=read(a.android/f'protected-{n}.json')['functions']
        require(all(f.get('a12_enabled') is True for f in functions),'APK was not built with A12')
        require(any(f.get('native_fused_handlers',0)>0 for f in functions),'APK lacks actual fused native handler')
        require(any(f.get('state_bridge')=='integer-copy-all-v1' and f.get('static_cross_profile_edges',0)>0 for f in functions),'APK lacks sibling state bridges')
    fusion=read(a.regression/'fusion/results.json')
    write(out/'manifest.json',manifest(out,SEALED_PATHS))
    result=dict(schema=1,stage='A12',status='done',software_admission_pass=True,release_eligible=False,formal_profile_enabled=False,
        source_identity=identity['sha256'],backend_sha256=child['backend_sha256'],manifest_sha256=digest(out/'manifest.json'),state_bridge='integer-copy-all-v1',
        suite_count=33,android_java_checks=child['android_java_checks'],payload_replays=57,state_native_cases=8192,fusion_native_checks=40960,images=160,observed_transitions=fusion['observed_transitions'],platform_decision='needs-device',next_task='A13')
    write(out/'admission.json',result);verify(out);print(json.dumps(result,indent=2));print('A12_SOFTWARE_ACCEPTANCE_PASS frozen_source_and_evidence=1');return 0


if __name__=='__main__':raise SystemExit(main())
