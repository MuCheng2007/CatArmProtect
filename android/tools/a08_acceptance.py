#!/usr/bin/env python3
"""Seal A08's generated-code execution, current APK compatibility and source archive."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest,snapshot,validate_regression

REGRESSION_PATHS=['compatibility','codegen','entry','handler','compatibility.log','codegen.log','entry.log','handler.log']
SEALED_PATHS=['regression','compatibility','compatibility.log','source-identity.json','android-source.zip','catprotect-arm64']


def validate_report(report,identity):
    require(report.get('schema')==1 and report.get('complete') is True and report.get('pass_') is True,'incomplete A08 regression')
    require(report.get('source_identity')==identity and report.get('source_unchanged') is True,'A08 source identity changed')
    require(report.get('suite_count')==25 and report.get('no_virtual_rtti') is True,'A08 suite/architecture coverage missing')
    runs=report.get('runs',[])
    require([r.get('name') for r in runs]==['compatibility','codegen','entry','handler'] and all(r.get('exit_code')==0 for r in runs),'A08 execution suites missing/failed')


def verify(directory):
    directory=Path(directory);report=read(directory/'admission.json');identity=read(directory/'source-identity.json')
    require(report.get('stage')=='A08' and report.get('status')=='done' and report.get('software_admission_pass') is True,'A08 not complete')
    require(report.get('release_eligible') is False and report.get('formal_profile_enabled') is False,'A08 cannot bypass platform release gates')
    require(report.get('manifest_sha256')==digest(directory/'manifest.json'),'A08 manifest changed')
    document=read(directory/'manifest.json');verify_manifest(directory,document)
    require(document==manifest(directory,SEALED_PATHS),'A08 sealed file set changed')
    actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p not in (directory/'admission.json',directory/'manifest.json')}
    require(actual==set(document['files']),'unregistered A08 sealed file')
    require(identity.get('sha256')==hashlib.sha256(json.dumps(identity['files'],sort_keys=True).encode()).hexdigest(),'invalid source identity')
    require(report.get('source_identity')==identity['sha256'],'A08 archive identity mismatch')
    require(report.get('backend_sha256')==digest(directory/'catprotect-arm64'),'A08 backend mismatch')
    with zipfile.ZipFile(directory/'android-source.zip') as archive:
        require(len(archive.namelist())==len(set(archive.namelist())),'duplicate source archive entry')
        for path,expected in identity['files'].items():
            actual=digest(directory/'catprotect-arm64') if path=='build/android-native/catprotect-arm64' else hashlib.sha256(archive.read(path)).hexdigest()
            require(actual==expected,'archived source mismatch: '+path)
    validate_report(read(directory/'regression/results.json'),identity)
    compatibility=read(directory/'compatibility/admission.json')
    require(compatibility.get('software_admission_pass') is True and compatibility.get('source_identity')==identity['sha256'] and compatibility.get('payload_replays')==57,'A08 APK compatibility missing')
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:
        report=verify(a.verify);print('A08_FROZEN_EVIDENCE_VERIFIED '+report['status']);return 0
    if not all((a.regression,a.android,a.output)):p.error('--regression, --android, --output required')
    identity=source_identity();regression=read(a.regression/'results.json');validate_report(regression,identity)
    require(regression['manifest_sha256']==digest(a.regression/'manifest.json'),'regression manifest mismatch')
    document=read(a.regression/'manifest.json');verify_manifest(a.regression,document)
    require(document==manifest(a.regression,REGRESSION_PATHS),'regression file set changed')
    validate_regression(a.regression/'compatibility')
    generated=read(a.regression/'codegen/results.json');entry=read(a.regression/'entry/results.json');handler=read(a.regression/'handler/results.json')
    require(generated.get('source_identity')==identity['sha256'] and generated.get('assembler_match') is True and generated.get('assembler_cases')==439,'encoder reference coverage missing')
    require(entry.get('source_identity')==identity and len(entry.get('runs',[]))==5 and len(entry.get('metadata_refusals',[]))==5,'far/near entry coverage missing')
    require(handler.get('source_identity')==identity and len(handler.get('assembler_cases',[]))==6 and 'calls=2048' in handler.get('aarch64_execution',''),'handler execution coverage missing')
    out=a.output.resolve();require(not out.exists(),'use a new A08 admission directory');out.mkdir(parents=True)
    snapshot(a.regression,out/'regression')
    with (out/'compatibility.log').open('w',encoding='utf-8') as log:
        process=subprocess.run([sys.executable,str(ROOT/'android/tools/a07_acceptance.py'),'--regression',str(a.regression/'compatibility'),'--android',str(a.android),'--output',str(out/'compatibility')],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=600)
    require(process.returncode in (0,2),'A08 APK compatibility admission failed: '+str(out/'compatibility.log'))
    compatibility=read(out/'compatibility/admission.json');require(compatibility.get('software_admission_pass') is True,'APK software admission failed')
    require(source_identity()==identity,'source/backend changed during A08 acceptance')
    write(out/'source-identity.json',identity);shutil.copyfile(ROOT/'build/android-native/catprotect-arm64',out/'catprotect-arm64')
    paths=set(identity['files'])-{'build/android-native/catprotect-arm64'}
    paths.update(p.relative_to(ROOT).as_posix() for p in (ROOT/'android').rglob('*') if p.is_file() and (p.suffix in ('.md','.json','.sh','.ps1') or p.name in ('LICENSE','NOTICE','.gitattributes')))
    paths.update(p.relative_to(ROOT).as_posix() for p in (ROOT/'docs/plans').glob('ANDROID-ARM64*') if p.is_file())
    with zipfile.ZipFile(out/'android-source.zip','w',compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(paths):archive.write(ROOT/path,path)
    require(source_identity()==identity,'source/backend changed while archiving A08')
    write(out/'manifest.json',manifest(out,SEALED_PATHS))
    report=dict(schema=1,stage='A08',status='done',software_admission_pass=True,release_eligible=False,formal_profile_enabled=False,
        source_identity=identity['sha256'],backend_sha256=digest(out/'catprotect-arm64'),manifest_sha256=digest(out/'manifest.json'),suite_count=25,
        android_java_checks=compatibility['android_java_checks'],payload_replays=57,platform_decision=compatibility['decision'],
        scope='bounded A64 emitter, fixups, PIC entry/near RX allocation, native HandlerPlan and explicit live intervals',
        next_task='A09')
    write(out/'admission.json',report);verify(out);print(json.dumps(report,indent=2));print('A08_SOFTWARE_ACCEPTANCE_PASS frozen_source_and_evidence=1');return 0


if __name__=='__main__':raise SystemExit(main())
