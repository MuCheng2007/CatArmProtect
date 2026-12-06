#!/usr/bin/env python3
"""Freeze A13 Mutation/VM/Ultra execution, all three APK modes and exact source."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest,snapshot
from a12_acceptance import verify as verify_previous_protocol
from a07_acceptance import seal_android
import catprotect_android as cp
MODES=("mutation","vm","ultra")

REGRESSION_PATHS=['compatibility','mutation','modes','compatibility.log','mutation.log','modes.log']
SEALED_PATHS=['regression','compatibility','compatibility.log','apks']


def replay_mode(directory,mode):
    records=[]
    for n in range(3):
        report=read(directory/f'protected-{n}.json');work=directory/f'work-{n}';binary=(directory/f'protected-{n}.so').read_bytes();original=(work/'input.so').read_bytes();elf=cp.Elf(original)
        require(report['input_sha256']==digest(directory/'baseline.so') and report['prepared_input_sha256']==digest(work/'input.so') and report['output_sha256']==cp.sha(binary),'A13 tested input/output mismatch')
        replay=directory/f'replay-{n}';replay.mkdir()
        for j,f in enumerate(report['functions']):
            require(f.get('protection_mode')==mode,'A13 APK ignored requested mode')
            blob,metadata=cp.emit_payload(cp.BACKEND,work/'input.so',f['va'],f['size'],f['payload_va'],f['seed'],replay/f'payload-{j}.bin',work/f'abi-{j}.tsv',a12=mode!='mutation',mode=mode)
            require(blob==(work/f'payload-{j}.bin').read_bytes()==binary[f['payload_offset']:f['payload_offset']+f['payload_bytes']],'A13 tested native/VM payload differs from backend replay')
            offset=elf.offset(f['va'],f['size']);cp.validate_mutation(metadata,blob,original[offset:offset+f['size']],f['va'],f['payload_va'],f['seed'])
            if mode!='mutation':cp.validate_runtime_layout(metadata,blob);cp.validate_codec_layout(metadata,blob)
            records.append(dict(layout=n,name=f['name'],sha256=cp.sha(blob),bytes=len(blob),rewrites=metadata['mutation_rewrites']))
        require(mode=='vm' or sum(f['mutation_rewrites'] for f in report['functions'])>0,'APK mutation made no actual changes')
    write(directory/'replay.json',dict(schema=1,pass_=True,mode=mode,backend_sha256=digest(cp.BACKEND),records=records));return records


def validate_report(report,identity):
    require(report.get('schema')==1 and report.get('complete') is True and report.get('pass_') is True,'incomplete A13 execution')
    require(report.get('source_identity')==identity and report.get('source_unchanged') is True,'A13 source identity changed')
    require(report.get('suite_count')==35 and report.get('no_virtual_rtti') is True,'A13 suite/architecture coverage missing')
    runs=report.get('runs',[])
    require([r.get('name') for r in runs]==['compatibility','mutation','modes'] and all(r.get('exit_code')==0 for r in runs),'A13 native execution coverage missing/failed')


def verify(directory):
    directory=Path(directory);report=read(directory/'admission.json')
    require(report.get('stage')=='A13' and report.get('status')=='done' and report.get('software_admission_pass') is True,'A13 not complete')
    require(report.get('release_eligible') is False and report.get('formal_profile_enabled') is False,'A13 cannot bypass platform release gates')
    require(report.get('suite_count')==35 and report.get('manifest_sha256')==digest(directory/'manifest.json'),'A13 coverage/manifest changed')
    document=read(directory/'manifest.json');verify_manifest(directory,document)
    require(document==manifest(directory,SEALED_PATHS),'A13 sealed file set changed')
    actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p not in (directory/'admission.json',directory/'manifest.json')}
    require(actual==set(document['files']),'unregistered A13 sealed file')
    child=verify_previous_protocol(directory/'compatibility')
    identity=read(directory/'regression/results.json')['source_identity'];validate_report(read(directory/'regression/results.json'),identity)
    require(report.get('source_identity')==child['source_identity']==identity['sha256'] and report.get('backend_sha256')==child['backend_sha256'],'A13 archived identity mismatch')
    mutation=read(directory/'regression/mutation/results.json');modes=read(directory/'regression/modes/results.json')
    require(mutation.get('source_identity')==identity and mutation.get('pass_') is True and mutation.get('assembler_cases')==1680 and mutation.get('assembler_match') is True,'A13 independent mutation reference missing')
    require(modes.get('source_identity')==identity and modes.get('pass_') is True and modes.get('mode_images')==18 and modes.get('width_checks')==417792 and modes.get('demo_checks')==48942 and modes.get('call_runs')==6,'A13 actual three-mode execution missing')
    for mode in MODES:
        replay=read(directory/'apks'/mode/'replay.json');require(replay.get('pass_') is True and len(replay.get('records',[]))==57 and replay.get('mode')==mode,'A13 APK mode replay missing')
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--mutation-android',type=Path);p.add_argument('--vm-android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:print('A13_FROZEN_EVIDENCE_VERIFIED '+verify(a.verify)['status']);return 0
    if not all((a.regression,a.android,a.output,a.mutation_android,a.vm_android)):p.error('--regression, --android, --output required')
    identity=source_identity();report=read(a.regression/'results.json');validate_report(report,identity)
    document=read(a.regression/'manifest.json');require(report.get('manifest_sha256')==digest(a.regression/'manifest.json'),'A13 regression manifest mismatch')
    verify_manifest(a.regression,document);require(document==manifest(a.regression,REGRESSION_PATHS),'A13 regression file set changed')
    out=a.output.resolve();require(not out.exists(),'use a new A13 admission directory');out.mkdir(parents=True);snapshot(a.regression,out/'regression')
    with (out/'compatibility.log').open('w',encoding='utf-8') as log:
        process=subprocess.run([sys.executable,str(ROOT/'android/tools/a12_acceptance.py'),'--regression',str(a.regression/'compatibility'),'--android',str(a.android),'--output',str(out/'compatibility')],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,timeout=1200)
    require(process.returncode==0,'A13 APK/source archive admission failed: '+str(out/'compatibility.log'))
    child=read(out/'compatibility/admission.json');require(source_identity()==identity,'source/backend changed during A13 admission')
    baselines=[]
    for mode,directory in zip(MODES,(a.mutation_android,a.vm_android,a.android)):
        target=out/'apks'/mode;seal_android(directory,target);replay_mode(target,mode);baselines.append(digest(target/'baseline.so'))
    require(len(set(baselines))==1,'three APK modes did not use the same original library')
    require(source_identity()==identity,'source changed during mode replay')
    write(out/'manifest.json',manifest(out,SEALED_PATHS))
    result=dict(schema=1,stage='A13',status='done',software_admission_pass=True,release_eligible=False,formal_profile_enabled=False,
        source_identity=identity['sha256'],backend_sha256=child['backend_sha256'],manifest_sha256=digest(out/'manifest.json'),modes=list(MODES),
        suite_count=35,android_java_checks=122880,payload_replays=171,assembler_cases=1680,mode_images=18,width_checks=417792,demo_checks=48942,call_runs=6,platform_decision='needs-device',next_task='A14')
    write(out/'admission.json',result);verify(out);print(json.dumps(result,indent=2));print('A13_SOFTWARE_ACCEPTANCE_PASS frozen_source_and_evidence=1');return 0


if __name__=='__main__':raise SystemExit(main())
