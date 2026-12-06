#!/usr/bin/env python3
"""Seal A07 admission: current 22-suite regression, exact tested APKs and replay."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

from a07_evidence import (ROOT,SLOTS,source_identity,require,read,write,digest,manifest,
    verify_manifest,snapshot,validate_android,validate_regression,validate_hardware,contained)
sys.path.insert(0,str(ROOT/'android'))
import catprotect_android as cp


from tool_paths import llvm_default

def seal_android(source,out):
    source=Path(source).resolve();out.mkdir(parents=True)
    execution=read(source/'device-results.json');validate_android(execution)
    names=['baseline']+[f'protected-{i}' for i in range(3)]
    required=['device-results.json','environment.json','selection.json','baseline.so']
    required += [name+'.apk' for name in names]
    for i in range(3):
        report=read(source/f'protected-{i}.json')
        require(len(report['functions'])==19 and report['jni_supported_slots_used']==SLOTS,'Android protected function/slot coverage mismatch')
        required += [f'protected-{i}.json',f'protected-{i}.so',f'work-{i}/input.so']
        for j in range(19):required += [f'work-{i}/abi-{j}.tsv',f'work-{i}/payload-{j}.bin']
    for relative in required:
        src=contained(source,relative);require(src.is_file(),'missing Android artifact: '+relative)
        dst=out/relative;dst.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(src,dst)
    for name in names:
        apk=out/(name+'.apk');library=out/('baseline.so' if name=='baseline' else name+'.so')
        rows=[row for row in execution['runs'] if row['artifact']==name]
        require(all(row['apk_sha256']==digest(apk) for row in rows),'tested APK hash mismatch: '+name)
        with zipfile.ZipFile(apk) as archive:
            entries=archive.namelist();require(len(entries)==len(set(entries)),'APK duplicate entry')
            libraries=[entry for entry in entries if entry.startswith('lib/') and entry.endswith('.so')]
            require(libraries==['lib/arm64-v8a/libcatprotectcalls.so'],'unexpected APK native library set')
            require(archive.getinfo(libraries[0]).file_size==library.stat().st_size and
                    cp.sha(archive.read(libraries[0]))==digest(library),'APK library does not match tested protection artifact')
    return execution


def replay_android(directory):
    directory=Path(directory);records=[]
    for i in range(3):
        report=read(directory/f'protected-{i}.json');work=directory/f'work-{i}';binary=(directory/f'protected-{i}.so').read_bytes()
        require(report['input_sha256']==digest(directory/'baseline.so') and
                report['prepared_input_sha256']==digest(work/'input.so'),'Android input hash mismatch')
        require(report['output_sha256']==cp.sha(binary),'Android output hash mismatch')
        replay=directory/f'replay-{i}';replay.mkdir()
        for j,function in enumerate(report['functions']):
            require(function.get('bytecode_revision')==4 and function.get('thread_stack_guard') is True and
                    function.get('jni_supported_slots')==SLOTS and function.get('profile')=='integer-call-lab-v1','payload capability mismatch')
            blob,metadata=cp.emit_payload(cp.BACKEND,work/'input.so',function['va'],function['size'],function['payload_va'],
                function['seed'],replay/f'payload-{j}.bin',work/f'abi-{j}.tsv',a12=function.get('a12_enabled',False),mode=function.get('protection_mode','vm'))
            begin=function['payload_offset'];end=begin+function['payload_bytes']
            require(blob==(work/f'payload-{j}.bin').read_bytes() and binary[begin:end]==blob,'tested payload differs from current backend')
            cp.validate_runtime_layout(metadata,blob)
            cp.validate_codec_layout(metadata,blob)
            require(metadata['runtime_bytes']==function['runtime_bytes'] and metadata['jni_supported_slots']==SLOTS,'runtime/capability mismatch')
            records.append(dict(layout=i,name=function['name'],sha256=cp.sha(blob),bytes=len(blob)))
    write(directory/'replay.json',dict(backend_sha256=digest(cp.BACKEND),records=records,pass_=True))
    return records


def verify_sealed(directory):
    directory=Path(directory);report=read(directory/'admission.json')
    require(report.get('software_admission_pass') is True,'sealed software admission did not pass')
    require(digest(directory/'manifest.json')==report.get('manifest_sha256'),'admission manifest changed')
    document=read(directory/'manifest.json');verify_manifest(directory,document)
    require(document==manifest(directory,['android','regression','regression-binding.json','runtime-check.log','hardware'] if (directory/'hardware').exists() else
        ['android','regression','regression-binding.json','runtime-check.log']),'admission file set changed')
    require(report.get('source_identity')==source_identity()['sha256'] and report.get('backend_sha256')==digest(cp.BACKEND),'sealed admission identity is stale')
    validate_regression(directory/'regression')
    require(report.get('formal_profile_enabled') is False,'admission must not enable formal profile')
    validate_android(read(directory/'android/device-results.json'))
    binding=read(directory/'regression-binding.json')
    require(binding['result_sha256']==digest(directory/'regression/results.json') and binding['manifest_sha256']==digest(directory/'regression/manifest.json'),'regression binding mismatch')
    pages=set()
    if (directory/'hardware').exists():
        for item in sorted((directory/'hardware').iterdir()):
            pages.add(validate_hardware(read(item/'preflight.json'),read(item/'android/device-results.json'),read(item/'identity.json')))
    missing=[page for page in (4096,16384) if page not in pages]
    require(report.get('missing_hardware_page_sizes')==missing and report.get('release_eligible') is (not missing) and
            report.get('decision')==('needs-device' if missing else 'eligible-for-release-review'),'admission decision contradicts sealed hardware evidence')
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path)
    p.add_argument('--hardware',type=Path,action='append',default=[])
    p.add_argument('--llvm',type=Path,default=llvm_default(),required=llvm_default() is None)
    p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
    if a.verify:
        report=verify_sealed(a.verify);print('A07_SEALED_EVIDENCE_VERIFIED '+report['decision']);return 0
    if not all((a.regression,a.android,a.output)):p.error('--regression, --android and --output are required')
    out=a.output.resolve();require(not out.exists(),'use a new admission output directory');out.mkdir(parents=True)
    identity=source_identity();report=dict(schema=1,stage='A07',software_admission_pass=False,formal_profile_enabled=False,
        release_eligible=False,decision='software-failed',source_identity=identity['sha256'],backend_sha256=digest(cp.BACKEND))
    try:
        regression=validate_regression(a.regression)
        snapshot(a.regression,out/'regression')
        write(out/'regression-binding.json',dict(source_identity=regression['source_identity'],directory='regression',
            result_sha256=digest(a.regression/'results.json'),manifest_sha256=digest(a.regression/'manifest.json'),suite_count=22))
        with (out/'runtime-check.log').open('w',encoding='utf-8') as log:
            check=subprocess.run([sys.executable,str(ROOT/'android/tools/regenerate_runtime.py'),'--llvm',str(a.llvm),'--check'],
                stdout=log,stderr=subprocess.STDOUT,timeout=120,cwd=ROOT)
        require(check.returncode==0,'runtime blob/relocation verification failed')
        execution=seal_android(a.android,out/'android');records=replay_android(out/'android')
        pages=set();hardware=[]
        for i,directory in enumerate(a.hardware):
            preflight=read(directory/'preflight.json');run=read(directory/'corpus/device-results.json');hardware_identity=read(directory/'identity.json')
            page=validate_hardware(preflight,run,hardware_identity)
            target=out/'hardware'/str(i);target.mkdir(parents=True);write(target/'preflight.json',preflight);write(target/'identity.json',hardware_identity)
            seal_android(directory/'corpus',target/'android');replay_android(target/'android')
            pages.add(page);hardware.append(dict(page_size=page,serial=run['serial']))
        require(source_identity()==identity,'source/backend changed during admission')
        missing=[page for page in (4096,16384) if page not in pages]
        roots=['android','regression','regression-binding.json','runtime-check.log']+(['hardware'] if hardware else [])
        write(out/'manifest.json',manifest(out,roots))
        report.update(software_admission_pass=True,release_eligible=not missing,
            decision='eligible-for-release-review' if not missing else 'needs-device',manifest_sha256=digest(out/'manifest.json'),
            missing_hardware_page_sizes=missing,hardware=hardware,suite_count=22,payload_replays=len(records),jni_slots=SLOTS,
            android_java_checks=sum(row['java_thread_checks'] for row in execution['runs']),android_checkjni=execution['checkjni'],
            android_direct_observations=sum(row['byte_array_direct_observations'] for row in execution['runs']),
            scope=dict(profile='integer-call-lab-v1',jni_slots=SLOTS,tpidr_el0_read=True,bounded_indexed_stack=True,
                fp_simd=False,variadic=False,cross_vm_unwinding=False,critical_native=False,unrestricted_jni=False,
                real_art_oom_injected=False,runtime_resource_ledger=False))
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,zipfile.BadZipFile) as error:report['error']=str(error)
    write(out/'admission.json',report);print(__import__('json').dumps(report,indent=2))
    return 0 if report['release_eligible'] else 2 if report['software_admission_pass'] else 1


if __name__=='__main__':raise SystemExit(main())
