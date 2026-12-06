"""A07 evidence integrity and bounded-profile checks shared by admission tools."""
import hashlib
import json
from pathlib import Path
import shutil

from a06_regression import ROOT,source_identity

EXTRA_SUITES = (
    ('jni_slot_integration.py','A07-jni-slots-v2'),
    ('thread_pointer_integration.py','A07-thread-pointer'),
    ('indexed_stack_integration.py','A07-indexed-stack'),
    ('tst_immediate_regression.py','A07-tst-immediate'),
    ('jni_utf_integration.py','A07-jni-utf'),
    ('jni_bytes_integration.py','A07-jni-bytes'),
)
BASE_NAMES = ('call_integration.py','stack_boundary_integration.py','thread_budget_integration.py',
    'guard_injection_integration.py','pthread_integration.py','thread_entry_integration.py',
    'jni_table_integration.py','tls_destructor_integration.py','a06_completion_integration.py',
    'width','leaf','python-units','check_nonvirtual.py','check_pe_concrete.py',
    'check_module_boundaries.py','check_dependencies.py')
SLOTS = [4,17,168,169,170,171,184,192,228]


def require(condition,message):
    if not condition:raise ValueError(message)


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write(path,value):
    Path(path).write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')


def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''):h.update(block)
    return h.hexdigest()


def contained(root,relative):
    root=Path(root).resolve();relative=Path(relative)
    require(not relative.is_absolute() and '..' not in relative.parts,'evidence path escapes root')
    path=root/relative
    require(path.resolve().is_relative_to(root),'evidence path escapes root')
    require(not path.is_symlink(),'symlink evidence is not supported')
    return path


def manifest(root,paths):
    root=Path(root).resolve();files={}
    for relative in paths:
        path=contained(root,relative)
        candidates=[path] if path.is_file() else sorted(path.rglob('*'))
        for item in candidates:
            require(not item.is_symlink(),'symlink evidence is not supported')
            if item.is_file():files[item.relative_to(root).as_posix()]=digest(item)
    require(files,'empty evidence manifest')
    return dict(schema=1,files=files)


def verify_manifest(root,document):
    require(document.get('schema')==1 and isinstance(document.get('files'),dict) and document['files'],'invalid evidence manifest')
    for relative,expected in document['files'].items():
        path=contained(root,relative)
        require(path.is_file() and digest(path)==expected,'evidence hash mismatch: '+relative)


def snapshot(source,destination):
    source=Path(source)
    require(source.is_dir() and not source.is_symlink(),'missing evidence directory')
    for item in source.rglob('*'):
        require(not item.is_symlink(),'symlink evidence is not supported')
        require(item.suffix.lower() not in ('.p12','.jks','.keystore'),'private key in evidence snapshot')
    shutil.copytree(source,destination)


def validate_android(document):
    for flag in ('binary_guard','dynamic_jni','runtime_jni','auto_pthread','auto_tls','auto_cpp_tls',
                 'protected_jni','protected_canary','indexed_canary','protected_utf','protected_bytes'):
        require(document.get(flag) is True,'missing Android feature: '+flag)
    require(document.get('formal_profile_enabled') is False,'formal profile must remain disabled')
    require(document.get('checkjni')=='1','CheckJNI must be enabled')
    rows=document.get('runs',[])
    require(len(rows)==8,'Android requires exactly eight runs')
    require({(r.get('artifact'),r.get('iteration')) for r in rows}==
        {(name,i) for name in ('baseline','protected-0','protected-1','protected-2') for i in range(2)},'Android run matrix is incomplete or duplicated')
    for row in rows:
        require(row.get('failures')==0 and row.get('cases')==96,'Android result failure')
        require(row.get('java_thread_checks')==5120 and row.get('worker_checks')==8576,'Android coverage mismatch')
        require(row.get('tls_callbacks')==344 and row.get('cpp_tls_destructors')==32,'Android destructor coverage mismatch')
        require(row.get('byte_array_entry_calls')==4096,'Android array coverage mismatch')
        require(row.get('byte_array_copy_observations',-1)>=0 and row.get('byte_array_direct_observations',-1)>=0 and
                row['byte_array_copy_observations']+row['byte_array_direct_observations']==2048,'Android array observations mismatch')
        require('JAVA_THREADS threads=8 checks=5120 failures=0' in row.get('log','') and
                'CATPROTECT_CALLS cases=96 failures=0' in row['log'],'Android success log missing')


def validate_hardware(preflight,execution,identity):
    validate_android(execution)
    properties=preflight.get('properties',{})
    require(preflight.get('eligible') is True and preflight.get('native_arm64') is True and
            preflight.get('emulator') is False,'hardware preflight rejected')
    require(properties.get('ro.product.cpu.abi')=='arm64-v8a' and properties.get('ro.dalvik.vm.native.bridge') in ('','0') and
            not any(properties.get(key)=='1' for key in ('ro.kernel.qemu','ro.boot.qemu')),'emulator/translation is not physical ARM64 evidence')
    require(execution.get('abi','').split(',')[0]=='arm64-v8a' and execution.get('bridge') in ('','0'),'hardware execution uses translation or a non-ARM64 ABI')
    require(properties.get('sys.boot_completed')=='1','hardware boot incomplete')
    page=preflight.get('page_size')
    require(type(page) is int and page in (4096,16384),'invalid hardware page size')
    require(str(execution.get('page_size'))==str(page) and execution.get('serial')==preflight.get('serial'),'hardware execution does not match preflight')
    require(identity==source_identity(),'stale hardware source/backend identity')
    return page


def validate_regression(directory):
    directory=Path(directory);result=read(directory/'results.json')
    require(result.get('complete') is True and result.get('pass_') is True and result.get('source_unchanged') is True,'A07 regression incomplete')
    require(result.get('source_identity')==source_identity(),'stale regression source/backend identity')
    expected=['base']+[name for name,_ in EXTRA_SUITES]
    require([r.get('name') for r in result.get('runs',[])]==expected and all(r.get('exit_code')==0 for r in result['runs']),'A07 suite matrix mismatch')
    doc=read(directory/'manifest.json');require(digest(directory/'manifest.json')==result.get('manifest_sha256'),'regression manifest changed')
    verify_manifest(directory,doc)
    require(doc==manifest(directory,['base','suites']+[name+'.log' for name in expected]),'regression file set changed')
    base=read(directory/'base/results.json')
    require(base.get('complete') is True and base.get('pass_') is True and base.get('source_identity')==result['source_identity'] and base.get('source_unchanged') is True,'base regression stale or incomplete')
    require([r.get('name') for r in base.get('runs',[])]==list(BASE_NAMES) and all(r.get('exit_code')==0 for r in base['runs']),'base suite matrix mismatch')
    q=lambda name:read(directory/'suites'/name/'results.json')
    j=q('jni_slot_integration.py');require(len(j['runs'])==3 and len(j['refusals'])==7 and j['wrong_slot_exit']==77,'JNI slot coverage missing')
    t=q('thread_pointer_integration.py');require(t['protected_checks']==9600 and t['canary_mismatch_exits']==[77]*4 and t['unexpected_return_exits']==[78]*3 and len(t['refusals'])==8,'thread context coverage missing')
    i=q('indexed_stack_integration.py');require(len(i['runs'])==3 and i['checks_per_layout']==73728 and len(i['refusals'])==11,'indexed stack coverage missing')
    w=q('tst_immediate_regression.py');require(len(w['runs'])==3 and w['checks_per_layout']==57856 and w['functions']==113 and all('errors=0' in x['execution'] for x in w['runs']),'TST coverage missing')
    u=q('jni_utf_integration.py');require(u['protected_calls']==11520 and u['protected_releases']==3840 and u['protected_failed_acquires']==3840 and u['wrong_slot_exit']==77,'UTF lifecycle coverage missing')
    b=q('jni_bytes_integration.py');require(b['protected_calls']==24960 and b['protected_releases']==19200 and b['protected_commits']==3840 and b['protected_aborts']==7680 and b['protected_frees']==15360 and b['protected_failed_acquires']==3840 and b['copy_and_direct'] is True and b['wrong_slot_exit']==77 and len(b['refusals'])==4,'array lifecycle coverage missing')
    return result
