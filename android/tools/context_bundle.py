#!/usr/bin/env python3
"""Seal context software evidence and rebuild/replay both new VM profiles."""
import argparse,json,os,shutil,struct,sys,tempfile,zipfile
from pathlib import Path
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest
from release_bundle import zip_files,zip_tree,safe_zip,command
sys.path.insert(0,str(ROOT))
from android import catprotect_android as cp

def android_files(directory,identity):
 r=read(directory/'device-results.json');require(r.get('pass_') is True and r.get('source_identity')==identity,'Android context binding failed')
 require(len(r['runs'])==8 and all(x['checks']==1283 and x['failures']==0 for x in r['runs']),'Android context coverage incomplete')
 require({(x['artifact'],x['iteration']) for x in r['runs']}=={(n,i) for n in ('baseline','protected-0','protected-1','protected-2') for i in range(2)},'Android artifact/run matrix incomplete')
 names=['device-results.json','selection.json','sample.cpp','sample.S','MainActivity.java','AndroidManifest.xml','baseline.so','baseline.apk']
 baseline=(directory/'baseline.so').read_bytes()
 for n in ('baseline','protected-0','protected-1','protected-2'):
  apk=directory/(n+'.apk');require(all(x['apk_sha256']==digest(apk) for x in r['runs'] if x['artifact']==n),'APK run hash changed')
  with zipfile.ZipFile(apk) as z:
   info=z.getinfo('lib/arm64-v8a/libextended.so');so=z.read(info)
   with apk.open('rb') as stream:stream.seek(info.header_offset);header=stream.read(30)
   length,extra=struct.unpack_from('<HH',header,26);offset=info.header_offset+30+length+extra
   require(info.compress_type==zipfile.ZIP_STORED and offset%16384==0,'APK library alignment changed')
  require(so==(directory/(n+'.so')).read_bytes(),'APK/standalone SO mismatch')
  if n!='baseline':
   report=read(directory/(n+'.json'));require(report['input_sha256']==cp.sha(baseline) and report['output_sha256']==cp.sha(so),'SO protection binding failed')
   require(report['nonlocal_context']['abi']==2 and report['nonlocal_context']['libc_owns_jump_buffer'] is True and report['unwind']['scope']=='guest-catch-cleanup-and-native-unwind','context capability proof missing')
   names += [n+'.apk',n+'.apk.protection.json',n+'.so',n+'.json']
 return [(n,directory/n) for n in names]

def clean_replay(bundle,regression,temp):
 source=temp/'source';source.mkdir()
 with safe_zip(bundle/'source.zip') as z:z.extractall(source)
 build=source/'android/backend/build.sh'
 command(*(['wsl','-d','Ubuntu','--','sh',cp.wsl_path(build)] if os.name=='nt' else ['sh',build]))
 backend=source/'build/android-native/catprotect-arm64';require(digest(backend)==digest(cp.BACKEND),'clean backend changed')
 script=temp/'replay.py';script.write_text('''import sys,json,hashlib,subprocess\nfrom pathlib import Path\nsource,regression,out=map(Path,sys.argv[1:]);sys.path[:0]=[str(source),str(source/'android/tools')]\nimport protect_call_lab as lab\nrecords=[]\nfor name in ('guest-eh','nonlocal'):\n d=regression/name;w=out/name;w.mkdir(parents=True);lab.cp.secrets.randbelow=lambda _:0\n data,report=lab.protect((d/'original.so').read_bytes(),json.loads((d/'selection.json').read_text()),lab.cp.BACKEND,w,a12=True)\n expected=(d/'protected-1-1.so').read_bytes();assert data==expected,name\n binary=w/'replayed.so';binary.write_bytes(data)\n args=['qemu-aarch64','-L','/usr/aarch64-linux-gnu',str(d/'loader')]+([str(d/'original.so')] if name=='guest-eh' else [])+[str(binary)]\n p=subprocess.run(args,capture_output=True,text=True,timeout=120);assert p.returncode==0,(name,p.stdout,p.stderr)\n records.append(dict(profile=name,sha256=hashlib.sha256(data).hexdigest(),bytes=len(data),execution=p.stdout.strip()))\n(out/'results.json').write_text(json.dumps(dict(schema=1,pass_=True,backend_sha256=hashlib.sha256(lab.cp.BACKEND.read_bytes()).hexdigest(),replayed_images=records),indent=2)+'\\n')\n''',encoding='utf-8')
 output=temp/'replay';output.mkdir()
 args=['python3',script,source,regression,output]
 if os.name=='nt':args=['wsl','-d','Ubuntu','--','python3',*[cp.wsl_path(p) for p in (script,source,regression,output)]]
 command(*args);return read(output/'results.json')

def verify(directory):
 a=read(directory/'admission.json');require(a['stage']=='A18-A20-context-software' and a['software_admission_pass'] is True,'context bundle incomplete');require(a['release_eligible'] is False and a['hardware_verified'] is False,'hardware gate changed')
 require(a['manifest_sha256']==digest(directory/'manifest.json'),'manifest changed');verify_manifest(directory,read(directory/'manifest.json'))
 identity=read(directory/'source-identity.json');require(identity['sha256']==a['source_identity'] and digest(directory/'catprotect-arm64')==identity['files']['build/android-native/catprotect-arm64'],'identity changed')
 with safe_zip(directory/'source.zip') as z:
  for n,h in identity['files'].items():
   if n.startswith('android/'):require(cp.sha(z.read(n))==h,'archived source changed: '+n)
 with safe_zip(directory/'regression.zip') as z:
  r=json.loads(z.read('results.json'));require(r['pass_'] is True and r['complete'] is True and r['source_unchanged'] is True and r['source_identity']==identity and r['suite_count']==45,'regression missing')
  require([x['name'] for x in r['runs']]==['compatibility','guest-eh','nonlocal','compiler-shapes'] and all(x['exit_code']==0 for x in r['runs']),'regression execution missing')
  previous=json.loads(z.read('compatibility/results.json'));require(previous['pass_'] is True and previous['suite_count']==42 and previous['source_identity']==identity,'42-suite compatibility proof missing')
  for name in ('guest-eh','nonlocal','compiler-shapes'):
   r=json.loads(z.read(name+'/results.json'));require(r['pass_'] is True and r['source_identity']==identity,'target binding missing')
  nonlocal_result=json.loads(z.read('nonlocal/results.json'));require(len(nonlocal_result['runs'])==6 and len(nonlocal_result['negatives'])==3 and all(x['exit_code']==-6 for x in nonlocal_result['negatives']) and 'jumps=16' in nonlocal_result['cross_dso'],'nonlocal coverage incomplete')
  for case in ('cross_dso','cross_dso_global'):require('alternate_jumps=8' in nonlocal_result[case] and 'interrupted_admissions=16' in nonlocal_result[case],'cross DSO signal admission coverage missing')
  hook=json.loads(z.read('nonlocal/peer-hook.json'));require(hook['test_only'] is True and hook['interrupt_before_frame_publication'] is True and hook['sha256']==cp.sha(z.read('nonlocal/peer.so')),'admission interruption proof changed')
 with safe_zip(directory/'android.zip') as z:require(json.loads(z.read('device-results.json'))['source_identity']==identity,'Android binding changed')
 proof=read(directory/'clean-rebuild.json');require(proof['pass_'] is True and len(proof['replayed_images'])==2 and proof['backend_sha256']==digest(directory/'catprotect-arm64'),'clean replay missing')
 return a

def main():
 p=argparse.ArgumentParser();p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--legacy-android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
 if a.verify:print(json.dumps(verify(a.verify.resolve()),indent=2));return
 require(all((a.regression,a.android,a.output)),'regression/android/output required');identity=source_identity();r=read(a.regression/'results.json');require(r['pass_'] and r['complete'] and r['suite_count']==45 and r['source_identity']==identity,'current complete regression required');verify_manifest(a.regression,read(a.regression/'manifest.json'))
 out=a.output.resolve();require(not out.exists(),'new output directory required');out.mkdir(parents=True)
 write(out/'source-identity.json',identity);shutil.copyfile(cp.BACKEND,out/'catprotect-arm64')
 sources=[(p.relative_to(ROOT).as_posix(),p) for p in (ROOT/'android').rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix not in ('.pyc','.pyo')]
 zip_files(out/'source.zip',sources);zip_tree(out/'regression.zip',a.regression);zip_files(out/'android.zip',android_files(a.android,identity))
 if a.legacy_android:
  legacy=read(a.legacy_android/'results.json');require(legacy['pass_'] and legacy['source_identity']==identity and legacy['project_apk_runs']==32,'legacy Android source changed');zip_tree(out/'android-compatibility.zip',a.legacy_android/'sealed')
 with tempfile.TemporaryDirectory(dir=out.parent,prefix='.context-rebuild-') as tmp:write(out/'clean-rebuild.json',clean_replay(out,a.regression.resolve(),Path(tmp)))
 versions={n:command(*(['wsl','-d','Ubuntu','--',*args] if os.name=='nt' else args)) for n,args in {'python':['python3','--version'],'compiler':['g++','--version'],'aarch64':['aarch64-linux-gnu-g++','--version'],'qemu':['qemu-aarch64','--version']}.items()};write(out/'dependencies.json',dict(versions=versions,toolchain_lock=read(ROOT/'android/toolchain.lock.json'),upstream=read(ROOT/'android/vendor/myvmp/UPSTREAM.json')))
 ndk=ROOT/'build/android-lab/toolchains'/read(ROOT/'android/toolchain.lock.json')['ndk']['archive_root'];zip_files(out/'licenses.zip',[(n,ndk/p) for n,p in [('ndk/NOTICE','NOTICE'),('ndk/NOTICE.toolchain','NOTICE.toolchain'),('ndk/llvm-NOTICE','toolchains/llvm/prebuilt/windows-x86_64/NOTICE'),('ndk/sysroot-NOTICE','toolchains/llvm/prebuilt/windows-x86_64/sysroot/NOTICE')]]+[(n,ROOT/p) for n,p in [('android/LICENSE','android/LICENSE'),('myvmp/LICENSE','android/vendor/myvmp/LICENSE'),('myvmp/NOTICE','android/vendor/myvmp/NOTICE')]])
 require(source_identity()==identity,'source changed during bundle');write(out/'manifest.json',manifest(out,[p.name for p in out.iterdir()]));write(out/'admission.json',dict(schema=1,stage='A18-A20-context-software',software_admission_pass=True,source_identity=identity['sha256'],manifest_sha256=digest(out/'manifest.json'),suite_count=45,project_apk_runs=40 if a.legacy_android else 8,hardware_verified=False,release_eligible=False,formal_profile_enabled=False,pending=['real-arm64-4096','real-arm64-16384'],business_scope='project-test-apks'))
 print(json.dumps(verify(out),indent=2))
if __name__=='__main__':main()
