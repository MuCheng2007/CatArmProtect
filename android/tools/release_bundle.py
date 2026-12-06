#!/usr/bin/env python3
"""Current-source software delivery bundle; real-device/public release stays pending."""
import argparse,hashlib,json,os,re,shutil,subprocess,sys,tempfile,time,zipfile
from pathlib import Path
from a07_evidence import ROOT,source_identity,require,read,write,digest,manifest,verify_manifest,validate_android
sys.path.insert(0,str(ROOT))
from android import catprotect_android as cp

JOBS=('compatibility','fp','atomic','fp-abi','fp-matrix','atomic-matrix','hardened','unwind')
PROFILES=('integer-leaf-v1','integer-call-lab-v1','arm64-extended-lab-v1')
PRIVATE=('.p12','.pfx','.jks','.keystore','.pem','.key')
PEM=re.compile(rb'(?m)^-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----\r?$')

def zip_files(path,items):
 with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
  for name,file in sorted(items):
   require(not file.is_symlink() and file.suffix.lower() not in PRIVATE,'private key/symlink in bundle: '+name)
   data=file.read_bytes();require(not PEM.search(data),'private PEM key in bundle')
   info=zipfile.ZipInfo(name,(2000,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16;z.writestr(info,data)

def zip_tree(path,root):
 zip_files(path,[(p.relative_to(root).as_posix(),p) for p in root.rglob('*') if p.is_file()])

def safe_zip(path):
 z=zipfile.ZipFile(path);names=z.namelist()
 require(len(names)==len(set(names)),'duplicate archived path')
 require(sum(i.file_size for i in z.infolist())<2*1024**3,'oversized evidence archive')
 for name in names:
  p=Path(name)
  require(not p.is_absolute() and '..' not in p.parts and '\\' not in z.getinfo(name).orig_filename and '\0' not in z.getinfo(name).orig_filename and ':' not in name and not name.endswith('/'),'unsafe archived path')
  require(p.suffix.lower() not in PRIVATE,'private key in archive')
  require((z.getinfo(name).external_attr>>16)&0o170000!=0o120000,'archived symlink')
  with z.open(name) as f:require(not PEM.search(f.read(65536)),'private PEM key in archive')
 return z

def command(*args,cwd=None):
 p=subprocess.run(list(map(str,args)),cwd=cwd,capture_output=True,text=True,timeout=600)
 require(p.returncode==0,'command failed: '+str(args)+'\n'+p.stdout+'\n'+p.stderr)
 return p.stdout.strip()

def reproduce_bundle(bundle,output,*,creating=False):
 bundle=Path(bundle).resolve();output=Path(output).resolve()
 if not creating:verify_bundle(bundle)
 require(not output.exists(),'reproduction directory already exists');output.mkdir(parents=True)
 source=output/'source';source.mkdir()
 with safe_zip(bundle/'source.zip') as z:z.extractall(source)
 if os.name=='nt':
  result=command('wsl','-d','Ubuntu','--','sh',cp.wsl_path(source/'android/backend/build.sh'))
 else:result=command('sh',source/'android/backend/build.sh',cwd=source)
 backend=source/'build/android-native/catprotect-arm64'
 require(digest(backend)==digest(bundle/'catprotect-arm64'),'clean backend is not byte-identical')
 with safe_zip(bundle/'regression.zip') as z:
  names=['unwind/work-0-1/input.so','unwind/work-0-1/abi-0.tsv','unwind/protected-0-1.json','unwind/protected-0-1.so']
  for name in names:(output/Path(name).name).write_bytes(z.read(name))
 f=read(output/'protected-0-1.json')['functions'][0];input_file=output/'input.so';blob_file=output/'replayed.bin'
 metadata=json.loads(command(*(['wsl','-d','Ubuntu','--',cp.wsl_path(backend),cp.wsl_path(input_file),hex(f['va']),hex(f['size']),hex(f['payload_va']),str(f['seed']),cp.wsl_path(blob_file),'integer-call-lab-v1',cp.wsl_path(output/'abi-0.tsv')] if os.name=='nt' else [backend,input_file,hex(f['va']),hex(f['size']),hex(f['payload_va']),f['seed'],blob_file,'integer-call-lab-v1',output/'abi-0.tsv'])))
 blob=blob_file.read_bytes();binary=(output/'protected-0-1.so').read_bytes()
 require(blob==binary[f['payload_offset']:f['payload_offset']+f['payload_bytes']],'clean backend payload replay changed')
 cp.validate_runtime_layout(metadata,blob);cp.validate_codec_layout(metadata,blob)
 proof=dict(schema=1,pass_=True,backend_sha256=digest(backend),payload_sha256=cp.sha(blob),payload_bytes=len(blob),execution='clean backend executed and reproduced tested native-call VM payload',build_log=result)
 write(output/'results.json',proof);return proof

def verify_bundle(directory):
 directory=Path(directory).resolve();a=read(directory/'admission.json');m=read(directory/'manifest.json')
 require(a.get('schema')==1 and a.get('stage')=='A14-A17-software' and a.get('software_admission_pass') is True,'software bundle incomplete')
 require(a.get('release_eligible') is False and a.get('formal_profile_enabled') is False,'software evidence cannot enable public/hardware release')
 require(a.get('manifest_sha256')==digest(directory/'manifest.json'),'bundle manifest changed');verify_manifest(directory,m)
 require(set(m['files'])=={'source.zip','regression.zip','android.zip','catprotect-arm64','source-identity.json','dependencies.json','metrics.json','clean-rebuild.json','licenses.zip'},'delivery component set mismatch')
 actual={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file() and p not in (directory/'admission.json',directory/'manifest.json')}
 require(actual==set(m['files']),'unregistered/missing bundle file')
 identity=read(directory/'source-identity.json');require(identity['sha256']==a['source_identity'],'bundle identity mismatch')
 require(hashlib.sha256(json.dumps(identity['files'],sort_keys=True).encode()).hexdigest()==identity['sha256'],'source inventory hash mismatch')
 require(digest(directory/'catprotect-arm64')==identity['files']['build/android-native/catprotect-arm64'],'backend identity mismatch')
 with safe_zip(directory/'source.zip') as z:
  code={n for n in z.namelist() if Path(n).suffix in ('.py','.c','.h','.hpp','.cpp','.S','.inc') or n in ('android/backend/codec/spec.json','android/backend/codegen/layout_spec.json')}
  require(code==set(identity['files'])-{'build/android-native/catprotect-arm64'},'source archive/inventory file set mismatch')
  for name,expected in identity['files'].items():
   if name.startswith('android/'):require(cp.sha(z.read(name))==expected,'archived source identity mismatch: '+name)
 with safe_zip(directory/'regression.zip') as z:
  r=json.loads(z.read('results.json'))
  require(r.get('source_identity')==identity and r.get('source_unchanged') is True and r.get('complete') is True and r.get('pass_') is True and r.get('suite_count')==42,'regression binding/coverage incomplete')
  require(tuple(x['name'] for x in r['runs'])==JOBS and all(x['exit_code']==0 for x in r['runs']),'regression suite execution missing')
  compatibility=json.loads(z.read('compatibility/results.json'))
  require(compatibility.get('source_identity')==identity and compatibility.get('complete') is True and compatibility.get('pass_') is True and compatibility.get('suite_count')==35,'compatibility regression missing')
  for job in JOBS[1:]:
   proof=json.loads(z.read(job+'/results.json'));require(proof.get('pass_') is True and proof.get('source_identity')==identity,'advanced execution source mismatch: '+job)
  fp=json.loads(z.read('fp-matrix/results.json'));require(fp.get('images')==936 and 'checks=5406336' in fp.get('execution',''),'FP operation/zero-register matrix missing')
  abi=json.loads(z.read('fp-abi/results.json'));require(abi.get('native_checks')==23040 and len(abi.get('runs',[]))==18,'FP ABI/mode matrix missing')
  atomic=json.loads(z.read('atomic-matrix/results.json'));require(atomic.get('images')==544 and 'messages=16000' in atomic.get('execution','') and 'litmus=16000 forbidden00=0' in atomic.get('execution',''),'atomic matrix missing')
  hardened=json.loads(z.read('hardened/results.json'));require(len(hardened.get('runs',[]))==12 and hardened.get('qemu_bti_enforced') is True and len(hardened.get('faults',[]))==2,'hardened execution/fault matrix missing')
  f=json.loads(z.read('unwind/protected-0-1.json'))['functions'][0];binary=z.read('unwind/protected-0-1.so');clean_payload=binary[f['payload_offset']:f['payload_offset']+f['payload_bytes']]
 with safe_zip(directory/'android.zip') as z:
  for mode in ('mutation','vm','ultra'):
   validate_android(json.loads(z.read(mode+'/device-results.json')))
   binding=json.loads(z.read(mode+'/source-binding.json'));require(binding['source_identity']==identity,'Android source/backend stale')
   for name,expected in binding['artifacts'].items():require(cp.sha(z.read(mode+'/'+name))==expected,'Android artifact binding mismatch')
  extended=json.loads(z.read('extended/device-results.json'));require(extended['source_identity']==identity and extended['pass_'] is True and len(extended['runs'])==8 and all(x['checks']>=512 and x['failures']==0 for x in extended['runs']),'extended Android execution incomplete')
  binding=json.loads(z.read('extended/source-binding.json'));require(binding['source_identity']==identity,'extended Android binding stale')
  for name,expected in binding['artifacts'].items():require(cp.sha(z.read('extended/'+name))==expected,'extended artifact binding mismatch')
 clean=read(directory/'clean-rebuild.json');require(clean['pass_'] is True and clean['backend_sha256']==digest(directory/'catprotect-arm64'),'clean rebuild proof missing')
 require(clean.get('payload_sha256')==cp.sha(clean_payload) and clean.get('payload_bytes')==len(clean_payload),'clean replay is not bound to tested VM payload')
 metrics=read(directory/'metrics.json');require(metrics.get('source_identity')==identity and metrics.get('hardware_measured') is False and len(metrics.get('runs',[]))==6,'current software performance evidence missing')
 with safe_zip(directory/'licenses.zip') as z:require({'android/LICENSE','myvmp/LICENSE','myvmp/NOTICE','ndk/NOTICE','ndk/NOTICE.toolchain','ndk/llvm-NOTICE','ndk/sysroot-NOTICE'}==set(z.namelist()),'dependency licenses incomplete')
 require(set(a['profiles'])==set(PROFILES) and all(p.get('software_admitted') is True and p.get('release_eligible') is False for p in a['profiles'].values()),'profile gate mismatch')
 require(a.get('pending')==['real-arm64-4096','real-arm64-16384','real-business-apk-outside-current-project-scope'],'pending gate mismatch')
 return a

def create_bundle(regression,android,output):
 identity=source_identity();r=read(regression/'results.json')
 require(r.get('source_identity')==identity and r.get('pass_') is True and r.get('suite_count')==42,'current 42-suite regression required')
 verify_manifest(regression,read(regression/'manifest.json'))
 output=output.resolve();require(not output.exists(),'bundle output already exists');output.parent.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(dir=output.parent,prefix='.a17-build-') as temp:
  out=Path(temp)/'bundle';out.mkdir()
  write(out/'source-identity.json',identity);shutil.copyfile(cp.BACKEND,out/'catprotect-arm64')
  sources=[(p.relative_to(ROOT).as_posix(),p) for p in (ROOT/'android').rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix not in ('.pyc','.pyo')]
  zip_files(out/'source.zip',sources);zip_tree(out/'regression.zip',regression);zip_tree(out/'android.zip',android)
  ndk=ROOT/'build/android-lab/toolchains'/read(ROOT/'android/toolchain.lock.json')['ndk']['archive_root']
  notices=[('android/LICENSE',ROOT/'android/LICENSE'),('myvmp/LICENSE',ROOT/'android/vendor/myvmp/LICENSE'),('myvmp/NOTICE',ROOT/'android/vendor/myvmp/NOTICE'),('ndk/NOTICE',ndk/'NOTICE'),('ndk/NOTICE.toolchain',ndk/'NOTICE.toolchain'),('ndk/llvm-NOTICE',ndk/'toolchains/llvm/prebuilt/windows-x86_64/NOTICE'),('ndk/sysroot-NOTICE',ndk/'toolchains/llvm/prebuilt/windows-x86_64/sysroot/NOTICE')]
  zip_files(out/'licenses.zip',notices)
  versions={name:command(*args) for name,args in {'python':['python3','--version'],'compiler':['g++','--version'],'aarch64_compiler':['aarch64-linux-gnu-g++','--version'],'qemu':['qemu-aarch64','--version']}.items()}
  write(out/'dependencies.json',dict(schema=1,versions=versions,toolchain_lock=read(ROOT/'android/toolchain.lock.json'),upstream=read(ROOT/'android/vendor/myvmp/UPSTREAM.json'),license='GPL-3.0-only; standalone Android component'))
  proof=reproduce_bundle(out,Path(temp)/'clean',creating=True);write(out/'clean-rebuild.json',proof)
  write(out/'metrics.json',measure(regression,android,identity))
  require(source_identity()==identity,'source/backend changed during bundle creation')
  m=manifest(out,[p.name for p in out.iterdir()]);write(out/'manifest.json',m)
  profiles={p:dict(software_admitted=True,release_eligible=False,experimental=p!='integer-leaf-v1',formal_profile_enabled=False) for p in PROFILES}
  write(out/'admission.json',dict(schema=1,stage='A14-A17-software',software_admission_pass=True,source_identity=identity['sha256'],backend_sha256=digest(cp.BACKEND),manifest_sha256=digest(out/'manifest.json'),profiles=profiles,release_eligible=False,formal_profile_enabled=False,pending=['real-arm64-4096','real-arm64-16384','real-business-apk-outside-current-project-scope'],unwind_scope='native-throw-through-vm; guest LSDA and signal/longjmp rejected',business_scope='project-test-apks'))
  verify_bundle(out);out.rename(output)
 return verify_bundle(output)

def measure(regression,android,identity):
 import statistics
 rows=[]
 directory=regression/'compatibility/modes/demo'
 for mode,file in [('baseline','original.so')]+[(x,x+'-0.so') for x in ('mutation','vm','ultra')]:
  samples=[]
  for _ in range(5):
   begin=time.perf_counter();execution=command('qemu-aarch64','-L','/usr/aarch64-linux-gnu',directory/'loader',directory/file);samples.append(round((time.perf_counter()-begin)*1000,3))
   require(execution==(directory/'baseline.txt').read_text().strip(),'measurement changed demo behavior')
  rows.append(dict(profile=mode,checks=8157,so_bytes=(directory/file).stat().st_size,sha256=digest(directory/file),samples_ms=samples,median_ms=statistics.median(samples)))
 # Full process timings include QEMU start, dlopen and the stated complete test.
 for label,directory,argv,checks in [
  ('fp-abi',regression/'fp-abi',['loader','protected-0.so'],1280),
  ('unwind',regression/'unwind',['loader','original.so','protected-0-1.so'],1024)]:
  if label=='unwind':
   f=read(directory/'protected-0-1.json')['functions'][0];tail=[str(f['payload_va']),str(f['payload_va']+f['runtime_bytes'])]
  else:tail=[]
  samples=[]
  for _ in range(3):
   begin=time.perf_counter();command('qemu-aarch64','-L','/usr/aarch64-linux-gnu',*[directory/x for x in argv],*tail);samples.append(round((time.perf_counter()-begin)*1000,3))
  rows.append(dict(profile=label,checks=checks,so_bytes=(directory/argv[-1]).stat().st_size,samples_ms=samples,median_ms=statistics.median(samples)))
 apk_sizes={mode:{p.name:dict(bytes=p.stat().st_size,sha256=digest(p)) for p in (android/mode).glob('*.apk')} for mode in ('mutation','vm','ultra','extended')}
 return dict(schema=1,source_identity=identity,measurement='QEMU full process + dlopen + complete workload; not per-function or hardware latency',runs=rows,apk_sizes=apk_sizes,hardware_measured=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--regression',type=Path);p.add_argument('--android',type=Path);p.add_argument('--output',type=Path);p.add_argument('--verify',type=Path);a=p.parse_args()
 if a.verify:print(json.dumps(verify_bundle(a.verify),indent=2));return
 if not all((a.regression,a.android,a.output)):p.error('--regression --android --output required')
 print(json.dumps(create_bundle(a.regression,a.android,a.output),indent=2))
if __name__=='__main__':main()
