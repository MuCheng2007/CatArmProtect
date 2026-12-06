#!/usr/bin/env python3
"""Unified selected-function Android product CLI and explicit experimental profiles."""
import argparse,json,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from android import catprotect_android as cp
import protect_call_lab as lab

PROFILES={
 'integer-leaf-v1':dict(experimental=False,software_scope='selected integer leaf functions; mutation/vm/ultra'),
 'integer-call-lab-v1':dict(experimental=True,software_scope='explicit machine-word ABI and declared native/JNI calls'),
 'arm64-extended-lab-v1':dict(experimental=True,software_scope='explicit FP/HFA/HVA, fixed128 SIMD, atomics, PAC/BTI, guest C++ catch/cleanup and linked-SDK signal/nonlocal contexts'),
}

def selections(document,experimental):
 if not isinstance(document,dict) or set(document)!={'schema','profile','libraries'} or document['schema']!=1:raise ValueError('product selection needs schema/profile/libraries')
 profile=document['profile']
 if profile not in PROFILES:raise ValueError('unknown protection profile')
 if PROFILES[profile]['experimental'] and not experimental:raise ValueError('experimental profile requires --experimental')
 libraries=document['libraries']
 if not isinstance(libraries,dict) or not libraries:raise ValueError('empty native library selection')
 for name,config in libraries.items():
  if not name.startswith('lib/arm64-v8a/') or not name.endswith('.so') or '..' in name.split('/') or '\\' in name:raise ValueError('select arm64-v8a APK libraries only')
  if profile=='integer-leaf-v1':
   if not isinstance(config,list):raise ValueError('leaf library selection must be a function list')
  else:
   if not isinstance(config,dict):raise ValueError('call library selection must be an ABI config object')
   if profile=='integer-call-lab-v1' and any(config.get(x) for x in ('fp','atomic','hardened','unwind','guest_eh','nonlocal')):raise ValueError('advanced features require arm64-extended-lab-v1')
 return profile,libraries

def main(argv=None):
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--backend',type=Path,default=cp.BACKEND);s=p.add_subparsers(dest='command',required=True)
 profiles=s.add_parser('profiles');profiles.add_argument('--bundle',type=Path)
 verify=s.add_parser('verify');verify.add_argument('bundle',type=Path)
 reproduce=s.add_parser('reproduce');reproduce.add_argument('bundle',type=Path);reproduce.add_argument('--output',type=Path,required=True)
 for command in ('so','apk'):
  q=s.add_parser(command);q.add_argument('input',type=Path);q.add_argument('output',type=Path);q.add_argument('--selection',type=Path,required=True);q.add_argument('--experimental',action='store_true');q.add_argument('--a12',action='store_true');q.add_argument('--mode',choices=['mutation','vm','ultra'],default='vm');q.add_argument('--stack-provider',type=Path);q.add_argument('--platform',choices=['android','linux']);q.add_argument('--auto-pthread',action='store_true');q.add_argument('--auto-tls',action='store_true');q.add_argument('--auto-cpp-tls',action='store_true')
  if command=='apk':
   q.add_argument('--build-tools',type=Path,required=True);q.add_argument('--java',type=Path,required=True);q.add_argument('--keystore',type=Path,required=True);q.add_argument('--alias',required=True);q.add_argument('--password-env',required=True)
 a=p.parse_args(argv)
 if a.command in ('profiles','verify','reproduce'):
  from release_bundle import verify_bundle,reproduce_bundle
  if a.command=='verify':print(json.dumps(verify_bundle(a.bundle),indent=2));return 0
  if a.command=='reproduce':print(json.dumps(reproduce_bundle(a.bundle,a.output),indent=2));return 0
  proof=verify_bundle(a.bundle) if a.bundle else None
  from a06_regression import source_identity
  current=bool(proof and proof['source_identity']==source_identity()['sha256'])
  print(json.dumps(dict(schema=1,current_source_matches=current,profiles={name:dict(**value,software_admitted=bool(current and proof['software_admission_pass']),release_eligible=False,formal_profile_enabled=False) for name,value in PROFILES.items()},proof=proof),indent=2));return 0
 if a.input.resolve()==a.output.resolve():raise ValueError('input must remain unchanged')
 profile,libraries=selections(json.loads(a.selection.read_text()),a.experimental)
 if a.stack_provider and not a.platform:raise ValueError('--stack-provider requires --platform')
 if (a.auto_pthread or a.auto_tls or a.auto_cpp_tls) and not a.stack_provider:raise ValueError('automatic registration requires --stack-provider')
 provider=a.stack_provider.read_bytes() if a.stack_provider else None
 def protect(data,config,backend,work):
  if profile=='integer-leaf-v1':return cp.protect_bytes(data,config,backend,work,a12=a.a12,mode=a.mode)
  return lab.protect(data,config,backend,work,stack_provider=provider,platform=a.platform,auto_pthread=a.auto_pthread,auto_tls=a.auto_tls,auto_cpp_tls=a.auto_cpp_tls,a12=a.a12,mode=a.mode)
 a.output.parent.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(dir=a.output.parent) as tmp:
  work=Path(tmp).resolve()
  if a.command=='so':
   if len(libraries)!=1:raise ValueError('SO command selects exactly one library')
   data,report=protect(a.input.read_bytes(),next(iter(libraries.values())),a.backend,work)
  else:data,report=cp.protect_apk(a.input,libraries,a.backend,work,a.build_tools,a.java,a.keystore,a.alias,a.password_env,a12=a.a12,mode=a.mode,library_protector=protect)
  report.update(product_profile=profile,experimental=PROFILES[profile]['experimental'],release_eligible=False,formal_profile_enabled=False)
  cp.publish_pair(a.output,data,report)
 print(json.dumps(dict(output=str(a.output),sha256=cp.sha(data),profile=profile,execution='not_verified')));return 0
if __name__=='__main__':raise SystemExit(main())
