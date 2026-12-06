#!/usr/bin/env python3
"""Exercise rejection against a real, verified software delivery bundle."""
import argparse,json,shutil,tempfile,zipfile
from pathlib import Path
from a07_evidence import read,write,digest,manifest,require
from release_bundle import verify_bundle

def main():
 p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();require(not a.output.exists(),'negative proof already exists');verify_bundle(a.bundle);rows=[]
 with tempfile.TemporaryDirectory() as t:
  copy=Path(t)/'bundle';shutil.copytree(a.bundle,copy)
  def rejection(name):
   try:verify_bundle(copy)
   except (ValueError,KeyError,OSError) as e:rows.append(dict(case=name,rejected=True,reason=str(e)))
   else:raise AssertionError('tampered bundle accepted: '+name)
  def restore(name):shutil.copyfile(a.bundle/name,copy/name)
  backend=copy/'catprotect-arm64';b=bytearray(backend.read_bytes());b[-1]^=1;backend.write_bytes(b);rejection('backend-byte-tamper');restore('catprotect-arm64')
  (copy/'unregistered.txt').write_text('extra');rejection('unregistered-file');(copy/'unregistered.txt').unlink()
  doc=read(copy/'admission.json');doc['release_eligible']=True;write(copy/'admission.json',doc);rejection('software-to-release-elevation');restore('admission.json')
  doc=read(copy/'admission.json');doc['profiles']['arm64-extended-lab-v1']['release_eligible']=True;write(copy/'admission.json',doc);rejection('experimental-profile-elevation');restore('admission.json')
  with zipfile.ZipFile(copy/'source.zip','a') as z:z.writestr('android/test-key.p12',b'private')
  doc=read(copy/'manifest.json');doc['files']['source.zip']=digest(copy/'source.zip');write(copy/'manifest.json',doc);admission=read(copy/'admission.json');admission['manifest_sha256']=digest(copy/'manifest.json');write(copy/'admission.json',admission);rejection('private-key-with-recomputed-manifest')
  for name in ('source.zip','manifest.json','admission.json'):restore(name)
  verify_bundle(copy)
 write(a.output,dict(schema=1,pass_=True,bundle_manifest_sha256=digest(a.bundle/'manifest.json'),cases=rows));print('A17_BUNDLE_NEGATIVES_PASS cases='+str(len(rows)))
if __name__=='__main__':main()
