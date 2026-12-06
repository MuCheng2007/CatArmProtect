"""Input and delivery boundaries: opt-in profiles, ABI unwinding and private keys."""
import io,sys,tempfile,unittest,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT),str(ROOT/'android/tools')]
from product import selections
from release_bundle import safe_zip,zip_files
from android.abi_contract import AbiSignature

class ProductAdmissionTests(unittest.TestCase):
 def document(self,profile,config):return dict(schema=1,profile=profile,libraries={'lib/arm64-v8a/libtest.so':config})
 def test_profile_opt_in(self):
  with self.assertRaisesRegex(ValueError,'experimental'):selections(self.document('arm64-extended-lab-v1',{}),False)
  self.assertEqual(selections(self.document('arm64-extended-lab-v1',{}),True)[0],'arm64-extended-lab-v1')
 def test_no_implicit_extended_features(self):
  for feature in ('fp','atomic','hardened','unwind'):
   with self.assertRaisesRegex(ValueError,'advanced'):selections(self.document('integer-call-lab-v1',{feature:True}),True)
 def test_unknown_profile_and_paths(self):
  with self.assertRaisesRegex(ValueError,'unknown'):selections(self.document('generic-all',[]),True)
  for path in ('lib/x86/a.so','lib/arm64-v8a/../a.so','lib/arm64-v8a/a.dll'):
   d=self.document('integer-leaf-v1',[]);d['libraries']={path:[]}
   with self.assertRaises(ValueError):selections(d,False)
 def test_unwind_contract_is_explicit(self):
  sig=dict(arguments=['u64'],result='u64',may_unwind=True)
  with self.assertRaises(ValueError):AbiSignature.parse(sig)
  self.assertTrue(AbiSignature.parse(sig,allow_unwind=True).may_unwind)
  for invalid in (1,'yes',None):
   with self.assertRaises(ValueError):AbiSignature.parse(dict(sig,may_unwind=invalid),allow_unwind=True)
 def test_archive_paths_and_keys(self):
  with tempfile.TemporaryDirectory() as t:
   path=Path(t)/'test.zip'
   for name in ('../escape.py','C:/outside.py','a\\b.py','test-key.p12'):
    with zipfile.ZipFile(path,'w') as z:z.writestr(name,b'data')
    if '\\' in name:path.write_bytes(path.read_bytes().replace(b'a/b.py',b'a\\b.py'))
    with self.assertRaises(ValueError):safe_zip(path)
 def test_private_pem_cannot_be_renamed(self):
  with tempfile.TemporaryDirectory() as t:
   path=Path(t)/'renamed.txt';path.write_bytes(b'-----BEGIN '+b'PRIVATE KEY-----\nprivate')
   with self.assertRaisesRegex(ValueError,'private'):zip_files(Path(t)/'source.zip',[('renamed.txt',path)])
