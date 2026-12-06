import unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from release_audit import decision
class ReleaseAuditTests(unittest.TestCase):
 def test_stale_source_cannot_release(self):
  r=decision(dict(source_identity='old',software_admission_pass=True),dict(sha256='new'),'integer-leaf-v1');self.assertFalse(r['release_eligible']);self.assertIn('source-or-backend-changed-since-archive',r['reasons'])
 def test_missing_devices_and_business_are_independent(self):
  r=decision(dict(source_identity='same',software_admission_pass=True),dict(sha256='same'),'integer-leaf-v1');self.assertEqual(len(r['reasons']),3)
 def test_unknown_and_lab_profiles_are_closed(self):
  for profile in ('fp-v1','neon-v1','atomic-v1','unwind-v1','integer-call-lab-v1'):
   self.assertFalse(decision(dict(source_identity='x',software_admission_pass=True),dict(sha256='x'),profile)['release_eligible'])
 def test_unbound_device_json_is_not_evidence(self):
  records=[dict(real_arm64=True,pass_=True,page_size=page) for page in (4096,16384)]
  r=decision(dict(source_identity='x',software_admission_pass=True),dict(sha256='x'),'integer-leaf-v1',records,dict(pass_=True));self.assertEqual(len(r['reasons']),3)
