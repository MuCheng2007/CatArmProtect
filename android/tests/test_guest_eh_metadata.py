import struct,unittest
from types import SimpleNamespace
from unittest.mock import patch
from android.guest_eh import Reader,parse_lsda,landing_for,relocate_lsda

def image(data):
 return SimpleNamespace(data=data,loads=[(1,4,0,0x1000,0,len(data),len(data),8)],metadata=SimpleNamespace(relocations=[]))

class GuestEhMetadataTests(unittest.TestCase):
 def test_truncated_pointer(self):
  with self.assertRaisesRegex(ValueError,'truncated'):Reader(image(b'\0'),0x1000).encoded(0)
 def test_oversized_leb(self):
  with self.assertRaisesRegex(ValueError,'oversized'):Reader(image(b'\x80'*10),0x1000).leb()
 def test_signed_leb(self):self.assertEqual(Reader(image(b'\x7f'),0x1000).leb(True),-1)
 def test_pcrel_null_does_not_rebase(self):self.assertEqual(Reader(image(bytes(4)),0x1000).encoded(0x1b),(0,False))
 def test_overlapping_call_sites(self):
  with self.assertRaisesRegex(ValueError,'overlapping'):landing_for(dict(region=0,sites=[dict(start=0,size=4,landing=8)]*2),1)
 def test_cyclic_action_rejected(self):
  # Omitted LPStart/type table, one call site, action filter=0 and self-link=-1.
  data=b'\xff\xff\x01\x04\x00\x04\x08\x01\x00\x7f'
  with self.assertRaisesRegex(ValueError,'cyclic'):
   parse_lsda(image(data),dict(lsda=0x1000,start=0x2000,personality=(0,False)))
 def test_callsite_overflow(self):
  with self.assertRaisesRegex(ValueError,'overflow'):parse_lsda(image(b'\xff\xff\x01\x7f'),dict(lsda=0x1000,start=0x2000))
 def test_explicit_lpstart_relocation_and_zero_type(self):
  info=dict(sites=[dict(start=4,size=4,landing=0x3000,action=1)],actions=b'\x01\x00',type_refs=[0],tt_encoding=0x9b,specs=b'')
  data=relocate_lsda(info,0x4000,0x5000,{0x3000:0x5010})
  self.assertEqual(data[0],0x1b);self.assertEqual(struct.unpack_from('<i',data,1)[0]+0x4001,0x5000)
  self.assertEqual(data[-4:],bytes(4))
 def test_indexed_call_coordinates_stay_in_fde(self):
  from android.unwind import frame
  info=dict(region=0x2000,sites=[dict(start=600,size=8,landing=0x3000,action=1)],actions=b'\0\0',type_refs=[],tt_encoding=255,specs=b'',personality=(0x9000,False))
  mappings=[dict(continuation_pc=n+1,bytecode_pc=n*7,guest_call_pc=0x2000+600+n*4) for n in range(4)]
  data,fde=frame(0x4000,0x8000,0x9000,mappings,guest=info,stub_base=0xa000,stubs={0x3000:0xa010})
  at=fde-0x4000;length=struct.unpack_from('<I',data,at)[0];self.assertEqual(struct.unpack_from('<I',data,at+12)[0],20)
  self.assertEqual(data[at+length+4:at+length+12],bytes(8))
  lsda=fde+17+struct.unpack_from('<i',data,at+17)[0];offset=lsda-0x4000
  with patch('android.guest_eh.personality_name',return_value='__gxx_personality_v0'):
   parsed=parse_lsda(SimpleNamespace(data=data,loads=[(1,4,0,0x4000,0,len(data),len(data),8)],metadata=SimpleNamespace(relocations=[])),dict(lsda=lsda,start=0x8000,personality=(0x9000,False)))
  self.assertEqual([r['start'] for r in parsed['sites']],[0,4,8,12]);self.assertEqual([r['landing'] for r in parsed['sites']],[0xa010,0xa010,0,0])
if __name__=='__main__':unittest.main()
