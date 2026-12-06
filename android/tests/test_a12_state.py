"""Independent admission checks for the serialized integer state projection."""
import struct
import unittest
from android import catprotect_android as cp

class StateDescriptors(unittest.TestCase):
    def setUp(self):
        self.descriptor_at=576;controls=1480
        self.blob=bytearray(controls+7)
        struct.pack_into('<IIIIIQI',self.blob,16,2,1,0,1,0,0,2)
        struct.pack_into('<I',self.blob,48,2)
        for owner in range(2):
            at=self.descriptor_at+320*owner;self.blob[at:at+33]=bytes(range(33));self.blob[at+312:at+316]=bytes(range(4))
        struct.pack_into('<I',self.blob,controls,0x43460001);self.blob[controls+4]=1
        self.metadata=dict(runtime_bytes=16,field_codec='arx-field-v1',codec_spec_sha256=cp.sha((cp.ROOT/'android/backend/codec/spec.json').read_bytes()),bytecode_bytes=2,codec_bitmap_bytes=1,bytecode_offset=controls+5,codec_instruction_count=1)
    def test_valid_projection(self):cp.validate_codec_layout(self.metadata,self.blob)
    def test_bad_gpr_and_flag_permutations(self):
        for offset,value in ((0,1),(32,33),(312,4),(313,0),(316,16)):
            bad=bytearray(self.blob);bad[self.descriptor_at+offset]=value
            with self.subTest(offset=offset),self.assertRaises(cp.Rejected):cp.validate_codec_layout(self.metadata,bad)
    def test_nonzero_padding_is_refused(self):
        for offset in (33,39,317,319):
            bad=bytearray(self.blob);bad[self.descriptor_at+offset]=1
            with self.subTest(offset=offset),self.assertRaises(cp.Rejected):cp.validate_codec_layout(self.metadata,bad)
    def test_production_trace_pointer_is_refused(self):
        bad=bytearray(self.blob);struct.pack_into('<Q',bad,self.descriptor_at+640,0x1000)
        with self.assertRaises(cp.Rejected):cp.validate_codec_layout(self.metadata,bad)
