import copy
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
from android import catprotect_android as cp
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import generate_field_codec as gen


class CodecLayoutTests(unittest.TestCase):
    def setUp(self):
        self.blob=bytearray(315)
        struct.pack_into('<IIIIIQI',self.blob,16,2,1,0,1,0,0,0)
        struct.pack_into('<I',self.blob,48,2)
        struct.pack_into('<I',self.blob,308,0x43460001);self.blob[312]=1
        self.metadata=dict(runtime_bytes=16,field_codec='arx-field-v1',codec_spec_sha256=cp.sha(gen.SPEC.read_bytes()),bytecode_bytes=2,codec_bitmap_bytes=1,bytecode_offset=313,codec_instruction_count=1)

    def test_valid_layout(self):cp.validate_codec_layout(self.metadata,self.blob)

    def test_stale_or_unknown_spec_is_refused(self):
        for key,value in [('codec_spec_sha256','0'*64),('field_codec','unknown')]:
            with self.subTest(key=key),self.assertRaises(cp.Rejected):cp.validate_codec_layout(dict(self.metadata,**{key:value}),self.blob)

    def test_bad_bitmap_and_truncation_are_refused(self):
        for value in (0,2,129):
            blob=bytearray(self.blob);blob[312]=value
            with self.subTest(value=value),self.assertRaises(cp.Rejected):cp.validate_codec_layout(self.metadata,blob)
        with self.assertRaises(cp.Rejected):cp.validate_codec_layout(self.metadata,self.blob[:-1])

    def test_bad_block_or_version_is_refused(self):
        for at,value in [(48,0),(48,3),(308,0x43460002)]:
            blob=bytearray(self.blob);struct.pack_into('<I',blob,at,value)
            with self.subTest(at=at,value=value),self.assertRaises(cp.Rejected):cp.validate_codec_layout(self.metadata,blob)

    def test_wrong_field_ranges_are_refused(self):
        for key,value in [('bytecode_offset',314),('codec_bitmap_bytes',2),('bytecode_bytes',1),('codec_instruction_count',2)]:
            with self.subTest(key=key),self.assertRaises(cp.Rejected):cp.validate_codec_layout(dict(self.metadata,**{key:value}),self.blob)


class CodecSpecificationTests(unittest.TestCase):
    def invalid(self,key,value):
        source=json.loads(gen.SPEC.read_text());source[key]=value
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'spec.json';path.write_text(json.dumps(source))
            with patch.object(gen,'SPEC',path),self.assertRaises(ValueError):gen.generated()

    def test_unknown_or_duplicate_step_is_refused(self):
        self.invalid('steps',['xor_key','unknown','rotate_key']);self.invalid('steps',['xor_key']*3)

    def test_invalid_width_or_rotation_is_refused(self):
        self.invalid('widths',[8,24,64]);self.invalid('bias_rotation',64);self.invalid('block_shift_a',32)

    def test_unknown_version_is_refused(self):self.invalid('version',2)


if __name__=='__main__':unittest.main()
