import copy
import struct
import unittest
from android import catprotect_android as cp


class DispatchValidationTests(unittest.TestCase):
    def setUp(self):
        self.blob=bytearray(1040+32)
        struct.pack_into('<I',self.blob,0,0xd65f03c0)
        struct.pack_into('<II',self.blob,8,0xd503201f,0x17fffffd)
        struct.pack_into('<i',self.blob,16+7*4,-8)
        self.metadata=dict(runtime_dispatch='relative-table-v1',runtime_bytes=1040,dispatch_table_offset=16,
            dispatch_gates_begin=8,dispatch_gates_end=16,runtime_handlers=[dict(physical=7,gate=8,body=0,branch_first=False)])

    def test_signed_backward_gate_is_valid(self):
        cp.validate_runtime_layout(self.metadata,self.blob)

    def test_middle_of_gate_and_outside_code_are_refused(self):
        for target in (12,16,-4,1040):
            blob=bytearray(self.blob);struct.pack_into('<i',blob,16+7*4,target-16)
            with self.subTest(target=target),self.assertRaises(cp.Rejected):cp.validate_runtime_layout(self.metadata,blob)

    def test_unassigned_slot_and_duplicate_gate_are_refused(self):
        blob=bytearray(self.blob);struct.pack_into('<i',blob,16+8*4,-8)
        with self.assertRaises(cp.Rejected):cp.validate_runtime_layout(self.metadata,blob)
        metadata=copy.deepcopy(self.metadata);metadata['runtime_handlers'].append(dict(physical=8,gate=8,body=0,branch_first=False))
        with self.assertRaises(cp.Rejected):cp.validate_runtime_layout(metadata,self.blob)

    def test_truncated_blob_and_bad_geometry_are_refused(self):
        with self.assertRaises(cp.Rejected):cp.validate_runtime_layout(self.metadata,self.blob[:-1])
        for key,value in [('runtime_bytes',-1),('dispatch_table_offset',True),('dispatch_gates_begin',9),('runtime_dispatch','unknown')]:
            metadata=dict(self.metadata,**{key:value})
            with self.subTest(key=key),self.assertRaises(cp.Rejected):cp.validate_runtime_layout(metadata,self.blob)

    def test_gate_must_branch_to_recorded_body(self):
        blob=bytearray(self.blob);struct.pack_into('<I',blob,12,0xd503201f)
        with self.assertRaises(cp.Rejected):cp.validate_runtime_layout(self.metadata,blob)


if __name__=='__main__':unittest.main()
