"""The role emitter must preserve explicit ABI scopes and reject unsafe maps."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from runtime_roles import emit,ROLE_LAYOUTS
SOURCE='''stp x10,x11,[sp]
myvmp_roles_begin:
add x10,x11,x18 // x10 remains in comment
myvmp_abi_capture_begin:
stp x10,x11,[sp]
myvmp_abi_capture_end:
add w10,w11,w17
'''
class Roles(unittest.TestCase):
    def test_operand_scopes(self):
        text,count=emit(SOURCE,ROLE_LAYOUTS[1]);self.assertEqual(count,5)
        self.assertIn('add x12,x13,x18 // x10 remains in comment',text)
        self.assertEqual(text.count('stp x10,x11,[sp]'),2)
        self.assertIn('add w12,w13,w11',text)
    def test_reserved_and_alias_maps(self):
        for register in (0,9,11,18,19,29,30,31):
            with self.assertRaises(ValueError):emit(SOURCE,[register,*range(11,18)])
    def test_required_scopes(self):
        for marker in ('myvmp_roles_begin:','myvmp_abi_capture_begin:','myvmp_abi_capture_end:'):
            with self.assertRaises(ValueError):emit(SOURCE.replace(marker,''),ROLE_LAYOUTS[0])
    def test_opaque_instructions(self):
        with self.assertRaises(ValueError):emit(SOURCE+' .inst 0xd503201f\n',ROLE_LAYOUTS[0])
