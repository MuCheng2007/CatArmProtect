"""Reject false mode/pass claims and unsafe native relocation evidence."""
import copy,struct,unittest
from android import native_mutation as mutation
from android import catprotect_android as cp

class MutationAdmission(unittest.TestCase):
    source=struct.pack('<III',0xaa0103e0,0x91001c00,0xd65f03c0)
    def case(self,mode='mutation'):
        fixed=mode=='vm';code,rows,count,relocs=mutation.reference(self.source,0x1000,0x1000 if fixed else 0x2000,7,fixed)
        metadata=dict(protection_mode=mode,executed_passes=['arm64-native-mutation']+(['arm64-vm'] if fixed else []),mutation_live_policy='all-gpr-and-nzcv-live',mutation_rows=rows,mutation_rewrites=count,mutation_relocations=relocs,mutation_output_bytes=len(code),mutation_output_fnv64=mutation.fnv(code),mutation_fixed_pc=fixed,native_abi_preserved=True,thread_stack_guard=False,bytecode_revision=0)
        return code,metadata
    def test_native_and_vm_contracts(self):
        for mode in ('mutation','vm'):
            code,metadata=self.case(mode);mutation.validate(metadata,code,self.source,0x1000,0x2000,7)
    def test_changed_native_payload_is_refused(self):
        code,m=self.case();bad=bytearray(code);bad[0]^=1
        with self.assertRaises(ValueError):mutation.validate(m,bad,self.source,0x1000,0x2000,7)
    def test_wrong_pass_or_fingerprint_is_refused(self):
        code,m=self.case()
        for key,value in [('executed_passes',['arm64-vm']),('mutation_output_fnv64','0'),('mutation_rewrites',0),('native_abi_preserved',False),('mutation_fixed_pc',True)]:
            with self.subTest(key=key),self.assertRaises(ValueError):mutation.validate(dict(m,**{key:value}),code,self.source,0x1000,0x2000,7)
    def test_unrecorded_or_wrong_recipe_is_refused(self):
        code,m=self.case()
        for rows in ([],m['mutation_rows'][:-1],list(reversed(m['mutation_rows']))):
            with self.assertRaises(ValueError):mutation.validate(dict(m,mutation_rows=rows),code,self.source,0x1000,0x2000,7)
    def test_live_flags_sp_and_platform_are_unchanged(self):
        for word in (0xd10043ff,0x91000652,0xb1001c00,0xf1001c00,0xaa0003f2):
            data=struct.pack('<I',word);code,rows,count,_=mutation.reference(data,0x1000,0x1000,7,True);self.assertEqual(code,data);self.assertEqual(count,0)
    def test_erased_literals_and_out_of_range_fixups_are_refused(self):
        for word in (0x58000000,0x98000000):
            with self.assertRaises(ValueError):mutation.reference(struct.pack('<I',word),0x1000,0x2000,7)
        with self.assertRaises(ValueError):mutation.reference(struct.pack('<I',0x14000000),0,1<<40,7)
    def test_unknown_mode_is_refused_before_elf_publication(self):
        with self.assertRaises(cp.Rejected):cp.protect_bytes(b'',[],None,None,mode='fake')

    def test_vm_cannot_omit_or_disable_pre_mutation(self):
        code,metadata=self.case('vm')
        for key,value in [('executed_passes',['arm64-vm']),('mutation_fixed_pc',False),('mutation_rows',[]),('mutation_output_bytes',0)]:
            with self.subTest(key=key),self.assertRaises(ValueError):mutation.validate(dict(metadata,**{key:value}),code,self.source,0x1000,0x2000,7)
        missing=dict(metadata);del missing['protection_mode']
        with self.assertRaises(ValueError):mutation.validate(missing,code,self.source,0x1000,0x2000,7)
    def test_vm_pre_pass_without_eligible_recipes_is_recorded(self):
        original=struct.pack('<I',0xd65f03c0)
        code,rows,count,relocs=mutation.reference(original,0x1000,0x1000,7,True)
        _,metadata=self.case('vm');metadata.update(mutation_rows=rows,mutation_rewrites=count,mutation_relocations=relocs,mutation_output_bytes=len(code),mutation_output_fnv64=mutation.fnv(code))
        mutation.validate(metadata,b'VM payload is distinct from input',original,0x1000,0x2000,7)
        self.assertEqual(count,0);self.assertEqual(code,original)
    def test_removed_mode_is_rejected_at_both_python_entry_points(self):
        for mode in ('ultra','fake'):
            with self.subTest(mode=mode),self.assertRaises(cp.Rejected):cp.protect_bytes(b'',[],None,None,mode=mode)
            with self.subTest(mode=mode),self.assertRaises(cp.Rejected):cp.emit_payload(None,None,0,4,0,1,None,mode=mode)
