import sys
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:sys.path.insert(0,str(ROOT))
from android.abi_contract import AbiSignature, NativeCallPlan


class AbiContractTests(unittest.TestCase):
    def test_argument_boundaries_and_stack_alignment(self):
        for count,stack,allocation in ((0,0,0),(1,0,0),(8,0,0),(9,8,16),(16,64,64)):
            plan=NativeCallPlan.create(AbiSignature.parse(dict(arguments=['u64']*count,result='u64')))
            self.assertEqual((plan.stack_bytes,plan.stack_allocation),(stack,allocation))
            self.assertEqual(len(plan.register_arguments),min(count,8))
            self.assertEqual(plan.stack_arguments,tuple((i,(i-8)*8) for i in range(8,count)))
            self.assertEqual(plan.native_sp(0x100000)%16,0)
            self.assertFalse(plan.report()['profile_enabled'])

    def test_result_and_sret_contract(self):
        pair=NativeCallPlan.create(AbiSignature.parse(dict(arguments=[],result='pair_u64')))
        self.assertEqual(pair.result_registers,('x0','x1'))
        sret=NativeCallPlan.create(AbiSignature.parse(dict(arguments=['pointer'],result='sret',sret_size=24)))
        self.assertEqual(sret.hidden_sret_register,'x8')
        self.assertEqual(sret.result_registers,())

    def test_unsupported_and_ambiguous_signatures(self):
        for signature in (dict(arguments=['f64'],result='u64'),dict(arguments=['u64']*17,result='u64'),
                          dict(arguments=[],result='sret'),dict(arguments=[],result='sret',sret_size=True),
                          dict(arguments=[],result='u64',variadic=True),
                          dict(arguments=[],result='u64',may_unwind=True),
                          dict(arguments=[],result='u64',guess_signature=True)):
            with self.subTest(signature=signature),self.assertRaises(ValueError):AbiSignature.parse(signature)

    def test_private_stack_avoids_nested_vm_overlap(self):
        # Entry subtracts 32*4096 + 4096 + 784 bytes. The historical call
        # gate switches back to guest SP, so re-entry shares the caller's VM frame.
        frame=32*4096+4096+784
        parent_top=0x100000
        parent_base=parent_top-frame
        child_base_legacy=parent_top-16-frame
        self.assertLess(child_base_legacy,parent_base)
        self.assertGreater(child_base_legacy+frame,parent_base)
        for count in (0,9,16):
            plan=NativeCallPlan.create(AbiSignature.parse(dict(arguments=['u64']*count,result='u64')))
            child_top=plan.native_sp(parent_base)
            self.assertLessEqual(child_top,parent_base)
            self.assertLess(child_top-frame,parent_base)


if __name__=='__main__':unittest.main()
