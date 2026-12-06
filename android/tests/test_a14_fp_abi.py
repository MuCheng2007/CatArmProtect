"""AAPCS64 FP/SIMD validation including independent GP/FP exhaustion."""
import unittest
from android.abi_contract import AbiSignature,NativeCallPlan,FP_ABI
class FpAbiTests(unittest.TestCase):
 def plan(self,args,result='f64'):return NativeCallPlan.create(AbiSignature.parse(dict(abi=FP_ABI,arguments=args,result=result)))
 def test_independent_banks(self):
  p=self.plan(['u64','f64','f32','pointer','v128']);self.assertEqual(p.register_arguments,((0,'x0'),(1,'v0'),(2,'v1'),(3,'x1'),(4,'v2')))
 def test_ninth_scalar_and_vector(self):
  self.assertEqual(self.plan(['f64']*9).stack_bytes,8);self.assertEqual(self.plan(['v128']*9).stack_bytes,16)
 def test_aggregate_does_not_split(self):
  p=self.plan(['f64']*7+['hfa_f64_2','f64']);self.assertEqual(p.stack_arguments,((7,0),(8,16)));self.assertEqual(p.stack_bytes,24)
 def test_vector_stack_alignment_and_return(self):
  p=self.plan(['f64']*9+['hva_v128_2'],'hva_v128_4');self.assertEqual(p.stack_arguments,((8,0),(9,16)));self.assertEqual(p.stack_bytes,48);self.assertEqual(p.result_registers,('v0','v1','v2','v3'))
 def test_no_oversize_or_scalable_or_variadic(self):
  for kind in ('sve','hfa_f64_5','hva_v128_0','f128'):
   with self.assertRaises(ValueError):self.plan([kind])
  with self.assertRaises(ValueError):self.plan(['v128']*13)
