"""Machine-word AAPCS64 contracts emitted only by the explicit experimental tool.

Reference: https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst
SPDX-License-Identifier: GPL-3.0-only
"""
from dataclasses import dataclass, asdict
import re

FP_ABI="aapcs64-fp-simd-v2"
WORD_ABI="aapcs64-android-machine-word-v1"
def fp_type(value):
    if value in ("f32","f64","v128"):return (value,1,{"f32":4,"f64":8,"v128":16}[value])
    if not isinstance(value,str):return None
    match=re.fullmatch(r"(hfa_f32|hfa_f64|hva_v128)_([1-4])",value)
    if match:return (match[1],int(match[2]),4 if match[1]=="hfa_f32" else 8 if match[1]=="hfa_f64" else 16)
    return None


@dataclass(frozen=True)
class AbiSignature:
    arguments: tuple[str, ...]
    result: str
    sret_size: int = 0
    abi: str = WORD_ABI
    may_unwind: bool = False

    @classmethod
    def parse(cls, value, *, allow_unwind=False):
        if not isinstance(value,dict) or set(value)-{'arguments','result','sret_size','variadic','may_unwind','abi'}:
            raise ValueError('unknown or invalid ABI signature fields')
        may_unwind=value.get('may_unwind',False)
        if type(may_unwind) is not bool or value.get('variadic',False) is not False or (may_unwind and not allow_unwind):
            raise ValueError('variadic calls and cross-VM unwinding are not supported')
        abi=value.get('abi',WORD_ABI)
        if abi not in (WORD_ABI,FP_ABI):raise ValueError('unknown calling convention')
        args=value.get('arguments')
        if not isinstance(args,list) or len(args)>16 or any(t not in ('u64','i64','pointer') and not (abi==FP_ABI and fp_type(t)) for t in args):
            raise ValueError('declare 0..16 machine-word integer/pointer arguments')
        result=value.get('result')
        if result not in ('void','u64','i64','pointer','pair_u64','sret') and not (abi==FP_ABI and fp_type(result)):
            raise ValueError('unsupported result ABI')
        size=value.get('sret_size',0)
        if type(size) is not int or (result=='sret' and not 1<=size<=65536) or (result!='sret' and size):
            raise ValueError('sret requires an explicit bounded result size')
        return cls(tuple(args),result,size,abi,may_unwind)


@dataclass(frozen=True)
class NativeCallPlan:
    signature: AbiSignature
    register_arguments: tuple[tuple[int,str], ...]
    stack_arguments: tuple[tuple[int,int], ...]
    stack_bytes: int
    stack_allocation: int
    result_registers: tuple[str, ...]
    hidden_sret_register: str | None
    stack_origin: str = 'below_runtime_frame'
    implementation_status: str = 'experimental_emitted'
    native_stack_reservation: int = 64

    @classmethod
    def create(cls, signature):
        if signature.abi==FP_ABI:
            ng=nv=stack=0;registers=[];stack_args=[]
            for index,kind in enumerate(signature.arguments):
                fp=fp_type(kind)
                if fp:
                    _,count,size=fp
                    if nv+count<=8:
                        registers.extend((index,f'v{r}') for r in range(nv,nv+count));nv+=count;continue
                    nv=8;alignment=16 if size==16 else 8;stack=(stack+alignment-1)&-alignment
                    stack_args.append((index,stack));stack+=(count*size+7)&-8
                elif ng<8:registers.append((index,f'x{ng}'));ng+=1
                else:stack=(stack+7)&-8;stack_args.append((index,stack));stack+=8
            if stack>64:raise ValueError('FP/native stack arguments exceed the 64-byte gateway')
            fp_result=fp_type(signature.result)
            results=tuple(f'v{i}' for i in range(fp_result[1])) if fp_result else (() if signature.result in ('void','sret') else ('x0','x1') if signature.result=='pair_u64' else ('x0',))
            return cls(signature,tuple(registers),tuple(stack_args),stack,(stack+15)&-16,results,'x8' if signature.result=='sret' else None)
        count=len(signature.arguments)
        stack_bytes=max(count-8,0)*8
        result_registers=() if signature.result in ('void','sret') else (
            ('x0','x1') if signature.result=='pair_u64' else ('x0',))
        return cls(signature,tuple((i,f'x{i}') for i in range(min(count,8))),
                   tuple((i,(i-8)*8) for i in range(8,count)),stack_bytes,
                   (stack_bytes+15)&-16,result_registers,
                   'x8' if signature.result=='sret' else None)

    def report(self):
        result=asdict(self)
        result.update(schema=1,abi=self.signature.abi,
                      platform_register='x18',profile_enabled=False,target_verified=False)
        return result

    def native_sp(self, runtime_frame_base):
        if runtime_frame_base%16:
            raise ValueError('runtime frame must be 16-byte aligned')
        return runtime_frame_base-self.native_stack_reservation
