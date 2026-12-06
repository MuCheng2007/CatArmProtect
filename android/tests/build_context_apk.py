#!/usr/bin/env python3
"""Project APK covering libc++ LSDA, VM catch/cleanup and signal/nonlocal reentry."""
import re
import build_extended_apk as base
import a18_guest_eh_integration as eh
import a19_nonlocal_integration as nl
from android.guest_eh import native_calls,target_name,EH_CALLS
import protect_call_lab as lab

def selection(data,config):
 config.update(unwind=True,guest_eh=True,**{'nonlocal':True})
 elf=lab.cp.Elf(data);signature=dict(arguments=['u64'],result='u64',may_unwind=True)
 for name in eh.NAMES:
  va,size=elf.symbol(name);calls=[]
  for offset,target in native_calls(elf,va,size):
   called=(target_name(elf,target) or '').removesuffix('.localalias')
   if called in EH_CALLS:continue
   if called not in ('eh_throw_helper','guest_recursion'):raise ValueError((name,called,offset))
   calls.append(dict(offset=offset,target=hex(target),signature=signature))
  config['functions'][name]=dict(signature=signature,calls=calls)
 config['functions'].update(nl.selection(data)['functions'])
 return config

VERIFY=r'''
static int verify_guest_eh(){
 using Fn=std::uint64_t(*)(std::uint64_t);
 Fn protected_functions[]={guest_catch,guest_cleanup,guest_all,guest_nested,guest_throw,guest_rethrow,guest_recursion};
 Fn reference_functions[]={reference_catch,reference_cleanup,reference_all,reference_nested,reference_throw,reference_rethrow,reference_recursion};
 struct Result{std::uint64_t value,order;unsigned kind;};
 auto invoke=[](Fn f,unsigned n){reset_order();std::uint64_t value=0;unsigned kind=0;try{value=f(n);}catch(const GuestError&e){value=e.n;kind=1;}catch(const GuestOther&e){value=e.n;kind=2;}return Result{value,get_order(),kind};};
 for(unsigned k=0;k<7;++k)for(unsigned n=0;n<24;++n){auto a=invoke(protected_functions[k],n),b=invoke(reference_functions[k],n);if(a.value!=b.value||a.order!=b.order||a.kind!=b.kind)return -101;}
 return 168;
}
'''

def main():
 guest=eh.SOURCE.split('#ifdef LOADER')[0]
 guest=re.sub(r'\bError\b','GuestError',guest);guest=re.sub(r'\bOther\b','GuestOther',guest);guest=re.sub(r'\bScope\b','GuestScope',guest);guest=re.sub(r'\bthrow_helper\b','eh_throw_helper',guest)
 reference='\n'.join(line.replace('guest_','reference_') for line in guest.splitlines() if line.startswith('extern "C"') and ' guest_' in line)
 nonlocal_source=nl.SOURCE.split('#ifdef LOADER')[0]
 # A native baseline also needs the context wrappers for the SDK jump calls.
 # Protected input keeps these direct wrapper calls; Linux tests separately
 # verify automatic rebinding of raw libc call sites.
 nonlocal_source=nonlocal_source.replace('#ifdef BASELINE','#if 1')
 original=base.SOURCE.replace('4194304,16,16384','4194304,32,16384').replace('if(catprotect_stack_unregister())return -9;return checks;',
  'TRACE("A20 basic passed");int extra=verify_guest_eh();if(extra!=168)return extra;TRACE("A20 guest EH passed");checks+=extra;int context_result=exercise();if(context_result)return -200-context_result;checks+=90;if(catprotect_stack_unregister())return -9;return checks;')
 base.SOURCE=guest+'\n'+reference+'\n'+VERIFY+'\n'+nonlocal_source+'\n'+original
 base.JAVA=base.JAVA.replace('checks==1025','checks==1283')
 base.JAVA=base.JAVA.replace('new Thread(new Runnable()','new Thread(null,new Runnable()').replace('}}).start()','}},"CatProtect Context",8L*1024*1024).start()')
 base.EXTRA_OBJECTS=[base.ROOT/'android/runtime/nonlocal.c',base.ROOT/'android/runtime/nonlocal.S']
 base.EXTRA_SOURCES=[base.ROOT/'android/runtime/guest_eh.cpp']
 base.EXTRA_FLAGS=['-O1','-fno-optimize-sibling-calls','-fno-vectorize','-fno-slp-vectorize']
 base.EXTRA_LIBS=['-llog']
 base.EXTRA_SELECTION=selection;base.EXPECTED_CHECKS=1283
 base.main()
if __name__=='__main__':main()
