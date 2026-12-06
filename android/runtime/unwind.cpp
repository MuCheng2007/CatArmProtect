// SPDX-License-Identifier: GPL-3.0-only
// Explicit linked SDK for native exceptions crossing VM frames without guest LSDA.
#include <unwind.h>
#include <cstdint>
#include <cstdlib>
extern "C" {
extern const std::uint64_t catprotect_unwind_abi __attribute__((visibility("protected")))=UINT64_C(0x4350554e57000002);
void catprotect_context_abandon(void*) __attribute__((weak));
__attribute__((visibility("protected"))) void catprotect_unwind_abandon(void* pointer){
    auto frame=static_cast<unsigned char*>(pointer);
    if(catprotect_context_abandon)catprotect_context_abandon(pointer);
    auto slot=*reinterpret_cast<unsigned char**>(frame+784);
    if(slot){auto depth=reinterpret_cast<std::uint32_t*>(slot+4);if(!*depth)std::abort();--*depth;}
    auto p=reinterpret_cast<volatile unsigned char*>(frame+816);
    for(unsigned n=0;n<65536;++n)p[n]=0;
}
__attribute__((visibility("protected"))) _Unwind_Reason_Code catprotect_unwind_personality(
    int version,_Unwind_Action actions,std::uint64_t,_Unwind_Exception*,_Unwind_Context* context){
    if(version!=1)return _URC_FATAL_PHASE1_ERROR;
    struct Header{std::uint64_t magic;std::uint32_t count,reserved;};
    struct Row{std::uint32_t continuation,bytecode;std::uint64_t guest_pc;};
    auto metadata=reinterpret_cast<const Header*>(_Unwind_GetLanguageSpecificData(context));
    if(!metadata||metadata->magic!=UINT64_C(0x4350554e4c534431)||!metadata->count||metadata->count>4096||metadata->reserved)return _URC_FATAL_PHASE1_ERROR;
    auto next=_Unwind_GetGR(context,21)-_Unwind_GetGR(context,20);bool mapped=false;
    auto rows=reinterpret_cast<const Row*>(metadata+1);
    for(unsigned i=0;i<metadata->count;++i)if(next==rows[i].continuation){mapped=true;break;}
    if(!mapped)return _URC_FATAL_PHASE1_ERROR;
    if(actions&_UA_CLEANUP_PHASE){
        // At this context CFA is the callee's recovered native SP; x19 is the
        // gateway's stable VM frame base used by the FDE's next-frame CFA rule.
        auto frame=reinterpret_cast<unsigned char*>(_Unwind_GetGR(context,19));
        catprotect_unwind_abandon(frame);
    }
    return _URC_CONTINUE_UNWIND;
}
}
