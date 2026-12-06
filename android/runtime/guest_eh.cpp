// SPDX-License-Identifier: GPL-3.0-only
#include <unwind.h>
#include <cstdint>
extern "C" {
extern const std::uint64_t catprotect_guest_eh_abi __attribute__((visibility("protected")))=UINT64_C(0x4350474548000002);
void catprotect_unwind_abandon(void*);
struct GuestEhHeader{
    std::uint64_t magic;
    std::uint32_t count,flags;
    std::int64_t personality_delta;
    std::uint64_t original_region;
    std::int64_t rows_delta;
    std::uint64_t reserved[3];
};
static_assert(sizeof(GuestEhHeader)==64);
struct GuestEhRow{std::uint32_t continuation,bytecode;std::uint64_t guest_pc;};
using Personality=_Unwind_Reason_Code(*)(int,_Unwind_Action,std::uint64_t,_Unwind_Exception*,_Unwind_Context*);
__attribute__((visibility("protected"))) _Unwind_Reason_Code catprotect_guest_personality(
    int version,_Unwind_Action actions,std::uint64_t kind,_Unwind_Exception* exception,_Unwind_Context* context){
    if(version!=1)return _URC_FATAL_PHASE1_ERROR;
    auto lsda=static_cast<const unsigned char*>(_Unwind_GetLanguageSpecificData(context));
    if(!lsda)return _URC_FATAL_PHASE1_ERROR;
    auto h=reinterpret_cast<const GuestEhHeader*>(lsda-sizeof(GuestEhHeader));
    if(h->magic!=UINT64_C(0x4350475545483031)||!h->count||h->count>4096||h->flags>1)return _URC_FATAL_PHASE1_ERROR;
    auto next=_Unwind_GetGR(context,21)-_Unwind_GetGR(context,20);
    auto rows=reinterpret_cast<const GuestEhRow*>(reinterpret_cast<const unsigned char*>(h)+h->rows_delta);
    const GuestEhRow* row=nullptr;unsigned call_index=0;
    for(unsigned n=0;n<h->count;++n)if(rows[n].continuation==next){row=rows+n;call_index=n;break;}
    if(!row||row->guest_pc<h->original_region)return _URC_FATAL_PHASE1_ERROR;
    auto target=reinterpret_cast<std::uintptr_t>(h)+h->personality_delta;
    if(h->flags&1)target=*reinterpret_cast<const std::uintptr_t*>(target);
    if(!target)return _URC_FATAL_PHASE1_ERROR;
    const auto original_ip=_Unwind_GetIP(context);
    // LLVM refreshes procedure info when IP changes. Keep the synthetic call
    // coordinate inside this same FDE, rather than using an original ELF offset
    // that can leave its coverage and trigger a fallback EH scan.
    _Unwind_SetIP(context,_Unwind_GetRegionStart(context)+call_index*4+1);
    const auto result=reinterpret_cast<Personality>(target)(version,actions,kind,exception,context);
    if(result!=_URC_INSTALL_CONTEXT)_Unwind_SetIP(context,original_ip);
    if(result==_URC_CONTINUE_UNWIND && (actions&_UA_CLEANUP_PHASE))
        catprotect_unwind_abandon(reinterpret_cast<void*>(_Unwind_GetGR(context,19)));
    return result;
}
}
