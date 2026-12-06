// SPDX-License-Identifier: GPL-3.0-only
#define main a09_probe_main
#include "a09_dispatch_probe.cpp"
#undef main
#include <iostream>
using namespace catprotect::a64;
static unsigned count=0;
template<class F>static void rejects(F f){try{f();}catch(const std::invalid_argument&){++count;return;}throw std::runtime_error("invalid layout accepted");}
int main(){try{
    for(unsigned key=0;key<256;++key){auto p=RuntimeDispatchPlan::from_key(key);check(p.role==((key>>1)&3)&&p.threaded==bool(key&1),"layout selection");for(unsigned bank=0;bank<4;++bank)for(unsigned slot=0;slot<256;++slot){check(((slot^p.mask(bank))^p.mask(bank))==slot,"slot bijection");++count;}}
    for(unsigned reserved:{0u,9u,18u,19u,29u,30u,31u})rejects([&]{auto p=RuntimeDispatchPlan::from_key(0);p.scratch[0]=reserved;p.validate();});
    rejects([]{auto p=RuntimeDispatchPlan::from_key(0);p.scratch[0]=11;p.validate();});
    rejects([]{auto p=RuntimeDispatchPlan::from_key(0);p.role=1;p.validate();});
    rejects([]{auto p=RuntimeDispatchPlan::from_key(0);p.stride=2;p.validate();});
    rejects([]{auto p=RuntimeDispatchPlan::from_key(0);p.banks=2;p.validate();});
    for(auto delta:{-INT64_C(2147483648),INT64_C(2147483647)}){auto b=apply_fixups(std::vector<std::uint8_t>(8),UINT64_C(0x100000000),{{FixupKind::RelativeSite32,4,addend(UINT64_C(0x100000004),delta)}});check(sign_extend(dispatch_word(b,4),32)==delta,"relative-site limit");++count;}
    for(auto delta:{-INT64_C(2147483649),INT64_C(2147483648)})rejects([&]{apply_fixups(std::vector<std::uint8_t>(8),UINT64_C(0x100000000),{{FixupKind::RelativeSite32,4,addend(UINT64_C(0x100000004),delta)}});});
    for(unsigned role=0;role<4;++role){auto p=RuntimeDispatchPlan::from_key(role*2);auto a=Reg::x(p.reg(16)),t=Reg::x(p.reg(17));auto i=Instruction::ldrsw(t,a);check(i.word()==(0xb9800000u|(a.index<<5)|t.index),"ldrsw operands");++count;}
    for(unsigned key=1;key<8;key+=2){auto t=fixture();t.dispatch=16;auto e=emit_dispatch(t,{{1,5,20,"used"}},0,7,RuntimeDispatchPlan::from_key(key));check(!e.tails.empty(),"missing typed tail");++count;
        rejects([&]{auto bad=e;bad.code[bad.tails[0].literal]^=4;validate_dispatch(bad);});
        rejects([&]{auto bad=e;bad.code[bad.tails[0].code+4]^=1;validate_dispatch(bad);});
    }
    std::cout<<"A11_LAYOUT_SELFTEST_PASS checks="<<count<<'\n';return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
