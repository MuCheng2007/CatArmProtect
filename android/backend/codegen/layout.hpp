// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "a64.hpp"
#include "layout_constants.hpp"
#include <array>
namespace catprotect::a64 {
struct RuntimeDispatchPlan {
    unsigned banks=1,role=0;
    std::uint8_t stride=1;
    bool threaded=false;
    std::array<unsigned,8> scratch{10,11,12,13,14,15,16,17};
    void validate()const{
        check((banks==1||banks==4)&&role<4&&(stride&1),"invalid dispatch layout");
        auto copy=scratch;std::sort(copy.begin(),copy.end());for(unsigned n=0;n<8;++n)check(copy[n]==n+10,"invalid/aliased/reserved role register");
        for(unsigned n=0;n<8;++n)check(scratch[n]==kRoleMaps[role][n],"role id does not match tested cyclic layout");
    }
    unsigned reg(unsigned logical)const{validate();check(logical>=10&&logical<=17,"unknown interpreter scratch role");return scratch[logical-10];}
    std::uint8_t mask(std::size_t pc)const{return static_cast<std::uint8_t>((pc&(banks-1))*stride);}
    static RuntimeDispatchPlan from_key(std::uint32_t key){
        RuntimeDispatchPlan p;p.banks=kLayoutBanks;p.role=(key>>kLayoutRoleShift)&kLayoutRoleMask;p.stride=static_cast<std::uint8_t>(((key&kLayoutStrideMask)<<kLayoutStrideShift)|kLayoutStrideOr);p.threaded=key&1;
        p.scratch=kRoleMaps[p.role];
        p.validate();return p;
    }
};
} // namespace catprotect::a64
