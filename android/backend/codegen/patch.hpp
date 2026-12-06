// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "a64.hpp"
#include <array>

namespace catprotect::a64 {
// One immutable template, one transactional patch publication.
class TemplatePatchPlan {
    std::vector<std::uint8_t> input_;
    std::vector<RelocationFixup> fixes_;
public:
    explicit TemplatePatchPlan(const std::vector<std::uint8_t>& input):input_(input){}
    std::uint64_t read(std::size_t offset,unsigned size)const{
        check((size==4||size==8)&&offset<=input_.size()&&size<=input_.size()-offset,"template read range");
        std::uint64_t result=0;for(unsigned n=0;n<size;++n)result|=std::uint64_t(input_[offset+n])<<(n*8);return result;
    }
    template<std::size_t N> void comparisons(std::uint32_t signature,const std::array<std::uint8_t,N>& values,std::size_t begin,std::size_t end){
        check(begin%4==0&&end%4==0&&begin<=end&&end<=input_.size(),"comparison region range/alignment");
        std::size_t count=0;std::vector<RelocationFixup> pending;
        for(auto offset=begin;offset<end;offset+=4){
            if((read(offset,4)&0xffc003ffu)!=signature)continue;
            check(count<N,"extra dispatcher comparison");pending.push_back({FixupKind::CmpImm12,offset,values[count++]});
        }
        check(count==N,"missing dispatcher comparison");
        fixes_.insert(fixes_.end(),pending.begin(),pending.end());
    }
    void literal64(std::size_t offset,std::uint64_t expected,std::uint64_t value){
        check(read(offset,8)==expected,"literal template mismatch");fixes_.push_back({FixupKind::Abs64,offset,value});
    }
    std::vector<std::uint8_t> finish(std::uint64_t base=0)const{return apply_fixups(input_,base,fixes_);}
};
} // namespace catprotect::a64
