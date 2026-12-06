// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "a64.hpp"
#include <string>

namespace catprotect::a64 {
enum class EntryKind { Direct, Page, Absolute };
struct EntryPlan {
    EntryKind kind;
    std::vector<std::uint8_t> bytes;
    int scratch;
    bool position_independent;
    std::string name()const{
        switch(kind){case EntryKind::Direct:return "b26";case EntryKind::Page:return "adrp-add-br";case EntryKind::Absolute:return "literal-br-absolute";}
        throw std::invalid_argument("unknown entry kind");
    }
};
inline void append_instruction(std::vector<std::uint8_t>& b,Instruction i){
    for(unsigned shift=0;shift<32;shift+=8)b.push_back(static_cast<std::uint8_t>(i.word()>>shift));
}
inline EntryPlan direct_entry(std::uint64_t from,std::uint64_t to){
    EntryPlan p{EntryKind::Direct,{},-1,true};append_instruction(p.bytes,Instruction::branch(from,to));return p;
}
inline EntryPlan page_entry(std::uint64_t from,std::uint64_t to,unsigned scratch=16){
    check(from%4==0&&to%4==0,"entry address alignment");
    check(scratch==16||scratch==17,"entry scratch must be ABI IP0/IP1");
    auto r=Reg::x(scratch);std::vector<std::uint8_t> b;
    append_instruction(b,Instruction::adr(r,0,0,true));append_instruction(b,Instruction::add_imm(r,r,0));append_instruction(b,Instruction::br(r));
    return {EntryKind::Page,apply_fixups(b,from,{{FixupKind::Adrp21,0,to},{FixupKind::AddLo12,4,to}}),static_cast<int>(scratch),true};
}
inline EntryPlan absolute_entry(std::uint64_t to){
    check(to%4==0,"absolute entry target alignment");std::vector<std::uint8_t> b;
    append_instruction(b,Instruction::literal(Reg::x(16),0,8));append_instruction(b,Instruction::br(Reg::x(16)));b.resize(16);
    return {EntryKind::Absolute,apply_fixups(b,0,{{FixupKind::Abs64,8,to}}),16,false};
}
inline EntryPlan plan_entry(std::uint64_t from,std::uint64_t to,std::uint64_t available,bool pie){
    check(from%4==0&&to%4==0&&available%4==0,"entry span/address alignment");address(from,available);
    check(available>=4,"entry span is too small");
    try{return direct_entry(from,to);}catch(const std::invalid_argument&){}
    if(available>=12){try{return page_entry(from,to);}catch(const std::invalid_argument&){}}
    if(!pie&&available>=16)return absolute_entry(to);
    throw std::invalid_argument("entry cannot reach target within span/PIC policy");
}
inline std::vector<std::uint8_t> erase_tail(std::uint64_t span,std::size_t entry_size,std::uint32_t seed){
    check(span<=65536&&span%4==0&&entry_size%4==0&&entry_size<=span,"erasure span/alignment");
    std::vector<std::uint8_t> bytes;auto state=seed;
    for(auto offset=entry_size;offset<span;offset+=4){state=state*1664525u+1013904223u;append_instruction(bytes,Instruction::brk(state&65535));}
    return bytes;
}
} // namespace catprotect::a64
