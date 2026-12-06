// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "dispatch.hpp"
namespace catprotect::a64 {
struct MutationRow {std::size_t source,output;std::uint32_t word;std::string kind;unsigned words;};
struct NativeMutation {std::vector<std::uint8_t> code;std::vector<MutationRow> rows;unsigned rewritten=0,relocated=0;bool fixed=false;};
inline NativeMutation mutate_native(const std::vector<std::uint8_t>& input,std::uint64_t source,std::uint64_t destination,std::uint32_t seed,bool fixed=false){
    check(!input.empty()&&input.size()%4==0&&input.size()<=65536&&source%4==0&&destination%4==0,"native mutation input geometry");
    check(!fixed||source==destination,"PC-preserving mutation cannot relocate");address(source,input.size());address(destination,input.size()*3+4);
    NativeMutation result;result.fixed=fixed;
    std::vector<RelocationFixup> fixes;struct Branch {std::size_t at;FixupKind kind;std::uint64_t target;};std::vector<Branch> branches;
    std::map<std::uint64_t,std::size_t> mapping;
    auto put=[&](std::uint32_t w){for(unsigned n=0;n<4;++n)result.code.push_back(w>>(n*8));};
    for(std::size_t offset=0;offset<input.size();offset+=4){auto w=dispatch_word(input,offset);auto at=result.code.size(),pc=address(source,offset);mapping[pc]=at;
        auto rd=w&31,rn=(w>>5)&31,rm=(w>>16)&31;bool wide=w>>31;auto width=wide?Width::X64:Width::W32;std::string kind="copy";
        if((w&0x7fe0ffe0u)==0x2a0003e0u&&rd<29&&rd!=18&&rm<29&&rm!=18){kind="move-add";put(Instruction::add_imm(Reg::x(rd,width),Reg::x(rm,width),0).word());}
        else if((w&0x7f800000u)==0x52800000u&&((w>>21)&3)==0&&rd<29&&rd!=18){
            auto imm=(w>>5)&65535;unsigned bits=0;while(bits<16&&(imm&(1u<<bits)))++bits;
            if(bits&&imm==((1u<<bits)-1)){kind="movz-orr";put((wide?0xb24003e0u:0x320003e0u)|((bits-1)<<10)|rd);}else put(w);
        }
        else if((w&0x7fe0fc00u)==0x0b000000u&&rd<29&&rd!=18&&rn<29&&rn!=18&&rm<29&&rm!=18){kind="add-extended";put(w|0x00200000u|((wide?3u:2u)<<13));}
        else if(!fixed&&(w&0x3fc00000u)==0x11000000u&&rd<29&&rd!=18&&rn<29&&rn!=18&&((w>>10)&4095)>=2){
            auto imm=(w>>10)&4095,first=1u+(seed^static_cast<unsigned>(offset)*0x9e3779b9u)%(imm-1);bool sub=w&0x40000000u;kind="split-immediate";
            put(Instruction::add_imm(Reg::x(rd,width),Reg::x(rn,width),first,sub).word());put(Instruction::add_imm(Reg::x(rd,width),Reg::x(rd,width),imm-first,sub).word());
        }
        else if(!fixed&&(w&0x7c000000u)==0x14000000u){kind="branch";put(w);branches.push_back({at,(w&0x80000000u)?FixupKind::Call26:FixupKind::Branch26,addend(pc,sign_extend(w&0x3ffffff,26)*4)});}
        else if(!fixed&&((w&0xff000010u)==0x54000000u||(w&0x7e000000u)==0x34000000u||(w&0x7e000000u)==0x36000000u)){
            bool cond=(w&0xff000010u)==0x54000000u,test=(w&0x7e000000u)==0x36000000u;check(!cond||(w&15)<14,"AL/NV conditional mutation unsupported");
            auto bits=test?14u:19u;auto target=addend(pc,sign_extend((w>>5)&((1u<<bits)-1),bits)*4);auto mask=((1u<<bits)-1)<<5;
            kind="conditional";put(((w&~mask)|(2u<<5))^(cond?1u:0x1000000u));put(0x14000000u);branches.push_back({at+4,FixupKind::Branch26,target});
        }
        else if(!fixed&&(w&0x9f000000u)==0x10000000u){kind="address";check(rd<29&&rd!=18,"address mutation register unsupported");auto target=addend(pc,sign_extend(((w>>29)&3)|(((w>>5)&0x7ffff)<<2),21));
            auto r=decoded(rd,Width::X64);put(Instruction::adr(r,0,0,true).word());put(Instruction::add_imm(r,r,target&4095).word());fixes.push_back({FixupKind::Adrp21,at,target});}
        else if(!fixed&&(w&0x9f000000u)==0x90000000u){kind="page";check(rd<29&&rd!=18,"page mutation register unsupported");put(w);auto target=addend(pc&~UINT64_C(4095),sign_extend(((w>>29)&3)|(((w>>5)&0x7ffff)<<2),21)*4096);fixes.push_back({FixupKind::Adrp21,at,target});}
        else if(!fixed&&((w&0xff000000u)==0x58000000u||(w&0xff000000u)==0x18000000u)){kind="literal";check(rd<29&&rd!=18,"literal mutation destination unsupported");
            auto target=addend(pc,sign_extend((w>>5)&0x7ffff,19)*4);auto r=Reg::x(rd);put(Instruction::adr(r,0,0,true).word());
            auto size=(w&0x40000000u)?8u:4u;check(target<source||target>=address(source,input.size()),"literal points into erased code");check(target%size==0,"literal mutation target alignment");put((size==8?0xf9400000u:0xb9400000u)|((target&4095)/size<<10)|(rd<<5)|rd);fixes.push_back({FixupKind::Adrp21,at,target});}
        else {check(fixed||(w&0x3b000000u)!=0x18000000u,"unsupported native literal relocation");put(w);}
        auto words=static_cast<unsigned>((result.code.size()-at)/4);result.rows.push_back({offset,at,w,kind,words});
        if(kind!="copy"&&kind!="branch"&&kind!="page"&&kind!="address"&&kind!="literal"&&kind!="conditional")++result.rewritten;
        if(kind=="branch"||kind=="page"||kind=="address"||kind=="literal"||kind=="conditional")++result.relocated;
    }
    mapping[address(source,input.size())]=result.code.size();
    if(!fixed){auto at=result.code.size();put(0x14000000u);fixes.push_back({FixupKind::Branch26,at,address(source,input.size())});}
    for(auto b:branches){auto found=mapping.find(b.target);auto target=found==mapping.end()?b.target:address(destination,found->second);fixes.push_back({b.kind,b.at,target});}
    result.code=apply_fixups(result.code,destination,fixes);return result;
}
} // namespace catprotect::a64
