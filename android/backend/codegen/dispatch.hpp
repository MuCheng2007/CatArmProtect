// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "entry.hpp"
#include "layout.hpp"
#include <map>
#include <optional>
#include <string>

namespace catprotect::a64 {
struct DispatchTemplate {
    std::vector<std::uint8_t> bytes;
    std::size_t code_end,data_end,gates_begin,gates_end,table,header,bad;
    std::size_t dispatch=0;
    std::vector<std::size_t> extra_roots{};
};
struct DispatchHandler {std::uint8_t logical,physical;std::size_t body;std::string name;};
struct EmittedHandler {DispatchHandler source;std::size_t gate,body;bool branch_first;};
struct InstructionDispatch {std::size_t pc;std::uint8_t slot;};
struct ThreadedTail {std::size_t code,literal,target;};
struct DispatchEmission {
    std::vector<std::uint8_t> code;
    std::vector<EmittedHandler> handlers;
    std::set<std::size_t> instruction_starts;
    std::size_t gates_begin=0,gates_end=0,table=0,original_instructions=0,kept_instructions=0;
    std::size_t template_bytes=0;
    RuntimeDispatchPlan plan;
    std::vector<InstructionDispatch> instructions;
    std::vector<ThreadedTail> tails;
};
inline std::uint32_t dispatch_word(const std::vector<std::uint8_t>& bytes,std::size_t at){
    check(at%4==0&&at<=bytes.size()&&4<=bytes.size()-at,"dispatch word bounds/alignment");
    std::uint32_t word=0;for(unsigned n=0;n<4;++n)word|=std::uint32_t(bytes[at+n])<<(8*n);return word;
}
inline std::int64_t sign_extend(std::uint64_t value,unsigned bits){return value&(UINT64_C(1)<<(bits-1))?static_cast<std::int64_t>(value)-static_cast<std::int64_t>(UINT64_C(1)<<bits):static_cast<std::int64_t>(value);}
struct PcOperand {FixupKind kind;std::uint64_t target;bool control;};
inline std::optional<PcOperand> pc_operand(std::uint32_t word,std::uint64_t pc){
    if((word&0x7c000000u)==0x14000000u)return PcOperand{(word&0x80000000u)?FixupKind::Call26:FixupKind::Branch26,addend(pc,sign_extend(word&0x3ffffff,26)*4),true};
    if((word&0xff000010u)==0x54000000u)return PcOperand{FixupKind::Cond19,addend(pc,sign_extend((word>>5)&0x7ffff,19)*4),true};
    if((word&0x7e000000u)==0x34000000u)return PcOperand{FixupKind::CompareBranch19,addend(pc,sign_extend((word>>5)&0x7ffff,19)*4),true};
    if((word&0x7e000000u)==0x36000000u)return PcOperand{FixupKind::TestBranch14,addend(pc,sign_extend((word>>5)&0x3fff,14)*4),true};
    if((word&0x9f000000u)==0x10000000u)return PcOperand{FixupKind::Adr21,addend(pc,sign_extend(((word>>29)&3)|(((word>>5)&0x7ffff)<<2),21)),false};
    check((word&0x9f000000u)!=0x90000000u&&(word&0x3b000000u)!=0x18000000u,"unsupported template PC-relative form");
    return std::nullopt;
}
inline void validate_dispatch(const DispatchEmission& e){
    check(e.gates_begin%8==0&&e.gates_end>=e.gates_begin&&e.table>=e.gates_end&&e.table%4==0,"invalid dispatch arena");
    e.plan.validate();check(e.table<=e.code.size()&&1024*e.plan.banks==e.code.size()-e.table,"invalid relative dispatch table size");
    std::map<unsigned,const EmittedHandler*> slots;std::set<std::size_t> gates;
    for(const auto& h:e.handlers){
        check(slots.emplace(h.source.physical,&h).second,"duplicate physical handler slot");
        check(h.gate>=e.gates_begin&&h.gate<=e.gates_end&&8<=e.gates_end-h.gate&&(h.gate-e.gates_begin)%8==0,"handler gate outside arena");
        check(gates.insert(h.gate).second,"duplicate handler gate");
        check(e.instruction_starts.contains(h.body),"handler body does not name an instruction");
        const auto branch=h.gate+(h.branch_first?0:4),nop=h.gate+(h.branch_first?4:0);
        check(dispatch_word(e.code,nop)==Instruction::nop().word(),"handler alias template mismatch");
        auto operand=pc_operand(dispatch_word(e.code,branch),branch);
        check(operand&&operand->kind==FixupKind::Branch26&&operand->target==h.body,"handler gate target mismatch");
    }
    check(gates.size()*8==e.gates_end-e.gates_begin,"unaccounted dispatch gate space");
    e.plan.validate();
    check(e.plan.threaded||e.tails.empty(),"table dispatch has threaded tails");
    for(auto tail:e.tails){
        check(tail.code+16<=e.gates_begin&&tail.literal+4<=e.gates_begin&&tail.target<e.gates_begin,"invalid threaded tail bounds");
        auto addr=Reg::x(e.plan.reg(16)),target=Reg::x(e.plan.reg(17));
        auto operand=pc_operand(dispatch_word(e.code,tail.code),tail.code);
        check(operand&&operand->kind==FixupKind::Adr21&&operand->target==tail.literal,"threaded tail literal reference");
        check(dispatch_word(e.code,tail.code+4)==Instruction::ldrsw(target,addr).word()&&
              dispatch_word(e.code,tail.code+8)==Instruction::add_reg(target,addr,target).word()&&
              dispatch_word(e.code,tail.code+12)==Instruction::br(target).word(),"threaded tail operands");
        check(addend(tail.literal,sign_extend(dispatch_word(e.code,tail.literal),32))==tail.target,"threaded tail continuation");
    }
    for(unsigned bank=0;bank<e.plan.banks;++bank)for(unsigned slot=0;slot<256;++slot){
        auto base=e.table+bank*1024;auto value=sign_extend(dispatch_word(e.code,base+slot*4),32);
        auto target=addend(base,value);auto found=slots.find(slot^e.plan.mask(bank));
        if(found==slots.end())check(value==0,"unassigned relative table slot");
        else check(target==found->second->gate,"relative table target is not the assigned handler entry");
    }
}
inline DispatchEmission emit_dispatch(const DispatchTemplate& t,std::vector<DispatchHandler> handlers,std::optional<std::uint32_t> variant,std::uint32_t seed,RuntimeDispatchPlan plan={}){
    plan.validate();
    check(t.code_end%8==0&&t.code_end<t.data_end&&t.data_end==t.gates_begin&&t.gates_begin%8==0&&
          t.gates_end==t.gates_begin+8&&t.table==t.gates_end+8&&t.table<=t.bytes.size()&&
          t.bytes.size()-t.table==1024&&t.header==t.bytes.size(),"invalid dispatch template geometry");
    auto word_at=[&](std::size_t at){
        auto word=dispatch_word(t.bytes,at);
        if(variant&&(word&0xfe00001fu)==0x3600001cu){
            auto bit=(word>>19)&31;bool taken=(((*variant>>bit)&1)!=0)==((word&0x1000000u)!=0);
            word=taken?Instruction::branch(at,pc_operand(word,at)->target).word():Instruction::nop().word();
        }return word;
    };
    std::set<std::size_t> kept;std::vector<std::size_t> pending{0,t.bad};
    for(auto root:t.extra_roots)pending.push_back(root);
    for(const auto& h:handlers)pending.push_back(h.body);
    while(!pending.empty()){
        auto at=pending.back();pending.pop_back();check(at%4==0&&at<t.code_end,"control target outside template code");
        if(!kept.insert(at).second)continue;
        auto word=word_at(at);auto operand=pc_operand(word,at);
        if(operand&&operand->control)pending.push_back(operand->target);
        bool terminal=(operand&&operand->kind==FixupKind::Branch26)||(word&0xfffffc1fu)==0xd61f0000u||(word&0xfffffc1fu)==0xd65f0000u;
        if(!terminal)pending.push_back(at+4);
    }
    DispatchEmission e;e.plan=plan;e.template_bytes=t.bytes.size();e.original_instructions=t.code_end/4;e.kept_instructions=kept.size();std::map<std::size_t,std::size_t> mapping;
    std::vector<std::pair<std::size_t,std::size_t>> tails;
    for(auto at:kept){
        mapping[at]=e.code.size();e.instruction_starts.insert(e.code.size());auto word=word_at(at);auto operand=pc_operand(word,at);
        if(plan.threaded&&operand&&operand->kind==FixupKind::Branch26&&operand->target==t.dispatch){
            tails.push_back({at,e.code.size()});auto addr=Reg::x(plan.reg(16)),target=Reg::x(plan.reg(17));
            append_instruction(e.code,Instruction::adr(addr,0,0));append_instruction(e.code,Instruction::ldrsw(target,addr));
            append_instruction(e.code,Instruction::add_reg(target,addr,target));append_instruction(e.code,Instruction::br(target));
        }else for(unsigned n=0;n<4;++n)e.code.push_back(static_cast<std::uint8_t>(word>>(8*n)));
    }
    while(e.code.size()%8)e.code.push_back(0);
    for(auto at=t.code_end;at<t.data_end;++at){mapping[at]=e.code.size();e.code.push_back(t.bytes[at]);}
    for(auto [old,code]:tails){(void)old;e.tails.push_back({code,e.code.size(),mapping.at(t.dispatch)});e.code.resize(e.code.size()+4);}
    while(e.code.size()%8)e.code.push_back(0);
    e.gates_begin=e.code.size();mapping[t.gates_begin]=e.gates_begin;
    std::sort(handlers.begin(),handlers.end(),[](const auto& a,const auto& b){return a.physical<b.physical;});
    for(const auto& h:handlers){
        check(mapping.contains(h.body),"unreachable handler body");
        bool first=((seed^h.physical)*0x9e3779b9u)&0x80000000u;auto gate=e.code.size(),body=mapping.at(h.body);
        if(!first){append_instruction(e.code,Instruction::nop());}
        append_instruction(e.code,Instruction::branch(e.code.size(),body));
        if(first){append_instruction(e.code,Instruction::nop());}
        e.handlers.push_back({h,gate,body,first});
    }
    e.gates_end=e.code.size();e.table=e.code.size();mapping[t.gates_end]=e.gates_end;mapping[t.table]=e.table;
    e.code.resize(e.table+1024*plan.banks);mapping[t.header]=e.code.size();
    std::vector<RelocationFixup> fixes;
    for(auto old:kept){auto operand=pc_operand(word_at(old),old);if(!operand)continue;
        if(plan.threaded&&operand->kind==FixupKind::Branch26&&operand->target==t.dispatch)continue;
        check(mapping.contains(operand->target),"unresolved template address");
        if(operand->control)check(kept.contains(operand->target),"control relocation into non-code");
        fixes.push_back({operand->kind,mapping.at(old),mapping.at(operand->target)});
    }
    for(auto tail:e.tails){fixes.push_back({FixupKind::Adr21,tail.code,tail.literal});fixes.push_back({FixupKind::RelativeSite32,tail.literal,tail.target});}
    e.code=apply_fixups(e.code,0,fixes);fixes.clear();
    for(unsigned bank=0;bank<plan.banks;++bank){fixes.clear();for(const auto& h:e.handlers)fixes.push_back({FixupKind::Relative32,e.table+bank*1024+(h.source.physical^plan.mask(bank))*4,h.gate});e.code=apply_fixups(e.code,e.table+bank*1024,fixes);}
    validate_dispatch(e);return e;
}
} // namespace catprotect::a64
