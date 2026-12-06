// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "entry.hpp"
#include "allocation.hpp"
#include <array>
#include <map>

namespace catprotect::a64 {
// Declarative native handler/gateway plan. Register provenance is tracked through
// slots and calls; a return cannot lose the caller's callee-saved/platform/LR state.
class HandlerPlan {
    struct Slot {Reg reg;int provenance;unsigned bytes;};
    std::vector<std::uint8_t> bytes_;
    std::vector<RelocationFixup> fixes_;
    std::vector<std::pair<std::size_t,std::uint64_t>> call_sites_;
    std::map<unsigned,Slot> slots_;
    std::array<int,31> provenance_{};
    RegisterRoleLayout roles_;
    unsigned frame_=0,calls_=0;
    bool begun_=false,ended_=false;
    void open()const{check(begun_&&!ended_,"handler plan is not open");}
    void instruction(Instruction i){append_instruction(bytes_,i);}
    void destination(Reg r){valid(r,true);check(r.role!=Role::Stack&&r.role!=Role::Zero,"invalid handler destination");provenance_[r.index]=-1;}
    void abi_return()const{
        for(unsigned n=18;n<=30;++n)check(provenance_[n]==int(n),"handler lost platform/callee-saved/LR state");
    }
public:
    explicit HandlerPlan(RegisterRoleLayout roles={}):roles_(std::move(roles)){
        roles_.validate();check(!roles_.scratch.empty(),"handler requires a scratch role");
        for(unsigned n=0;n<31;++n)provenance_[n]=int(n);
    }
    void frame(unsigned bytes){
        check(!begun_&&bytes<=4095&&bytes%16==0,"invalid handler frame");begun_=true;frame_=bytes;
        if(bytes)instruction(Instruction::add_imm(Reg::sp(),Reg::sp(),bytes,true));
    }
    void save(Reg r,unsigned offset){
        open();valid(r);check(r.role!=Role::Zero&&r.role!=Role::Stack,"invalid saved register");
        unsigned size=r.width==Width::X64?8:4;
        check(offset<=frame_&&size<=frame_-offset,"save outside handler frame");
        for(const auto& [at,slot]:slots_)check(offset+size<=at||at+slot.bytes<=offset,"overlapping handler slots");
        instruction(Instruction::memory(r,Reg::sp(),offset,false));slots_.emplace(offset,Slot{r,provenance_[r.index],size});
    }
    void restore(Reg r,unsigned offset){
        open();valid(r);auto found=slots_.find(offset);
        check(found!=slots_.end()&&found->second.reg.index==r.index&&found->second.reg.width==r.width&&found->second.reg.role==r.role,"restore does not match saved slot");
        if(r.role==Role::Platform)instruction(Instruction::restore_platform(offset));
        else instruction(Instruction::memory(r,Reg::sp(),offset));
        provenance_[r.index]=r.width==Width::X64?found->second.provenance:-1;
    }
    void move(Reg d,Reg n){open();valid(n);auto origin=n.index<31?provenance_[n.index]:-1;instruction(Instruction::mov(d,n));destination(d);if(d.width==Width::X64)provenance_[d.index]=origin;}
    void constant(Reg d,std::uint64_t value){
        open();check(d.width!=Width::W32||value<=UINT32_MAX,"constant exceeds destination width");destination(d);instruction(Instruction::movz(d,value&65535));
        for(unsigned shift=16;shift<(d.width==Width::X64?64u:32u);shift+=16)instruction(Instruction::movz(d,(value>>shift)&65535,shift,true));
    }
    void address_of(Reg d,std::uint64_t target){
        open();destination(d);fixes_.push_back({FixupKind::Adr21,bytes_.size(),target});instruction(Instruction::adr(d,0,0));
    }
    void copy_stack_arguments(unsigned bytes){
        open();check(bytes%8==0&&bytes<=64&&bytes<=frame_,"handler incoming stack argument range");
        auto allocation=allocate_registers({{0,0,bytes/8+1,false}},roles_.scratch);
        auto temp=allocation.get(0);
        for(const auto& [at,slot]:slots_)check(at>=bytes||at+slot.bytes==0,"stack arguments overlap handler slots");
        for(unsigned at=0;at<bytes;at+=8){instruction(Instruction::memory(temp,Reg::sp(),frame_+at));instruction(Instruction::memory(temp,Reg::sp(),at,false));}
        if(bytes)destination(temp);
    }
    void call(std::uint64_t target){
        open();call_sites_.push_back({bytes_.size(),target});
        for(unsigned n=0;n<3;++n)instruction(Instruction::nop());
        ++calls_;
        for(unsigned n=0;n<=18;++n)provenance_[n]=-1;
        provenance_[30]=-1;
    }
    void ret(){
        open();abi_return();if(frame_)instruction(Instruction::add_imm(Reg::sp(),Reg::sp(),frame_));
        instruction(Instruction::br(Reg::lr(),false,true));ended_=true;
    }
    void tail(std::uint64_t target){
        open();check(frame_==0,"tail jump with live frame");abi_return();fixes_.push_back({FixupKind::Branch26,bytes_.size(),target});instruction(Instruction::branch(0,0));ended_=true;
    }
    std::vector<std::uint8_t> finish(std::uint64_t base)const{
        check(ended_,"unterminated handler plan");auto output=apply_fixups(bytes_,base,fixes_);
        for(const auto& [offset,target]:call_sites_){
            std::vector<std::uint8_t> code;
            try{append_instruction(code,Instruction::branch(address(base,offset),target,true));
                append_instruction(code,Instruction::nop());append_instruction(code,Instruction::nop());}
            catch(const std::invalid_argument&){code=page_entry(address(base,offset),target).bytes;
                const auto link=Instruction::br(Reg::x(16),true).word();
                for(unsigned n=0;n<4;++n)code[8+n]=static_cast<std::uint8_t>(link>>(n*8));}
            std::copy(code.begin(),code.end(),output.begin()+offset);
        }
        return output;
    }
    unsigned frame_bytes()const{return frame_;}
    unsigned call_count()const{return calls_;}
};

inline HandlerPlan constructor_plan(const std::vector<std::uint64_t>& targets){
    HandlerPlan p;p.frame(48);p.save(Reg::fp(),0);p.save(Reg::lr(),8);
    p.save(Reg::x(0),16);p.save(Reg::x(1),24);p.save(Reg::x(2),32);p.save(Reg::platform(),40);
    for(auto target:targets){for(unsigned n=0;n<3;++n)p.restore(Reg::x(n),16+n*8);p.call(target);p.restore(Reg::platform(),40);}
    p.restore(Reg::fp(),0);p.restore(Reg::lr(),8);p.ret();return p;
}
inline HandlerPlan gateway_plan(std::uint64_t enter,std::uint64_t business,std::uint64_t leave,unsigned stack_bytes){
    HandlerPlan p;p.frame(256);for(unsigned n=0;n<18;++n)p.save(Reg::x(n),64+n*8);
    p.save(Reg::platform(),208);p.save(Reg::lr(),216);p.call(enter);p.save(Reg::w(0),224);p.copy_stack_arguments(stack_bytes);
    for(unsigned n=0;n<18;++n)p.restore(Reg::x(n),64+n*8);
    p.restore(Reg::platform(),208);p.call(business);p.save(Reg::x(0),232);p.save(Reg::x(1),240);
    p.restore(Reg::w(0),224);p.call(leave);p.restore(Reg::x(0),232);p.restore(Reg::x(1),240);
    p.restore(Reg::platform(),208);p.restore(Reg::lr(),216);p.ret();return p;
}
inline HandlerPlan relro_plan(std::uint64_t helper,std::uint64_t begin,std::uint64_t size){
    HandlerPlan p;p.frame(32);p.save(Reg::fp(),0);p.save(Reg::lr(),8);p.save(Reg::platform(),16);
    p.address_of(Reg::x(0),begin);p.constant(Reg::x(1),size);p.call(helper);
    p.restore(Reg::platform(),16);p.restore(Reg::fp(),0);p.restore(Reg::lr(),8);p.ret();return p;
}
inline HandlerPlan jni_plan(unsigned source,std::uint64_t helper){
    check(source<30&&source!=18,"JNI source register");
    HandlerPlan p;p.frame(0);p.move(Reg::x(4),decoded(source,Width::X64));p.tail(helper);return p;
}
} // namespace catprotect::a64
