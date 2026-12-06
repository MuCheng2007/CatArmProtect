// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "myvmp/ir/analysis.hpp"
#include <algorithm>
#include <array>
#include <bit>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <sstream>

namespace catprotect {
// Numeric facts are inclusive signed intervals. SP-derived pointers stay exact;
// arithmetic that would turn one into a variable pointer is rejected below.
struct StackValue {
    bool relative = false;
    std::int64_t value = 0;
    std::int64_t maximum = 0;
    StackValue() = default;
    StackValue(bool rel, std::int64_t exact) : relative(rel), value(exact), maximum(exact) {}
    StackValue(bool rel, std::int64_t minimum, std::int64_t upper) : relative(rel), value(minimum), maximum(upper) {}
    bool exact() const { return value == maximum; }
    bool operator==(const StackValue&) const = default;
};
struct StackState {
    std::array<std::optional<StackValue>,33> regs{};
    std::map<std::int64_t,StackValue> slots;
};
struct StackSummary {
    std::uint64_t maximum_bytes = 0;
    std::size_t procedures = 0;
    std::size_t checked_instructions = 0;
    std::size_t indexed_access_checks = 0;
};

inline StackSummary analyze_stack(const myvmp::ir::Program& program, unsigned root_incoming_bytes=64) {
    using O=myvmp::ir::Opcode;
    constexpr unsigned sp=31;
    constexpr std::int64_t limit=65536;
    const auto& code=program.instructions();
    if (code.empty()) throw std::runtime_error("stack analysis: empty program");
    auto fail=[](const std::string& reason,std::size_t pc) {
        throw std::runtime_error("stack analysis at IR "+std::to_string(pc)+": "+reason);
    };
    std::set<std::size_t> entries{0};
    std::map<std::size_t,unsigned> entry_incoming{{0,root_incoming_bytes}};
    for (const auto& i:code) if(i.opcode==O::CallVm) {
        entries.insert(i.target);
        const auto [it,inserted]=entry_incoming.emplace(i.target,i.call_stack_bytes);
        if(!inserted && it->second!=i.call_stack_bytes)fail("inconsistent internal entry stack ABI",i.target);
    }
    struct Procedure {std::uint64_t local=0;std::vector<std::pair<std::size_t,std::uint64_t>> calls;};
    std::map<std::size_t,Procedure> procedures;
    StackSummary summary;
    for (const auto entry:entries) {
        const auto incoming_bytes=entry_incoming.at(entry);
        if (entry>=code.size()) fail("invalid procedure entry",entry);
        Procedure procedure;
        std::vector<std::optional<StackState>> states(code.size());
        std::vector<std::array<unsigned,33>> widening(code.size());
        StackState initial;initial.regs[sp]=StackValue{true,0};initial.regs[32]=StackValue{false,0};
        states[entry]=initial;
        std::deque<std::size_t> work{entry};
        bool returned=false,noreturn_exit=false;
        auto merge=[&](std::size_t pc,const StackState& state) {
            if (pc>=code.size()) fail("control flow falls outside function",pc);
            if (!states[pc]) {states[pc]=state;work.push_back(pc);return;}
            auto& old=*states[pc];
            if (old.regs[sp]!=state.regs[sp]) fail("inconsistent SP at control-flow join or stack-drifting loop",pc);
            bool changed=false;
            for(unsigned r=0;r<33;++r) if(old.regs[r] && old.regs[r]!=state.regs[r]) {
                auto& prior=old.regs[r];const auto& next=state.regs[r];
                if(next && !prior->relative && !next->relative) {
                    const StackValue joined{false,std::min(prior->value,next->value),std::max(prior->maximum,next->maximum)};
                    if(*prior!=joined) {
                        // A non-stack loop counter can grow without a numeric
                        // fixed point. Forget that fact conservatively; every
                        // SP-derived use still requires a proven bound below.
                        if(++widening[pc][r]>32)prior.reset();else prior=joined;
                        changed=true;
                    }
                } else {prior.reset();changed=true;}
            }
            for(auto it=old.slots.begin();it!=old.slots.end();) {
                const auto other=state.slots.find(it->first);
                if(other==state.slots.end() || other->second!=it->second) {it=old.slots.erase(it);changed=true;}
                else ++it;
            }
            if(changed) work.push_back(pc);
        };
        while(!work.empty()) {
            const auto pc=work.front();work.pop_front();
            if(++summary.checked_instructions>200000) fail("work limit exceeded",pc);
            auto state=*states[pc];
            const auto before=state;
            const auto& i=code[pc];
            auto offset=[&](const StackState& s) {
                if(!s.regs[sp] || !s.regs[sp]->relative || !s.regs[sp]->exact()) fail("dynamic or unproven SP",pc);
                return s.regs[sp]->value;
            };
            const auto old_sp=offset(before);
            const auto effects=myvmp::ir::register_effects(i);
            const bool abi_call=i.opcode==O::CallNative || i.opcode==O::CallNativeReg || i.opcode==O::CallVm;
            for(unsigned r=0;r<32;++r) if(!abi_call && effects.gpr_def[r]) state.regs[r].reset();
            auto add=[](std::optional<StackValue> a,std::int64_t b)->std::optional<StackValue> {
                if(!a)return std::nullopt;
                if((b>0 && a->maximum>INT64_MAX-b)||(b<0 && a->value<INT64_MIN-b))return std::nullopt;
                return StackValue{a->relative,a->value+b,a->maximum+b};
            };
            const auto immediate=std::bit_cast<std::int64_t>(i.imm);
            auto memory=[&](std::optional<StackValue> base,std::int64_t displacement,unsigned width,bool store,
                            std::optional<StackValue> value,std::optional<std::int64_t> upper_displacement=std::nullopt)->std::optional<StackValue> {
                if(!base || !base->relative) {
                    if(store) state.slots.clear(); // Unknown pointer can alias a saved stack fact.
                    return std::nullopt;
                }
                // Check the full possible access span and invalidate every overlapping
                // spill fact. Checking only its endpoints would leave stale middle facts.
                const auto address=add(base,displacement);
                const auto upper=add(base,upper_displacement.value_or(displacement));
                if(!base->exact() || !address || !upper || address->value>upper->value || address->value<old_sp || upper->value>static_cast<std::int64_t>(incoming_bytes)-width)
                    fail("stack access outside allocated frame/incoming argument window",pc);
                const auto at=address->value;
                if(store) {
                    for(auto it=state.slots.begin();it!=state.slots.end();) {
                        if(at<it->first+8 && it->first<upper->value+width) it=state.slots.erase(it);else ++it;
                    }
                    if(width==8 && value && address->value==upper->value) state.slots[at]=*value;
                    if(state.slots.size()>256) fail("stack fact limit exceeded",pc);
                    return std::nullopt;
                }
                const auto found=before.slots.find(at);
                return width==8 && address->value==upper->value && found!=before.slots.end()?std::optional<StackValue>(found->second):std::nullopt;
            };
            switch(i.opcode) {
            case O::LoadImm: state.regs[i.dst]=StackValue{false,immediate};break;
            case O::MoveReg: state.regs[i.dst]=before.regs[i.src];break;
            case O::AndImm: {
                const auto input=before.regs[i.src];
                if(input && input->relative)break;
                if(input && input->exact()) {
                    state.regs[i.dst]=StackValue{false,std::bit_cast<std::int64_t>(static_cast<std::uint64_t>(input->value)&i.imm)};
                } else if(i.imm<=static_cast<std::uint64_t>(INT64_MAX)) {
                    auto upper=static_cast<std::int64_t>(i.imm);
                    if(input && input->value>=0)upper=std::min(upper,input->maximum);
                    state.regs[i.dst]=StackValue{false,0,upper};
                }
                break;
            }
            case O::BitfieldExtract: {
                const auto input=before.regs[i.src];
                if(input && input->relative)break;
                if(i.imm>0 && i.imm<63 && i.shift_amount<64 && i.imm<=64u-i.shift_amount) {
                    const auto mask=(std::uint64_t{1}<<i.imm)-1;
                    if(input && input->exact())state.regs[i.dst]=StackValue{false,static_cast<std::int64_t>((static_cast<std::uint64_t>(input->value)>>i.shift_amount)&mask)};
                    else {
                        auto upper=mask;
                        if(input && input->value>=0)upper=std::min(upper,static_cast<std::uint64_t>(input->maximum)>>i.shift_amount);
                        state.regs[i.dst]=StackValue{false,0,static_cast<std::int64_t>(upper)};
                    }
                }
                break;
            }
            case O::AddImm: case O::SubImm:
                if(i.imm>static_cast<std::uint64_t>(INT64_MAX)) {if(i.dst==sp)fail("unbounded SP immediate",pc);break;}
                state.regs[i.dst]=add(before.regs[i.src],i.opcode==O::AddImm?immediate:-immediate);break;
            case O::AddRegShifted: case O::SubRegShifted:
            case O::AddRegExtended: case O::SubRegExtended: {
                auto rhs=before.regs[i.rhs];
                if(rhs && rhs->exact() && !rhs->relative && i.shift_amount<16 &&
                   ((i.opcode==O::AddRegShifted || i.opcode==O::SubRegShifted)?i.shift_kind==myvmp::ir::ShiftKind::Lsl:i.extend_kind==myvmp::ir::ExtendKind::Uxtx) &&
                   rhs->value>=0 && rhs->value<=INT64_MAX/(std::int64_t{1}<<i.shift_amount)) {
                    auto amount=rhs->value*(std::int64_t{1}<<i.shift_amount);
                    if(i.opcode==O::SubRegShifted || i.opcode==O::SubRegExtended)amount=-amount;
                    state.regs[i.dst]=add(before.regs[i.src],amount);
                }
                break;
            }
            case O::LoadMem: case O::Load64:
                state.regs[i.dst]=memory(before.regs[i.src],immediate,i.opcode==O::Load64?8:i.mem_width,false,{});break;
            case O::StoreMem: case O::Store64:
                memory(before.regs[i.src],immediate,i.opcode==O::Store64?8:i.mem_width,true,before.regs[i.rhs]);
                if(i.post_index) state.regs[i.src]=add(before.regs[i.src],i.post_index);
                break;
            case O::StorePair64:
                memory(before.regs[i.src],immediate,8,true,before.regs[i.rhs]);
                if(immediate>INT64_MAX-8)fail("pair offset overflow",pc);
                memory(before.regs[i.src],immediate+8,8,true,before.regs[i.dst]);break;
            case O::LoadRegOffsetMem: case O::StoreRegOffsetMem: {
                auto base=before.regs[i.src];const auto index=before.regs[i.rhs];
                if(base && base->relative) {
                    const bool extension_ok=index && (
                        i.extend_kind==myvmp::ir::ExtendKind::Uxtx ||
                        i.extend_kind==myvmp::ir::ExtendKind::Sxtx ||
                        (i.extend_kind==myvmp::ir::ExtendKind::Uxtw && index->maximum<=UINT32_MAX) ||
                        (i.extend_kind==myvmp::ir::ExtendKind::Sxtw && index->maximum<=INT32_MAX));
                    if(!index || index->relative || index->value<0 || index->maximum>65536 || i.shift_amount>4 || !extension_ok)
                        fail("unbounded indexed stack access",pc);
                    const auto scale=std::int64_t{1}<<i.shift_amount;
                    auto value=memory(base,index->value*scale,i.mem_width,i.opcode==O::StoreRegOffsetMem,before.regs[i.dst],index->maximum*scale);
                    ++summary.indexed_access_checks;
                    if(i.opcode==O::LoadRegOffsetMem)state.regs[i.dst]=value;
                } else if(i.opcode==O::StoreRegOffsetMem)state.slots.clear();
                break;
            }
            case O::CallNative: case O::CallNativeReg: case O::CallVm:
                if(old_sp%16)fail("call SP is not 16-byte aligned",pc);
                if(i.opcode!=O::CallVm && old_sp+static_cast<std::int64_t>(i.call_stack_bytes)>incoming_bytes)
                    fail("outgoing stack arguments exceed allocated area",pc);
                if(i.opcode==O::CallVm)procedure.calls.emplace_back(i.target,static_cast<std::uint64_t>(-old_sp));
                for(unsigned r=0;r<=18;++r)state.regs[r].reset();
                state.regs[30].reset();state.slots.clear();break;
            default:break;
            }
            const bool memory_op=i.opcode==O::LoadMem || i.opcode==O::Load64 || i.opcode==O::StoreMem ||
                i.opcode==O::Store64 || i.opcode==O::StorePair64 || i.opcode==O::LoadRegOffsetMem || i.opcode==O::StoreRegOffsetMem;
            if(!memory_op && !abi_call && i.opcode!=O::PacReturn) {
                bool stack_input=false;
                for(unsigned r=0;r<32;++r) if(effects.gpr_use[r] && before.regs[r] && before.regs[r]->relative)stack_input=true;
                if(stack_input)for(unsigned r=0;r<32;++r)if(effects.gpr_def[r] && !state.regs[r])
                    fail("unproven SP-derived arithmetic",pc);
            }
            state.regs[32]=StackValue{false,0};
            const auto current=offset(state);
            if(current>0 || current < -limit || current%16)fail("SP exceeds bounded aligned frame",pc);
            procedure.local=std::max(procedure.local,static_cast<std::uint64_t>(-current));
            if(i.exception_target!=UINT32_MAX)merge(i.exception_target,state);
            if(i.opcode==O::Trap){
                if(pc && (code[pc-1].opcode==O::CallNative||code[pc-1].opcode==O::CallNativeReg))noreturn_exit=true;
                continue; // Explicit terminal fault after a declared noreturn call.
            }
            if(i.opcode==O::ReturnReg) {
                if(current!=0)fail("return does not restore entry SP",pc);
                returned=true;continue;
            }
            if(i.opcode==O::BranchIf || i.opcode==O::BranchRegZero || i.opcode==O::BranchRegBit) {
                merge(i.target,state);
                if(i.opcode==O::BranchIf && (i.condition==myvmp::ir::Condition::Al || i.condition==myvmp::ir::Condition::Nv))continue;
            }
            merge(pc+1,state);
        }
        if(!returned&&!noreturn_exit)fail("no provable balanced return or declared noreturn exit",entry);
        procedures.emplace(entry,std::move(procedure));
    }
    std::map<std::size_t,std::uint64_t> bounds;
    for(const auto& [entry,p]:procedures)bounds[entry]=p.local;
    // Runtime has 256 internal CallVM return slots. Bound all legal depths,
    // including recursion, instead of pretending a recursive call is free.
    for(unsigned depth=0;depth<256;++depth) {
        auto next=bounds;
        for(const auto& [entry,p]:procedures)for(const auto& [target,at]:p.calls) {
            next[entry]=std::max(next[entry],at+bounds.at(target));
            if(next[entry]>limit)fail("internal call/recursion stack bound exceeds 64 KiB",entry);
        }
        bounds=std::move(next);
    }
    summary.maximum_bytes=bounds.at(0);summary.procedures=procedures.size();
    return summary;
}
}
