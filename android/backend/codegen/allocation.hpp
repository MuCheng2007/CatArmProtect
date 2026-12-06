// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "a64.hpp"

namespace catprotect::a64 {
struct LiveInterval {unsigned id,begin,end;bool crosses_call=false;};
struct Allocation {unsigned id;Reg reg;};
struct AllocationPlan {
    std::vector<Allocation> values;
    std::vector<Reg> preserve;
    unsigned save_bytes()const{return static_cast<unsigned>((preserve.size()*8+15)&~std::size_t(15));}
    Reg get(unsigned id)const{for(auto a:values)if(a.id==id)return a.reg;throw std::invalid_argument("unallocated value");}
};
// Explicit half-open live intervals, deterministic bounded allocation. Pressure
// is rejected; spilling and inference of IR liveness are not implicit operations.
inline AllocationPlan allocate_registers(std::vector<LiveInterval> ranges,const std::vector<Reg>& bank){
    std::set<unsigned> ids,registers;
    for(auto r:bank){valid(r,true);check(r.width==Width::X64&&r.role==Role::General&&r.index>=9&&r.index<=28,"allocation bank must be x9..17/x19..28");check(registers.insert(r.index).second,"duplicate allocation register");}
    for(auto r:ranges)check(r.begin<r.end&&ids.insert(r.id).second,"invalid/duplicate live interval");
    std::sort(ranges.begin(),ranges.end(),[](auto a,auto b){return a.begin!=b.begin?a.begin<b.begin:a.id<b.id;});
    AllocationPlan result;std::vector<LiveInterval> assigned;
    for(auto range:ranges){
        bool found=false;
        for(auto reg:bank){
            if(range.crosses_call&&reg.index<19)continue;
            bool busy=false;
            for(std::size_t n=0;n<assigned.size();++n)
                if(result.values[n].reg.index==reg.index&&range.begin<assigned[n].end&&assigned[n].begin<range.end)busy=true;
            if(busy)continue;
            result.values.push_back({range.id,reg});assigned.push_back(range);found=true;
            if(reg.index>=19&&std::none_of(result.preserve.begin(),result.preserve.end(),[&](auto r){return r.index==reg.index;}))result.preserve.push_back(reg);
            break;
        }
        check(found,"register pressure/call crossing requires an explicit spill plan");
    }
    return result;
}
} // namespace catprotect::a64
