// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "field.hpp"
#include <set>

namespace catprotect::codec {
struct InstructionWindow {std::uint32_t pc,bytes,owner;};
struct ControlEdge {std::uint32_t source,target;bool call;};
struct BlockRange {std::uint32_t begin,end,owner;};
struct CfgStateContract {
    std::uint32_t payload_bytes;
    std::vector<InstructionWindow> instructions;
    std::vector<ControlEdge> edges;
    std::vector<BlockRange> blocks;
    void validate()const{
        require(payload_bytes>0&&payload_bytes<=65504,"invalid CFG payload capacity");
        std::set<std::uint32_t> starts;std::uint32_t next=0;
        for(auto i:instructions){require(i.pc==next&&i.bytes>0&&i.bytes<=payload_bytes-next&&i.owner<2,"instruction window range/owner");starts.insert(i.pc);next+=i.bytes;}
        require(next==payload_bytes,"CFG windows do not cover payload");
        next=0;std::size_t index=0;
        for(auto b:blocks){require(b.begin==next&&b.begin<b.end&&b.end<=payload_bytes&&starts.contains(b.begin)&&b.owner<2,"CFG block range/owner");
            while(index<instructions.size()&&instructions[index].pc<b.end){auto i=instructions[index++];require(i.pc>=b.begin&&i.pc+i.bytes<=b.end&&i.owner==b.owner,"field window crosses block/profile");}
            next=b.end;}
        require(blocks.empty()||next==payload_bytes,"CFG blocks do not cover payload");
        for(auto edge:edges){require(starts.contains(edge.source)&&starts.contains(edge.target),"CFG target is not an instruction entry");
            if(edge.call){auto i=std::lower_bound(instructions.begin(),instructions.end(),edge.source,[](auto i,auto pc){return i.pc<pc;});require(starts.contains(i->pc+i->bytes),"CallVM has no valid continuation");}}
    }
    std::vector<std::uint8_t> bitmap()const{validate();std::vector<std::uint8_t> result((payload_bytes+7)/8);for(auto i:instructions)result[i.pc/8]|=1u<<(i.pc%8);return result;}
};
} // namespace catprotect::codec
