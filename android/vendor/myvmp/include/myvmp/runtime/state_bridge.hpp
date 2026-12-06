// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "myvmp/vm/state_encoding.hpp"
#include <vector>
namespace myvmp::runtime {
inline constexpr std::size_t kIntegerStateDescriptorBytes=320,kSiblingStateMetadataBytes=648;
inline std::vector<std::uint8_t> integer_state_descriptor(const vm::StateRepresentation& r){
    r.validate();std::vector<std::uint8_t> out(320);
    for(unsigned n=0;n<33;++n){out[n]=r.gpr_slot[n];for(unsigned b=0;b<8;++b)out[40+n*8+b]=r.gpr_xor[n]>>(b*8);}
    for(unsigned b=0;b<8;++b)out[304+b]=r.sp_xor>>(b*8);
    for(unsigned b=0;b<4;++b){out[312+b]=r.flag_slot[b];}
    out[316]=r.flag_polarity;return out;
}
}
