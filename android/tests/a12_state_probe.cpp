// SPDX-License-Identifier: GPL-3.0-only
#include "myvmp/runtime/state_bridge.hpp"
#include <iostream>
#include <algorithm>
#include <cstring>
using namespace myvmp;
#if defined(__aarch64__)
extern "C" void myvmp_state_encode(std::uint64_t*,std::uint64_t*,const std::uint8_t*);
extern "C" void myvmp_state_transform(std::uint64_t*,std::uint64_t*,const std::uint8_t*,const std::uint8_t*);
extern "C" void myvmp_state_decode(std::uint64_t*,std::uint64_t*,const std::uint8_t*);
#endif
int main(){try{unsigned checks=0;std::uint64_t random=0x1234567887654321;
    auto next=[&]{random^=random<<13;random^=random>>7;random^=random<<17;return random;};
    for(unsigned iteration=0;iteration<4096;++iteration){
        vm::ArchitecturalState input;for(auto& x:input.gpr)x=next();input.sp=next();input.flags={bool(iteration&1),bool(iteration&2),bool(iteration&4),bool(iteration&8)};
        auto source=vm::make_state_representation(7,next()),destination=vm::make_state_representation(65543,next());
        for(auto* representation:{&source,&destination}){auto descriptor=runtime::integer_state_descriptor(*representation);auto encoded=vm::encode_state(input,*representation);
            std::array<std::uint64_t,36> canonical{},actual{};canonical.front()=actual.front()=0x12345678;canonical.back()=actual.back()=0x87654321;
            for(unsigned n=0;n<33;++n)canonical[n+1]=input.gpr[n];canonical[32]=input.sp;
            canonical[34]=(std::uint64_t(input.flags.z)<<30)|(std::uint64_t(input.flags.n)<<31)|(std::uint64_t(input.flags.c)<<29)|(std::uint64_t(input.flags.v)<<28);
            auto expected=encoded.slots.gpr;expected[representation->gpr_slot[31]]=input.sp^representation->sp_xor;
            auto flags=unsigned(encoded.slots.flags.z)|(unsigned(encoded.slots.flags.n)<<1)|(unsigned(encoded.slots.flags.c)<<2)|(unsigned(encoded.slots.flags.v)<<3);
#if defined(__aarch64__)
            myvmp_state_encode(canonical.data()+1,actual.data()+1,descriptor.data());
            for(unsigned n=0;n<33;++n)if(actual[n+1]!=expected[n])throw std::runtime_error("native state encode slot mismatch");
            if(actual[34]!=flags||actual.front()!=0x12345678||actual.back()!=0x87654321)throw std::runtime_error("native flags/canary mismatch");
            auto decoded=canonical;std::fill(decoded.begin()+1,decoded.end()-1,0);
            myvmp_state_decode(decoded.data()+1,actual.data()+1,descriptor.data());
            if(decoded!=canonical)throw std::runtime_error("native state decode mismatch");
            auto* peer=representation==&source?&destination:&source;auto peer_descriptor=runtime::integer_state_descriptor(*peer);
            auto peer_reference=vm::encode_state(input,*peer);peer_reference.slots.gpr[peer->gpr_slot[31]]=input.sp^peer->sp_xor;
            auto transformed=actual;std::fill(transformed.begin()+1,transformed.end()-1,0);
            myvmp_state_transform(actual.data()+1,transformed.data()+1,descriptor.data(),peer_descriptor.data());
            for(unsigned n=0;n<33;++n)if(transformed[n+1]!=peer_reference.slots.gpr[n])throw std::runtime_error("native profile transform mismatch");
            auto peer_flags=unsigned(peer_reference.slots.flags.z)|(unsigned(peer_reference.slots.flags.n)<<1)|(unsigned(peer_reference.slots.flags.c)<<2)|(unsigned(peer_reference.slots.flags.v)<<3);
            if(transformed[34]!=peer_flags||transformed.front()!=0x12345678||transformed.back()!=0x87654321)throw std::runtime_error("native transform flags/canary mismatch");

#else
            if(descriptor.size()!=320||descriptor[316]!=representation->flag_polarity||flags>15||expected.size()!=33)throw std::runtime_error("descriptor projection");
#endif
            ++checks;
        }
    }
    unsigned refusals=0;
    for(unsigned variant=0;variant<3;++variant){auto bad=vm::make_state_representation(7,13);if(variant==0)bad.gpr_slot[0]=bad.gpr_slot[1];if(variant==1)bad.flag_slot[0]=4;if(variant==2)bad.flag_polarity=16;try{runtime::integer_state_descriptor(bad);}catch(const std::invalid_argument&){++refusals;}}
    if(refusals!=3)return 2;
    std::cout<<"A12_STATE_PROJECTION_PASS cases="<<checks<<" refusals="<<refusals<<" flags=16 gpr=33 sp=1\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
