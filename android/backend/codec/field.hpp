// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include "constants.hpp"
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <vector>

namespace catprotect::codec {
inline void require(bool ok,const char* reason){if(!ok)throw std::invalid_argument(reason);}
inline std::uint64_t mask(unsigned bits){require(bits==8||bits==16||bits==32||bits==64,"unsupported field width");return bits==64?UINT64_MAX:(UINT64_C(1)<<bits)-1;}
inline std::uint64_t rotate(std::uint64_t value,unsigned amount,unsigned bits,bool right=false){
    auto m=mask(bits);require(amount<bits,"rotation exceeds field width");value&=m;if(!amount)return value;
    return right?((value>>amount)|(value<<(bits-amount)))&m:((value<<amount)|(value>>(bits-amount)))&m;
}
enum class StepKind { Xor, Add, Rotate };
struct CodecStep {StepKind kind;std::uint64_t value;};
struct FieldCodecSpec {
    unsigned bits;std::vector<CodecStep> steps;
    std::uint64_t apply(std::uint64_t value,bool decode=false)const{
        auto m=mask(bits);require((value&~m)==0,"field value exceeds width");
        auto step=[&](CodecStep s){switch(s.kind){
            case StepKind::Xor:value^=s.value;break;
            case StepKind::Add:value=decode?value-s.value:value+s.value;break;
            case StepKind::Rotate:require(s.value<bits,"invalid rotate step");value=rotate(value,static_cast<unsigned>(s.value),bits,decode);break;
            default:require(false,"unknown codec step");}value&=m;};
        if(decode){for(auto i=steps.rbegin();i!=steps.rend();++i)step(*i);}else for(auto s:steps)step(s);
        return value;
    }
    static FieldCodecSpec from_state(unsigned bits,std::uint64_t state){
        mask(bits);FieldCodecSpec result{bits,{}};
        for(auto id:kSteps){auto kind=static_cast<StepKind>(id);std::uint64_t value=0;
            switch(kind){case StepKind::Xor:value=state;break;case StepKind::Add:value=rotate(state,kBiasRotation,64);break;case StepKind::Rotate:value=state&(bits-1);break;default:require(false,"unknown generated step");}
            result.steps.push_back({kind,value});}
        return result;
    }
};
inline std::uint64_t update_low(std::uint64_t state,std::uint64_t value,unsigned bits){auto m=mask(bits);return (state&~m)|(value&m);}
struct KeyTransition {
    static std::uint32_t entry(std::uint32_t master,std::uint32_t pc,std::uint8_t physical){return master^(pc*kPcMix)^(std::uint32_t(physical)*kOpcodeMix);}
    static std::uint64_t widen(std::uint32_t seed){return (std::uint64_t(seed)<<32)|seed;}
    static std::uint64_t field(std::uint64_t state,std::uint64_t cipher,unsigned bits){return rotate(update_low(state,cipher^state,bits),kStateRotation,64)^kStateConstant;}
    static std::uint32_t block(std::uint32_t key,std::uint32_t index){key^=key<<kBlockShiftA;key^=key>>kBlockShiftB;key^=key<<kBlockShiftC;return key^(index*kBlockMix);}
};
enum class Endian { Little, Big };
enum class Direction { Forward, Backward };
struct FieldLayout {
    struct Field {std::size_t offset;unsigned bits;};
    Endian endian;Direction direction;
    std::vector<Field> fields(std::size_t bytes)const{
        require(endian==Endian::Little||endian==Endian::Big,"unknown endian");require(direction==Direction::Forward||direction==Direction::Backward,"unknown field direction");
        std::vector<Field> result;std::size_t at=0;
        while(at<bytes){unsigned width=8;while(width>bytes-at)width/=2;result.push_back({at,width*8});at+=width;}
        if(direction==Direction::Backward){std::reverse(result.begin(),result.end());}
        return result;
    }
    static std::uint64_t read(const std::vector<std::uint8_t>& bytes,std::size_t offset,unsigned bits,Endian endian){
        mask(bits);auto size=bits/8;require(offset<=bytes.size()&&size<=bytes.size()-offset,"field read range");
        require(endian==Endian::Little||endian==Endian::Big,"unknown endian");std::uint64_t value=0;
        for(unsigned n=0;n<size;++n){value|=std::uint64_t(bytes[offset+n])<<(8*(endian==Endian::Little?n:size-1-n));}
        return value;
    }
    static void write(std::vector<std::uint8_t>& bytes,std::size_t offset,unsigned bits,std::uint64_t value,Endian endian){
        auto m=mask(bits);require((value&~m)==0,"field write width");auto size=bits/8;require(offset<=bytes.size()&&size<=bytes.size()-offset,"field write range");
        require(endian==Endian::Little||endian==Endian::Big,"unknown endian");for(unsigned n=0;n<size;++n)bytes[offset+n]=static_cast<std::uint8_t>(value>>(8*(endian==Endian::Little?n:size-1-n)));
    }
};
inline void transform_window(std::vector<std::uint8_t>& payload,std::size_t offset,std::size_t count,std::uint32_t seed,bool decode=false){
    require(offset<=payload.size()&&count<=payload.size()-offset,"operand window range");
    if(!count)return;
    FieldLayout layout{(seed&2)?Endian::Big:Endian::Little,(seed&1)?Direction::Backward:Direction::Forward};
    auto state=KeyTransition::widen(seed);auto output=payload;
    for(auto field:layout.fields(count)){
        auto value=FieldLayout::read(payload,offset+field.offset,field.bits,decode?layout.endian:Endian::Little);
        auto transformed=FieldCodecSpec::from_state(field.bits,state).apply(value,decode);auto cipher=decode?value:transformed;
        FieldLayout::write(output,offset+field.offset,field.bits,transformed,decode?Endian::Little:layout.endian);
        state=KeyTransition::field(state,cipher,field.bits);
    }
    payload=std::move(output);
}
inline void crypt_stream(std::vector<std::uint8_t>& payload,std::uint32_t master){
    for(std::size_t at=0;at<payload.size();++at){auto key=master^(static_cast<std::uint32_t>(at)*kMasterMix);payload[at]^=static_cast<std::uint8_t>(key>>((at%4)*8));}
}
} // namespace catprotect::codec
