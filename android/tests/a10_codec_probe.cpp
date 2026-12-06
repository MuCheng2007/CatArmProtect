// SPDX-License-Identifier: GPL-3.0-only
#include "codec/cfg.hpp"
#include <functional>
#include <iomanip>
#include <iostream>
using namespace catprotect::codec;
static unsigned checks=0;
static void expect(bool ok){require(ok,"codec probe assertion");++checks;}
static void rejects(const std::function<void()>& f){try{f();}catch(const std::invalid_argument&){++checks;return;}throw std::runtime_error("invalid codec accepted");}
static void selftest(){
    for(unsigned bits:{8,16,32,64})for(unsigned n=0;n<4096;++n){
        auto state=UINT64_C(0x9e3779b97f4a7c15)*(n+1),value=(state^(state>>31))&mask(bits);
        auto spec=FieldCodecSpec::from_state(bits,state);auto encoded=spec.apply(value);
        expect(spec.apply(encoded,true)==value);
        expect((update_low(state,value,bits)&~mask(bits))==(state&~mask(bits)));
    }
    for(unsigned value=0;value<256;++value)for(unsigned seed=0;seed<16;++seed){auto spec=FieldCodecSpec::from_state(8,KeyTransition::widen(seed));expect(spec.apply(spec.apply(value),true)==value);}
    rejects([]{mask(24);});rejects([]{rotate(1,64,64);});rejects([]{FieldCodecSpec{8,{{static_cast<StepKind>(99),0}}}.apply(1);});
    rejects([]{FieldCodecSpec{8,{{StepKind::Rotate,8}}}.apply(1);});rejects([]{FieldCodecSpec{8,{}}.apply(256);});
    rejects([]{FieldLayout{static_cast<Endian>(99),Direction::Forward}.fields(1);});
    rejects([]{FieldLayout{Endian::Little,static_cast<Direction>(99)}.fields(1);});
    rejects([]{FieldLayout::read({},0,64,Endian::Little);});
    std::vector<std::uint8_t> original{1,2,3};auto bad=original;
    rejects([&]{transform_window(bad,2,2,1);});expect(bad==original);
    CfgStateContract cfg{7,{{0,3,0},{3,2,1},{5,2,1}},{{0,5,false},{3,0,true}},{{0,3,0},{3,7,1}}};
    expect(cfg.bitmap()==std::vector<std::uint8_t>{0x29});
    rejects([&]{auto b=cfg;b.edges[0].target=4;b.validate();});
    rejects([&]{auto b=cfg;b.blocks[0].end=2;b.validate();});
    rejects([&]{auto b=cfg;b.instructions[1].owner=0;b.validate();});
    rejects([&]{auto b=cfg;b.edges.push_back({5,0,true});b.validate();});
    rejects([&]{auto b=cfg;b.instructions.pop_back();b.validate();});
    std::cout<<"A10_CODEC_SELFTEST_PASS checks="<<checks<<" widths=4 narrow_update=1 cfg=1\n";
}
static std::string hex(const std::vector<std::uint8_t>& bytes){std::ostringstream s;s<<std::hex<<std::setfill('0');for(auto b:bytes)s<<std::setw(2)<<unsigned(b);return s.str();}
static void cases(){for(unsigned bytes:{1,2,3,4,5,7,8,9,14,15,16,31,63})for(std::uint32_t seed:{0u,1u,2u,3u,7u,UINT32_MAX}){
    std::vector<std::uint8_t> data(bytes);for(unsigned n=0;n<bytes;++n)data[n]=static_cast<std::uint8_t>(n*137+bytes*11);
    auto output=data;transform_window(output,0,output.size(),seed);
    std::cout<<seed<<'\t'<<hex(data)<<'\t'<<hex(output)<<'\n';}}
#if defined(__aarch64__)
extern "C" void cp_codec_probe(void*,unsigned,unsigned,unsigned);
static void execute(){
    for(unsigned bytes=0;bytes<64;++bytes)for(unsigned seed=0;seed<256;++seed){
        std::vector<std::uint8_t> data(bytes+16,0xa5);for(unsigned n=0;n<bytes;++n)data[8+n]=static_cast<std::uint8_t>(n*137+bytes*11+seed);
        auto expected=data;transform_window(expected,8,bytes,seed);auto actual=data;
        cp_codec_probe(actual.data()+8,bytes,seed,1);expect(actual==expected);
        cp_codec_probe(actual.data()+8,bytes,seed,0);expect(actual==data);
    }
    std::cout<<"A10_CODEC_AARCH64_PASS windows=16384 transforms=32768 endian=2 direction=2 canaries=1\n";
}
#endif
int main(int argc,char**argv){try{if(argc==2&&std::string(argv[1])=="--selftest")selftest();else if(argc==2&&std::string(argv[1])=="--cases")cases();
#if defined(__aarch64__)
else if(argc==2&&std::string(argv[1])=="--execute")execute();
#endif
else {return 2;}return 0;}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
