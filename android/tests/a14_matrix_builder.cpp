// SPDX-License-Identifier: GPL-3.0-only
#include "myvmp/runtime/aarch64.hpp"
#include "myvmp/arm64/decoder.hpp"
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <cstring>
static std::vector<std::uint32_t> words(const std::filesystem::path& path){
    std::ifstream f(path,std::ios::binary);std::vector<char> b((std::istreambuf_iterator<char>(f)),{});
    if(b.empty()||b.size()%4)throw std::runtime_error("invalid input");
    std::vector<std::uint32_t> w(b.size()/4);std::memcpy(w.data(),b.data(),b.size());return w;
}
int main(int argc,char**argv){
    if(argc!=3)return 2;
    const std::filesystem::path out=argv[1];auto count=std::stoul(argv[2]);
    auto negative=words(out/"negative.bin");
    for(auto w:negative)if(myvmp::arm64::Decoder{}.decode(w)){std::cerr<<"unexpected decode "<<std::hex<<w<<'\n';return 3;}
    for(unsigned i=0;i<count;++i){
        myvmp::ir::Program p;
        try{p=myvmp::arm64::Lifter{}.lift(words(out/("original-"+std::to_string(i)+".bin")));}
        catch(const std::exception&e){std::cerr<<"op="<<i<<' '<<e.what()<<'\n';return 4;}
        for(unsigned key=0;key<8;++key){
            auto image=myvmp::bytecode::encode(p,{.key=0xabc01000u+key,.profile=myvmp::bytecode::profile_from_seed(7+key)});
            auto blob=myvmp::runtime::build_aarch64_runtime_payload(image);
            std::ofstream f(out/("image-"+std::to_string(i)+"-"+std::to_string(key)+".bin"),std::ios::binary);
            f.write(reinterpret_cast<const char*>(blob.data()),blob.size());
        }
    }
    std::cout<<"A14_MATRIX_BUILD_PASS images="<<count*8<<" negatives="<<negative.size()<<'\n';
}
