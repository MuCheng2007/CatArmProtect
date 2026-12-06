// SPDX-License-Identifier: GPL-3.0-only
#include "myvmp/runtime/aarch64.hpp"
#include "myvmp/arm64/decoder.hpp"
#include <filesystem>
#include <fstream>
#include <iterator>
#include <cstring>
#include <iostream>
int main(int argc,char**argv){
 if(argc!=3)return 2;
 const std::filesystem::path out=argv[1];unsigned count=std::stoul(argv[2]);
 for(unsigned i=0;i<count;++i){
  std::ifstream f(out/("original-"+std::to_string(i)+".bin"),std::ios::binary);std::vector<char>b((std::istreambuf_iterator<char>(f)),{});std::vector<std::uint32_t>w(b.size()/4);std::memcpy(w.data(),b.data(),b.size());
  auto p=myvmp::arm64::Lifter{}.lift(w);
  for(unsigned key=0;key<8;++key){auto image=myvmp::bytecode::encode(p,{.key=0xabc01000u+key,.profile=myvmp::bytecode::profile_from_seed(7+key)});auto blob=myvmp::runtime::build_aarch64_runtime_payload(image);std::ofstream target(out/("image-"+std::to_string(i)+"-"+std::to_string(key)+".bin"),std::ios::binary);target.write(reinterpret_cast<const char*>(blob.data()),blob.size());}
 }
 std::cout<<"A15_MATRIX_BUILD_PASS images="<<count*8<<'\n';
}
