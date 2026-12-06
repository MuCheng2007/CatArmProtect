// SPDX-License-Identifier: GPL-3.0-only
#include "myvmp/runtime/aarch64.hpp"
#include "myvmp/arm64/decoder.hpp"
#include "myvmp/vm/multi_vm.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
int main(int argc,char**argv){if(argc!=2)return 2;std::filesystem::path out=argv[1];std::ofstream rows(out/"images.tsv");for(auto word:{0x1e612000u,0x1e612010u,0x1e212000u,0x1e212010u}){auto d=myvmp::arm64::Decoder{}.decode(word);if(!d||d->imm!=((word>>4)&1))return 3;auto p=myvmp::arm64::Lifter{}.lift(std::vector<std::uint32_t>{word,0xd65f03c0u});if(p.instructions()[0].imm!=d->imm)return 4;}
for(unsigned key=0;key<8;++key)for(unsigned kind=0;kind<9;++kind){myvmp::ir::Program p;p.vector_load(0,0,0);p.vector_load(1,1,0);
 if(kind==0)p.fp_add64(0,0,1);if(kind==1)p.fp_div32(0,0,1);
 if(kind==8){p.load_imm(4,7);p.fp_add64(0,0,1);p.sub_imm(4,4,1);p.compare_imm(4,0);p.branch_if(myvmp::ir::Condition::Ne,3);}
 if(kind>=2&&kind<=5){if(kind<4)p.fp_compare64(0,1,kind&1);else p.fp_compare32(0,1,kind&1);p.load_imm(3,1);p.load_imm(4,0);p.select(3,3,4,myvmp::ir::Condition::Vs);p.store_mem(3,2,0,8);}else{if(kind==6)p.vector_binary(0,0,1,myvmp::ir::VectorBinaryKind::Add,1);if(kind==7)p.vector_binary(0,0,1,myvmp::ir::VectorBinaryKind::Xor,1);p.vector_store(0,2,0);}p.return_reg(0);
 auto image=myvmp::bytecode::encode(p,{.key=0xabc01000u+key,.profile=myvmp::bytecode::profile_from_seed(7)});auto blob=myvmp::runtime::build_aarch64_runtime_payload(image);
 if(kind==8){auto sibling=myvmp::vm::encode_sibling(p,{.primary_seed=7+key,.secondary_seed=71+key,.partition_seed=19,.key=0xabc01000u+key});if(sibling.partition.bridges.empty())return 5;blob=myvmp::runtime::build_aarch64_runtime_payload(sibling);}
 auto name="image-"+std::to_string(key)+"-"+std::to_string(kind)+".bin";std::ofstream f(out/name,std::ios::binary);f.write(reinterpret_cast<const char*>(blob.data()),blob.size());rows<<name<<'\t'<<kind<<'\n';}std::cout<<"A14_FP_IMAGES_PASS images=72 sibling_fp_loops=8\n";}
