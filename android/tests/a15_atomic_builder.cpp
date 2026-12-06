// SPDX-License-Identifier: GPL-3.0-only
#include "myvmp/runtime/aarch64.hpp"
#include <filesystem>
#include <fstream>
int main(int argc,char**argv){if(argc!=2)return 2;std::filesystem::path out=argv[1];std::ofstream rows(out/"images.tsv");for(unsigned key=0;key<8;++key)for(unsigned cas=0;cas<2;++cas){myvmp::ir::Program p;
 if(!cas){p.load_exclusive(1,0,8,true);p.add_imm(2,1,1);p.store_exclusive(3,2,0,8,true);p.branch_reg_zero(3,false,0);}else{p.load_acquire(1,0,8);p.move_reg(3,1);p.add_imm(2,1,1);p.compare_swap(1,2,0,8,true,true);p.compare_reg(1,3);p.branch_if(myvmp::ir::Condition::Ne,0);}p.return_reg(2);
 auto image=myvmp::bytecode::encode(p,{.key=0xabc01000u+key,.profile=myvmp::bytecode::profile_from_seed(7)});auto blob=myvmp::runtime::build_aarch64_runtime_payload(image);auto name=std::to_string(key)+"-"+std::to_string(cas)+".bin";std::ofstream f(out/name,std::ios::binary);f.write(reinterpret_cast<const char*>(blob.data()),blob.size());rows<<name<<'\n';}}
