// SPDX-License-Identifier: GPL-3.0-only
#include "myvmp/runtime/aarch64.hpp"
#include "myvmp/vm/multi_vm.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
using namespace myvmp;
static ir::Program program(unsigned kind){ir::Program p;
    if(kind==0){p.compare_imm(0,7);p.add_imm(2,0,7);p.xor_imm(2,2,255);p.select(2,2,0,ir::Condition::Hi);p.store_mem(2,1,0,8);p.branch_if(ir::Condition::Hi,8);p.load_mem(0,1,0,8);p.return_reg(0);p.load_mem(0,1,0,8);p.add_imm(0,0,3);p.return_reg(0);}
    if(kind==1){p.load_imm(1,0);p.compare_imm(0,0);p.branch_if(ir::Condition::Eq,10);p.add_imm(2,0,7);p.xor_imm(2,2,255);p.add_reg_shifted(1,1,2,ir::ShiftKind::Lsl,0);p.sub_imm(0,0,1);p.compare_imm(0,0);p.branch_if(ir::Condition::Ne,3);p.move_reg(0,1);p.return_reg(0);}
    if(kind==2){p.compare_imm(0,0);p.branch_if(ir::Condition::Eq,8);p.sub_imm(0,0,1);p.call_vm(0);p.add_imm(0,0,7);p.xor_imm(0,0,255);p.return_reg(0);p.no_op();p.load_imm(0,3);p.return_reg(0);}
    if(kind==3){p.branch_reg_zero(0,true,5);p.call_vm(10);p.add_imm(0,0,7);p.xor_imm(0,0,255);p.return_reg(0);p.call_vm(13);p.add_imm(0,0,7);p.xor_imm(0,0,255);p.return_reg(0);p.no_op();p.add_imm(0,0,11);p.xor_imm(0,0,31);p.return_reg(0);p.add_imm(0,0,13);p.xor_imm(0,0,31);p.return_reg(0);}
    if(kind==4){p.branch_reg_zero(0,true,1);p.load_address(0,0x100048);p.return_reg(0);}
    p.validate();return p;
}
int main(int argc,char**argv){try{if(argc!=2)return 2;std::filesystem::path out=argv[1];std::ofstream rows(out/"images.tsv");unsigned count=0;
    for(unsigned variant=0;variant<5;++variant){ir::Program p;
        if(variant==0)p.add_imm_set_flags(0,0,7);else p.add_imm(variant==1?31:0,0,7);
        if(variant==2)p.compare_imm(0,3);
        if(variant==3)p.branch_reg_zero(0,true,2);
        p.xor_imm(variant==1?31:0,variant==4?1:variant==1?31:0,255);p.return_reg(0);
        auto image=bytecode::encode(p,{.native_fusion=true});auto raw=bytecode::decode_payload(image);
        for(std::size_t pc=0;pc<raw.size();){auto op=image.profile.logical(raw[pc]);if(op==bytecode::Opcode::FusedAddXor64)throw std::runtime_error("unsafe pair fused");pc+=1+bytecode::operand_size(op);}
    }
    for(unsigned key=0;key<8;++key)for(unsigned kind=0;kind<5;++kind)for(bool fusion:{false,true})for(bool sibling:{false,true}){
        auto p=program(kind);runtime::Aarch64RuntimeContext context=kind==4?runtime::Aarch64RuntimeContext{.function_va=0x100000,.payload_va=0x200000}:runtime::Aarch64RuntimeContext{};
        bytecode::Image image;vm::SiblingVmImage multi;
        if(sibling){multi=vm::encode_sibling(p,{.primary_seed=7,.secondary_seed=65543,.partition_seed=key+19,.key=0xabc01000u+key,.native_fusion=fusion});image=multi.image;}
        else image=bytecode::encode(p,{.key=0xabc01000u+key,.profile=bytecode::profile_from_seed(7),.diversify_immediates=true,.diversification_seed=key+1,.shuffle_blocks=true,.native_fusion=fusion});
        auto layout=sibling?runtime::aarch64_runtime_layout(multi):runtime::aarch64_runtime_layout(image);
        unsigned fused=0;for(auto h:layout.handlers)fused+=h.logical==0x1d;
        if((kind<4&&fusion&&!fused)||(!fusion&&fused))throw std::runtime_error("native fusion did not materialize");
        auto blob=sibling?runtime::build_aarch64_runtime_payload(multi,context):runtime::build_aarch64_runtime_payload(image,context);
        auto name="image-"+std::to_string(count++)+".bin";std::ofstream f(out/name,std::ios::binary);f.write(reinterpret_cast<const char*>(blob.data()),blob.size());
        rows<<name<<'\t'<<kind<<'\t'<<key<<'\t'<<fusion<<'\t'<<sibling<<'\t'<<(sibling?layout.code_size+32+image.blocks.size()*8+1160:0)<<'\t'<<fused<<'\n';
    }std::cout<<"A12_FUSION_IMAGES_PASS images="<<count<<"\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
