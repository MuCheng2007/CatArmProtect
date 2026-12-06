// SPDX-License-Identifier: GPL-3.0-only
#include "myvmp/runtime/aarch64.hpp"
#include "myvmp/vm/multi_vm.hpp"
#include "codec/field.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
using namespace myvmp;
static ir::Program program(unsigned kind){
    ir::Program p;
    if(kind==0){p.add_imm(0,0,7);p.return_reg(0);}
    if(kind==1){p.compare_imm(0,7);p.branch_if(ir::Condition::Hi,4);p.add_imm(0,0,3);p.return_reg(0);p.xor_imm(0,0,255);p.return_reg(0);}
    if(kind==2){p.load_imm(1,0);p.compare_imm(0,0);p.branch_if(ir::Condition::Eq,8);p.add_reg_shifted(1,1,0,ir::ShiftKind::Lsl,0);p.sub_imm(0,0,1);p.compare_imm(0,0);p.branch_if(ir::Condition::Ne,3);p.move_reg(0,1);p.return_reg(0);}
    if(kind==3){p.compare_imm(0,0);p.branch_if(ir::Condition::Eq,6);p.sub_imm(0,0,1);p.call_vm(0);p.add_imm(0,0,1);p.return_reg(0);p.load_imm(0,3);p.return_reg(0);}
    if(kind==4){p.branch_reg_zero(0,true,5);p.call_vm(8);p.add_imm(0,0,4);p.return_reg(0);p.no_op();p.call_vm(10);p.add_imm(0,0,7);p.return_reg(0);p.add_imm(0,0,11);p.return_reg(0);p.add_imm(0,0,13);p.return_reg(0);}
    if(kind==5){p.load_address(0,0x100048);p.return_reg(0);}
    p.validate();return p;
}
static void write(const std::filesystem::path& path,const std::vector<std::uint8_t>& data){std::ofstream f(path,std::ios::binary);f.write(reinterpret_cast<const char*>(data.data()),data.size());if(!f)throw std::runtime_error("write fixture");}
int main(int argc,char**argv){try{
    if(argc!=2){return 2;}
    std::filesystem::path out=argv[1];std::ofstream rows(out/"images.tsv");unsigned number=0,cross=0;
    for(unsigned seed:{1u,7u,0x12345678u,0xffffffffu})for(unsigned kind=0;kind<6;++kind){
        auto p=program(kind);auto image=bytecode::encode(p,{.key=seed^0xa5a5c0deu,.profile=bytecode::profile_from_seed(seed),.diversify_immediates=true,.diversification_seed=seed,.shuffle_blocks=true});
        for(unsigned relocation=0;relocation<(kind==5?2u:1u);++relocation){
            runtime::Aarch64RuntimeContext context=kind==5?runtime::Aarch64RuntimeContext{.function_va=0x100000,.payload_va=relocation?0x4000000u:0x200000u}:runtime::Aarch64RuntimeContext{};
            auto blob=runtime::build_aarch64_runtime_payload(image,context);auto name="image-"+std::to_string(number++)+".bin";write(out/name,blob);
            auto info=runtime::aarch64_runtime_codec_layout(image);rows<<name<<'\t'<<kind<<'\t'<<context.function_va<<'\t'<<context.payload_va<<"\t0\n";
            if(kind==0&&seed==1){
                auto offset=runtime::aarch64_runtime_bytecode_offset(image);auto code=runtime::aarch64_runtime_layout(image).code_size;
                auto changed=blob;changed[offset-info.bitmap_bytes]&=0xfe;write(out/"bad-bitmap.bin",changed);
                changed=blob;changed[offset-info.bitmap_bytes-4]^=1;write(out/"bad-format.bin",changed);
                auto raw=bytecode::decode_payload(image);auto slot=raw[0]^image.profile.dispatcher_xor_key;
                changed=blob;changed[code+32+image.blocks.size()*4+slot]=255;write(out/"bad-window.bin",changed);
            }
            if(kind==1&&seed==1){
                auto raw=bytecode::decode_payload(image);bool changed=false;
                for(std::size_t pc=0;pc<raw.size();){auto op=image.profile.logical(raw[pc]);if(auto at=bytecode::control_target_offset(op)){bytecode::write_u32_le(raw,pc+*at,1);changed=true;break;}pc+=1+bytecode::operand_size(op);}
                if(!changed)throw std::runtime_error("no edge to corrupt");
                auto tampered=image;auto encoded=raw;bytecode::crypt_payload(encoded,image.key);tampered.bytes.resize(5);tampered.bytes.insert(tampered.bytes.end(),encoded.begin(),encoded.end());
                bool refused=false;try{runtime::build_aarch64_runtime_payload(tampered);}catch(const std::invalid_argument&){refused=true;}if(!refused)throw std::runtime_error("builder accepted interior target");
                for(std::size_t pc=0;pc<raw.size();){auto op=image.profile.logical(raw[pc]);auto count=bytecode::operand_size(op);catprotect::codec::transform_window(raw,pc+1,count,catprotect::codec::KeyTransition::entry(image.key,pc,raw[pc]));pc+=1+count;}
                catprotect::codec::crypt_stream(raw,image.key);auto key=image.key^catprotect::codec::kBlockInitial;
                for(std::size_t n=0;n<image.blocks.size();++n){if(n)key=catprotect::codec::KeyTransition::block(key,n);const auto& block=image.blocks[n];for(std::size_t k=0;k<block.payload_size;++k)raw[block.payload_offset+k]^=static_cast<std::uint8_t>(key>>((k%4)*8));}
                auto bad=blob;auto offset=runtime::aarch64_runtime_bytecode_offset(image);std::copy(raw.begin(),raw.end(),bad.begin()+offset);write(out/"bad-target.bin",bad);
            }
        }
        if(kind>=1&&kind<=4&&(seed==1||seed==7)){
            auto sibling=vm::encode_sibling(p,{.primary_seed=seed,.secondary_seed=seed+0x10000,.partition_seed=seed^0x98765432,.key=seed^0x5a5a1234});
            auto blob=runtime::build_aarch64_runtime_payload(sibling);auto name="image-"+std::to_string(number++)+".bin";write(out/name,blob);
            cross+=sibling.partition.bridges.size();rows<<name<<'\t'<<kind<<"\t0\t0\t"<<sibling.partition.bridges.size()<<'\n';
        }
    }
    if(!cross)throw std::runtime_error("no cross-profile edges tested");
    std::cout<<"A10_STATE_IMAGES_PASS images="<<number<<" cross_profile_edges="<<cross<<" builder_bad_target_refused=1\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
