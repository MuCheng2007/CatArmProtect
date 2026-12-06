// SPDX-License-Identifier: GPL-3.0-only
#define main a10_builder_main
#include "a10_state_builder.cpp"
#undef main
static void put32(std::vector<std::uint8_t>& b,std::size_t at,std::uint32_t v){for(unsigned n=0;n<4;++n)b.at(at+n)=v>>(n*8);}
int main(int argc,char**argv){try{
    if(argc!=2)return 2;
    std::filesystem::path out=argv[1];std::ofstream rows(out/"matrix.tsv"),faults(out/"faults.tsv");unsigned count=0,failures=0;
    for(unsigned key=0;key<8;++key)for(unsigned kind=0;kind<6;++kind){
        auto p=program(kind);if(kind==0){p=ir::Program{};for(unsigned i=0;i<4;++i)p.no_op();p.add_imm(0,0,7);p.return_reg(0);}
        auto image=bytecode::encode(p,{.key=0xabc01000u+key,.profile=bytecode::profile_from_seed(7),.diversify_immediates=true,.diversification_seed=key+1,.shuffle_blocks=true});
        auto layout=runtime::aarch64_runtime_layout(image);
        if(layout.role!=key/2||layout.threaded!=bool(key&1)||layout.banks!=4)throw std::runtime_error("matrix layout selection");
        for(unsigned relocation=0;relocation<(kind==5?2u:1u);++relocation){
            auto context=kind==5?runtime::Aarch64RuntimeContext{.function_va=0x100000,.payload_va=relocation?0x4000000u:0x200000u}:runtime::Aarch64RuntimeContext{};
            auto blob=runtime::build_aarch64_runtime_payload(image,context);auto name="image-"+std::to_string(count++)+".bin";write(out/name,blob);
            rows<<name<<'\t'<<kind<<'\t'<<context.function_va<<'\t'<<context.payload_va<<'\t'<<key<<"\t0\n";
            if(kind==0){
                unsigned banks=0;for(auto r:layout.instructions)banks|=1u<<(r.pc&3);if(banks!=15)throw std::runtime_error("missing live banks");
                if(layout.threaded){
                    auto info=runtime::aarch64_runtime_codec_layout(image);auto controls=runtime::aarch64_runtime_bytecode_offset(image)-info.bitmap_bytes-4-(image.bytes.size()-5)*8;
                    for(unsigned post=0;post<2;++post){auto found=std::find_if(layout.instructions.begin(),layout.instructions.end(),[&](auto r){return bool(r.pc&4)==bool(post);});if(found==layout.instructions.end())throw std::runtime_error("missing live pre/post record");
                        auto bad=blob;put32(bad,controls+found->pc*8+post*4,0);auto f="fault-"+std::to_string(failures++)+".bin";write(out/f,bad);faults<<f<<"\t"<<key<<"\t"<<(post?"post":"pre")<<'\n';}
                    auto unused=blob;std::fill(unused.begin()+layout.table,unused.begin()+layout.table+4096,0);auto f="image-"+std::to_string(count++)+".bin";write(out/f,unused);rows<<f<<"\t0\t0\t0\t"<<key<<"\t1\n";
                    if(layout.tails.empty())throw std::runtime_error("threaded handler tails missing");
                }else for(unsigned bank=0;bank<4;++bank){auto bad=blob;std::fill(bad.begin()+layout.table+bank*1024,bad.begin()+layout.table+(bank+1)*1024,0);auto f="fault-"+std::to_string(failures++)+".bin";write(out/f,bad);faults<<f<<'\t'<<key<<"\tbank"<<bank<<'\n';}
            }
        }
        if(kind>=1&&kind<=4){auto sibling=vm::encode_sibling(p,{.primary_seed=7,.secondary_seed=65543,.partition_seed=key+19,.key=0xabc01000u+key});auto blob=runtime::build_aarch64_runtime_payload(sibling);auto name="image-"+std::to_string(count++)+".bin";write(out/name,blob);rows<<name<<'\t'<<kind<<"\t0\t0\t"<<key<<"\t0\n";}
    }
    std::cout<<"A11_MATRIX_IMAGES_PASS images="<<count<<" faults="<<failures<<" layouts=8\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
