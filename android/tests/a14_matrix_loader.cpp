// SPDX-License-Identifier: GPL-3.0-only
#include <array>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <vector>
#include <cstring>
#include <iostream>
#include <filesystem>
#include <sys/mman.h>
using Block=std::array<std::uint64_t,2>;
using Output=std::array<std::uint64_t,9>;
using Fn=void(*)(const Block*,const Block*,const Block*,Output*,std::uint64_t);
struct Image{
    void* p;std::size_t size;
    explicit Image(const std::filesystem::path& file){std::ifstream f(file,std::ios::binary);std::vector<char>b((std::istreambuf_iterator<char>(f)),{});size=(b.size()+4095)&~std::size_t(4095);p=mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(p==MAP_FAILED)throw std::runtime_error("mmap");std::memcpy(p,b.data(),b.size());__builtin___clear_cache((char*)p,(char*)p+b.size());if(mprotect(p,size,PROT_READ|PROT_EXEC))throw std::runtime_error("mprotect");}
    ~Image(){munmap(p,size);}
    Fn fn()const{return reinterpret_cast<Fn>(p);}
};
static void context(std::uint64_t cr){asm volatile("msr fpcr,%0\nmsr fpsr,xzr"::"r"(cr):"memory");}
int main(int argc,char**argv){
    if(argc!=3)return 2;
    const std::filesystem::path out=argv[1];unsigned count=std::stoul(argv[2]);std::uint64_t checks=0;
    const std::uint64_t values[]={0,0x8000000000000000ull,1,0x000fffffffffffffull,0x0010000000000000ull,0x3ff0000000000000ull,0x3ff0000000000001ull,0x7fefffffffffffffull,0x7ff0000000000000ull,0xfff0000000000000ull,0x7ff8000000000001ull,0x7ff0000000000001ull,0x3f800000,0x3f800001,0x7f800000,0x7fc00001,0x7f800001,0x007fffff,0x7f7fffff};
    std::uint64_t oldcr,oldsr;asm volatile("mrs %0,fpcr\nmrs %1,fpsr":"=r"(oldcr),"=r"(oldsr));
    for(unsigned op=0;op<count;++op){
        std::cerr<<"matrix op="<<op<<'\n';
        Image original(out/("original-"+std::to_string(op)+".bin"));
        for(unsigned key=0;key<8;++key){Image protected_image(out/("image-"+std::to_string(op)+"-"+std::to_string(key)+".bin"));
            for(unsigned control=0;control<16;++control)for(unsigned i=0;i<std::size(values);++i)for(unsigned j=0;j<std::size(values);++j){
                std::uint64_t cr=(std::uint64_t(control&3)<<22)|(std::uint64_t((control>>2)&1)<<24)|(std::uint64_t(control>>3)<<25);
                Block a{values[i],values[(i+7)%std::size(values)]},b{values[j],values[(j+11)%std::size(values)]},c{values[(i+j)%std::size(values)],values[(i+j+3)%std::size(values)]};Output expected{},actual{};
                // System-register writes use architectural control/status fields only.
                auto integer=op==count-4?cr:op==count-3?std::uint64_t(0x0800009f):values[i];
                context(cr);original.fn()(&a,&b,&c,&expected,integer);context(cr);protected_image.fn()(&a,&b,&c,&actual,integer);
                if(actual!=expected){std::cerr<<"op="<<op<<" key="<<key<<" control="<<control<<" i="<<i<<" j="<<j<<'\n';for(unsigned n=0;n<actual.size();++n)std::cerr<<n<<' '<<std::hex<<actual[n]<<' '<<expected[n]<<'\n';return 5;}
                ++checks;
            }
        }
    }
    asm volatile("msr fpcr,%0\nmsr fpsr,%1"::"r"(oldcr),"r"(oldsr));std::cout<<"A14_MATRIX_NATIVE_PASS checks="<<checks<<" exact_bits_fpsr_fpcr_nzcv=1\n";
}
