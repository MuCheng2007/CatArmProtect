// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE 1
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <vector>
#include <algorithm>
#include <signal.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
static void trap(int,siginfo_t*,void* c){auto pc=static_cast<ucontext_t*>(c)->uc_mcontext.pc;_exit(*reinterpret_cast<std::uint32_t*>(pc)==0xd43800c0?77:78);}
int main(int argc,char**argv){
    if(argc!=5&&argc!=6)return 2;
    std::ifstream file(argv[1],std::ios::binary);std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(file)),{});if(data.empty())return 3;
    if(argc==6){struct sigaction action{};action.sa_sigaction=trap;action.sa_flags=SA_SIGINFO;sigaction(SIGTRAP,&action,nullptr);}
    unsigned kind=std::stoul(argv[2]);auto function=std::stoull(argv[3]),payload=std::stoull(argv[4]);unsigned checks=0;
    for(unsigned placement=0;placement<2;++placement){
        auto size=(data.size()+8191)&~std::size_t(4095);auto* memory=static_cast<char*>(mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));if(memory==MAP_FAILED)return 4;
        auto* code=memory+placement*4096;std::copy(data.begin(),data.end(),reinterpret_cast<std::uint8_t*>(code));__builtin___clear_cache(code,code+data.size());
        if(mprotect(memory,size,PROT_READ|PROT_EXEC)){return 5;}
        auto fn=reinterpret_cast<std::uint64_t(*)(std::uint64_t)>(code);
        for(unsigned n=0;n<128;++n){std::uint64_t x=n%32,expected=0;
            switch(kind){case 0:expected=x+7;break;case 1:expected=x>7?(x^255):x+3;break;case 2:expected=x*(x+1)/2;break;case 3:expected=x+3;break;case 4:expected=x?x+15:20;break;case 5:expected=reinterpret_cast<std::uint64_t>(code)+function-payload+0x48;break;default:return 6;}
            auto got=fn(argc==6?31:x);if(got!=expected){std::cerr<<"kind="<<kind<<" input="<<x<<" got="<<got<<" expected="<<expected<<'\n';return 7;}++checks;
        }munmap(memory,size);
    }std::cout<<"A10_STATE_NATIVE_PASS checks="<<checks<<" placements=2\n";return 0;
}
