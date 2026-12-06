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

extern "C" std::uint64_t checked_call(void*,std::uint64_t);
asm(R"(
.text
.global checked_call
.type checked_call,%function
checked_call:
sub sp,sp,#112
stp x19,x20,[sp]
stp x21,x22,[sp,#16]
stp x23,x24,[sp,#32]
stp x25,x26,[sp,#48]
stp x27,x28,[sp,#64]
stp x29,x30,[sp,#80]
str x18,[sp,#96]
.irp n,18,19,20,21,22,23,24,25,26,27,28,29
mov x\n,#\n
.endr
mov x16,x0
mov x0,x1
blr x16
.irp n,18,19,20,21,22,23,24,25,26,27,28,29
cmp x\n,#\n
b.ne 1f
.endr
b 2f
1: mov x0,#-1
2:
ldr x18,[sp,#96]
ldp x19,x20,[sp]
ldp x21,x22,[sp,#16]
ldp x23,x24,[sp,#32]
ldp x25,x26,[sp,#48]
ldp x27,x28,[sp,#64]
ldp x29,x30,[sp,#80]
add sp,sp,#112
ret
.size checked_call,.-checked_call
)");

int main(int argc,char**argv){
    if(argc!=4)return 2;
    std::ifstream file(argv[1],std::ios::binary);std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(file)),{});if(data.empty())return 3;
    unsigned kind=std::stoul(argv[2]),checks=0;auto trace_at=std::stoull(argv[3]);std::uint64_t transitions=0;
    for(unsigned placement=0;placement<2;++placement){
        auto size=(data.size()+8191)&~std::size_t(4095);auto* memory=static_cast<char*>(mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));if(memory==MAP_FAILED)return 4;
        auto* code=memory+placement*4096;auto traced=data;
        if(trace_at){auto pointer=reinterpret_cast<std::uint64_t>(&transitions);for(unsigned n=0;n<8;++n)traced.at(trace_at+n)=pointer>>(n*8);}
        std::copy(traced.begin(),traced.end(),reinterpret_cast<std::uint8_t*>(code));__builtin___clear_cache(code,code+data.size());if(mprotect(memory,size,PROT_READ|PROT_EXEC))return 5;
        auto fn=reinterpret_cast<std::uint64_t(*)(std::uint64_t,std::uint64_t*)>(code);
        for(unsigned n=0;n<128;++n){std::uint64_t x=n%32,expected=0,cell=0x12345678;
            if(kind==0)expected=x>7?(((x+7)^255)+3):x;
            if(kind==1)for(unsigned i=1;i<=x;++i)expected+=((i+7)^255);
            if(kind==2){expected=3;for(unsigned i=0;i<x;++i)expected=(expected+7)^255;}
            if(kind==3)expected=((((x+(x?11:13))^31)+7)^255);
            if(kind==4)expected=reinterpret_cast<std::uint64_t>(code)-0x100000+0x48;
            auto got=fn(x,&cell);if(got!=expected||(kind==0&&cell!=(x>7?((x+7)^255):x))){std::cerr<<"kind="<<kind<<" input="<<x<<" got="<<got<<" expected="<<expected<<'\n';return 7;}
            ++checks;
        }
        // ABI sentinel call uses the no-memory case and verifies x18..x29/return/SP.
        if(kind==2){auto result=checked_call(code,3);auto expected=3u;for(unsigned i=0;i<3;++i)expected=(expected+7)^255;if(result!=expected)return 8;}
        munmap(memory,size);
    }
    if(trace_at&&!transitions)return 9;
    std::cout<<"A12_FUSION_NATIVE_PASS checks="<<checks<<" transitions="<<transitions<<" placements=2\n";return 0;
}
