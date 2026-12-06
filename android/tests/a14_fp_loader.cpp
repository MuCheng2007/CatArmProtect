// SPDX-License-Identifier: GPL-3.0-only
#include <array>
#include <cstdint>
#include <fstream>
#include <vector>
#include <iterator>
#include <cstring>
#include <iostream>
#include <sys/mman.h>
using Block=std::array<std::uint64_t,2>;
static std::uint64_t status(){std::uint64_t x;asm volatile("mrs %0,fpsr":"=r"(x));return x;}
static void context(std::uint64_t x){asm volatile("msr fpcr,%0\nmsr fpsr,xzr"::"r"(x):"memory");}
static void reference(unsigned kind,const Block&a,const Block&b,Block&out){
#define EXEC(op) asm volatile("ldr q0,[%0]\nldr q1,[%1]\n" op "\nstr q0,[%2]"::"r"(&a),"r"(&b),"r"(&out):"v0","v1","memory","cc")
 if(kind==0){EXEC("fadd d0,d0,d1");}if(kind==1){EXEC("fdiv s0,s0,s1");}if(kind==6){EXEC("add v0.16b,v0.16b,v1.16b");}if(kind==7){EXEC("eor v0.16b,v0.16b,v1.16b");}
 if(kind==8){EXEC("fadd d0,d0,d1\nfadd d0,d0,d1\nfadd d0,d0,d1\nfadd d0,d0,d1\nfadd d0,d0,d1\nfadd d0,d0,d1\nfadd d0,d0,d1");}
#define CMP(op) asm volatile("ldr q0,[%0]\nldr q1,[%1]\n" op "\ncset x9,vs\nstr x9,[%2]"::"r"(&a),"r"(&b),"r"(&out):"x9","v0","v1","memory","cc")
 if(kind==2){CMP("fcmp d0,d1");}if(kind==3){CMP("fcmpe d0,d1");}if(kind==4){CMP("fcmp s0,s1");}if(kind==5){CMP("fcmpe s0,s1");}
}
int main(int argc,char**argv){if(argc!=3)return 2;std::ifstream f(argv[1],std::ios::binary);std::vector<char> bytes((std::istreambuf_iterator<char>(f)),{});auto size=(bytes.size()+4095)&~std::size_t(4095);void* code=mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(code==MAP_FAILED)return 3;std::memcpy(code,bytes.data(),bytes.size());__builtin___clear_cache((char*)code,(char*)code+bytes.size());if(mprotect(code,size,PROT_READ|PROT_EXEC))return 4;
 const std::uint64_t d[]={0,0x8000000000000000ull,1,0x000fffffffffffffull,0x0010000000000000ull,0x3ff0000000000000ull,0x3ff0000000000001ull,0x7fefffffffffffffull,0x7ff0000000000000ull,0xfff0000000000000ull,0x7ff8000000000001ull,0x7ff0000000000001ull};
 const std::uint64_t s[]={0,0x80000000,1,0x007fffff,0x00800000,0x3f800000,0x3f800001,0x7f7fffff,0x7f800000,0xff800000,0x7fc00001,0x7f800001};unsigned kind=std::stoul(argv[2]),checks=0;std::uint64_t oldcr,oldsr;asm volatile("mrs %0,fpcr\nmrs %1,fpsr":"=r"(oldcr),"=r"(oldsr));
 for(unsigned control=0;control<16;++control)for(unsigned i=0;i<12;++i)for(unsigned j=0;j<12;++j){auto cr=(std::uint64_t(control&3)<<22)|(std::uint64_t((control>>2)&1)<<24)|(std::uint64_t(control>>3)<<25);bool narrow=kind==1||kind==4||kind==5;Block a{narrow?s[i]:d[i],0x0102030405060708ull},b{narrow?s[j]:d[j],0xff00ff00ff00ff00ull},expected{},actual{};context(cr);reference(kind,a,b,expected);auto expected_status=status();context(cr);reinterpret_cast<void(*)(const Block*,const Block*,Block*)>(code)(&a,&b,&actual);auto actual_status=status();std::uint64_t actual_cr;asm volatile("mrs %0,fpcr":"=r"(actual_cr));if(actual!=expected||expected_status!=actual_status||actual_cr!=cr){std::cerr<<"kind="<<kind<<" control="<<control<<" i="<<i<<" j="<<j<<" fpsr="<<actual_status<<" expected="<<expected_status<<'\n';return 5;}++checks;}
 asm volatile("msr fpcr,%0\nmsr fpsr,%1"::"r"(oldcr),"r"(oldsr));munmap(code,size);std::cout<<"A14_FP_NATIVE_PASS checks="<<checks<<" fpsr=exact fpcr=preserved\n";}
