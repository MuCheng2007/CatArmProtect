// SPDX-License-Identifier: GPL-3.0-only
#include "codegen/mutation.hpp"
#include <iostream>
#include <functional>
#include <iomanip>
using namespace catprotect::a64;
static unsigned checks=0;
static void expect(bool x){check(x,"mutation probe");++checks;}
static std::vector<std::uint8_t> bytes(std::uint32_t word){std::vector<std::uint8_t> b;for(unsigned n=0;n<4;++n)b.push_back(word>>(8*n));return b;}
static void refuses(std::function<void()> f){try{f();}catch(const std::invalid_argument&){++checks;return;}throw std::runtime_error("invalid mutation accepted");}
static void selftest(){
    for(bool wide:{false,true})for(unsigned rd=0;rd<29;++rd)if(rd!=18)for(unsigned seed=1;seed<=32;++seed){
        auto w=(wide?0x91000000u:0x11000000u)|(4095<<10)|(rd<<5)|rd;auto result=mutate_native(bytes(w),0x100000000,0x100010000,seed);
        expect(result.rewritten==1&&result.rows[0].words==2&&result.code.size()==12);expect(((dispatch_word(result.code,0)>>10)&4095)+((dispatch_word(result.code,4)>>10)&4095)==4095);
    }
    for(auto w:{0x910007ffu,0x91000652u,0xb1001c00u,0xf1001c00u,0xaa1203e0u,0xaa0003f2u}){auto r=mutate_native(bytes(w),0x1000,0x1000,1,true);expect(r.code==bytes(w)&&r.rewritten==0);}
    refuses([]{mutate_native({},0,0,1);});refuses([]{mutate_native(bytes(0xd65f03c0),1,0,1);});refuses([]{mutate_native(bytes(0xd65f03c0),0,4,1,true);});
    refuses([]{mutate_native(bytes(0x14000000),0,UINT64_C(1)<<40,1);});refuses([]{mutate_native(bytes(0x90000000),0,UINT64_C(1)<<40,1);});
    refuses([]{mutate_native(bytes(0x58000000),0,0x1000,1);});refuses([]{mutate_native(bytes(0x98000000),0,0x1000,1);});refuses([]{mutate_native(bytes(0x5400000e),0,0x1000,1);});
    for(auto w:{0x14000001u,0x94000001u,0x34000020u,0xb5000020u,0x36280020u,0x54000020u}){auto r=mutate_native(bytes(w),0x1000,0x2000,3);auto at=r.rows[0].words==2?4:0;expect(pc_operand(dispatch_word(r.code,at),0x2000+at)->target==0x2000+r.rows[0].words*4);}
    std::cout<<"A13_MUTATION_SELFTEST_PASS checks="<<checks<<" all_live=1 nzcv=preserved\n";
}
static void cases(){
    auto line=[](std::uint32_t w,const std::string& asmtext){std::cout<<std::hex<<w<<'\t'<<asmtext<<'\n';};
    for(bool wide:{false,true})for(unsigned rd=0;rd<29;++rd)if(rd!=18){auto prefix=std::string(wide?"x":"w"),r=prefix+std::to_string(rd);auto source=(rd+1)%18;
        auto m=mutate_native(bytes((wide?0xaa0003e0u:0x2a0003e0u)|(source<<16)|rd),0x100000000,0x100000000,7,true);line(dispatch_word(m.code,0),"add "+r+","+prefix+std::to_string(source)+",#0");
        for(unsigned n=1;n<=16;++n){auto imm=(1u<<n)-1;auto m=mutate_native(bytes((wide?0xd2800000u:0x52800000u)|(imm<<5)|rd),0x100000000,0x100000000,7,true);line(dispatch_word(m.code,0),"orr "+r+","+prefix+"zr,#"+std::to_string(imm));}
        auto a=mutate_native(bytes((wide?0x8b000000u:0x0b000000u)|(2u<<16)|(1u<<5)|rd),0x100000000,0x100000000,7,true);line(dispatch_word(a.code,0),"add "+r+","+prefix+"1,"+prefix+"2,"+(wide?"uxtx":"uxtw"));
        for(bool sub:{false,true})for(unsigned imm:{2u,7u,4095u}){auto a=mutate_native(bytes((wide?0x91000000u:0x11000000u)|(sub?0x40000000u:0)|(imm<<10)|(1u<<5)|rd),0x100000000,0x100010000,7);auto first=1+7%(imm-1);line(dispatch_word(a.code,0),std::string(sub?"sub ":"add ")+r+","+prefix+"1,#"+std::to_string(first));line(dispatch_word(a.code,4),std::string(sub?"sub ":"add ")+r+","+r+",#"+std::to_string(imm-first));}
    }
}
int main(int argc,char**argv){try{if(argc==2&&std::string(argv[1])=="--cases")cases();else selftest();return 0;}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
