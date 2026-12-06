// SPDX-License-Identifier: GPL-3.0-only
#include "codegen/entry.hpp"
#include <cstring>
#include <iostream>
#include <sys/mman.h>
using namespace catprotect::a64;
static unsigned checks=0;
template<class F> void rejects(F f){try{f();}catch(const std::invalid_argument&){++checks;return;}throw std::runtime_error("accepted invalid entry");}
static void expect(bool value){if(!value)throw std::runtime_error("entry assertion");++checks;}
static void selftest(){
    constexpr std::uint64_t base=UINT64_C(0x200000000);
    for(auto delta:{-134217728LL,134217724LL})expect(plan_entry(base,base+delta,4,true).kind==EntryKind::Direct);
    for(auto delta:{-134217732LL,134217728LL}){
        expect(plan_entry(base,base+delta,12,true).kind==EntryKind::Page);
        rejects([&]{plan_entry(base,base+delta,8,true);});
    }
    for(auto delta:{-4294967296LL,4294963200LL})expect(plan_entry(base,base+delta,12,true).kind==EntryKind::Page);
    for(auto delta:{-4294971392LL,4294967296LL}){
        rejects([&]{plan_entry(base,base+delta,16,true);});
        expect(plan_entry(base,base+delta,16,false).kind==EntryKind::Absolute);
        rejects([&]{plan_entry(base,base+delta,12,false);});
    }
    for(unsigned reg:{0,8,9,18,29,30,31,255})rejects([&]{page_entry(base,base+0x9000000,reg);});
    for(unsigned reg:{16,17})expect(page_entry(base,base+0x9000124,reg).scratch==int(reg));
    rejects([&]{plan_entry(base+1,base+5,16,true);});
    rejects([&]{plan_entry(base,base+1,16,true);});
    rejects([&]{plan_entry(base,base,2,true);});
    rejects([&]{plan_entry(base,base,0,true);});
    rejects([&]{plan_entry(UINT64_MAX-3,0,8,true);});
    rejects([&]{absolute_entry(3);});
    std::cout<<"A08_ENTRY_SELFTEST_PASS checks="<<checks<<'\n';
}
#if defined(__aarch64__)
struct Triple{std::uint64_t a,b,c;};
static void execute(){
    constexpr std::size_t distance=0x8001000, total=distance+4096;
    auto* area=static_cast<unsigned char*>(mmap(nullptr,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0));
    if(area==MAP_FAILED)throw std::runtime_error("reserve");
    auto base=reinterpret_cast<std::uint64_t>(area),target=base+distance;
    std::vector<std::uint8_t> scalar,aggregate;
    append_instruction(scalar,Instruction::add_imm(Reg::x(0),Reg::x(0),7));
    append_instruction(scalar,Instruction::br(Reg::lr(),false,true));
    append_instruction(aggregate,Instruction::memory(Reg::x(0),Reg::x(8),0,false));
    append_instruction(aggregate,Instruction::add_imm(Reg::x(9),Reg::x(0),1));
    append_instruction(aggregate,Instruction::memory(Reg::x(9),Reg::x(8),8,false));
    append_instruction(aggregate,Instruction::add_imm(Reg::x(9),Reg::x(0),2));
    append_instruction(aggregate,Instruction::memory(Reg::x(9),Reg::x(8),16,false));
    append_instruction(aggregate,Instruction::br(Reg::lr(),false,true));
    if(mprotect(area+distance,4096,PROT_READ|PROT_WRITE))throw std::runtime_error("target RW");
    std::memcpy(area+distance,scalar.data(),scalar.size());std::memcpy(area+distance+64,aggregate.data(),aggregate.size());
    __builtin___clear_cache(reinterpret_cast<char*>(area+distance),reinterpret_cast<char*>(area+total));
    if(mprotect(area+distance,4096,PROT_READ|PROT_EXEC))throw std::runtime_error("target RX");
    for(unsigned mode=0;mode<4;++mode){
        auto build=[&](std::uint64_t pc,std::uint64_t to){return mode==0?direct_entry(pc,to):mode==1?page_entry(pc,to,16):mode==2?page_entry(pc,to,17):absolute_entry(to);};
        // Direct B is placed on the target page; the other stubs span >128 MiB.
        auto* code=mode==0?area+distance+128:area;
        if(mprotect(mode==0?area+distance:area,4096,PROT_READ|PROT_WRITE))throw std::runtime_error("entry RW");
        auto pc=reinterpret_cast<std::uint64_t>(code);
        auto one=build(pc,target),two=build(pc+32,target+64);
        std::memcpy(code,one.bytes.data(),one.bytes.size());std::memcpy(code+32,two.bytes.data(),two.bytes.size());
        __builtin___clear_cache(reinterpret_cast<char*>(code),reinterpret_cast<char*>(code+64));
        if(mprotect(mode==0?area+distance:area,4096,PROT_READ|PROT_EXEC))throw std::runtime_error("entry RX");
        auto fn=reinterpret_cast<std::uint64_t(*)(std::uint64_t)>(code);
        auto sret=reinterpret_cast<Triple(*)(std::uint64_t)>(code+32);
        for(std::uint64_t i=0;i<1024;++i){
            std::uint64_t before,after;asm volatile("mov %0,x18":"=r"(before));
            expect(fn(i)==i+7);auto triple=sret(i);expect(triple.a==i&&triple.b==i+1&&triple.c==i+2);
            asm volatile("mov %0,x18":"=r"(after));expect(before==after);
        }
    }
    munmap(area,total);std::cout<<"A08_ENTRY_EXECUTE_PASS layouts=4 scalar=4096 sret=4096 x18=4096 far_distance="<<distance<<'\n';
}
#endif
int main(int argc,char** argv){try{if(argc==2&&std::string(argv[1])=="--selftest")selftest();
#if defined(__aarch64__)
else if(argc==2&&std::string(argv[1])=="--execute")execute();
#endif
else {return 2;}
return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
