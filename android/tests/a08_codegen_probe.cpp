// SPDX-License-Identifier: GPL-3.0-only
#include "codegen/a64.hpp"
#include <cstring>
#include <functional>
#include <iostream>
#include <string>
#if defined(__aarch64__)
#include <sys/mman.h>
#include <unistd.h>
#endif
using namespace catprotect::a64;
namespace {
unsigned negatives=0;
void reject(const std::function<void()>& test){bool rejected=false;try{test();}catch(const std::invalid_argument&){rejected=true;}check(rejected,"negative test was accepted");++negatives;}
std::vector<std::uint8_t> words(std::initializer_list<std::uint32_t> values){std::vector<std::uint8_t> b;for(auto v:values)for(unsigned s=0;s<32;s+=8)b.push_back(static_cast<std::uint8_t>(v>>s));return b;}
void selftest(){
    reject([]{Instruction::brk(65536);});
    for(unsigned r:{18u,29u,30u,31u,99u})reject([=]{Reg::x(r);});
    reject([]{Instruction::movz({31,Width::X64,Role::General},1);});
    reject([]{Instruction::movz(Reg::platform(),1);});
    reject([]{Instruction::mov(Reg::sp(),Reg::x(0));});
    reject([]{Instruction::mov(Reg::w(0),Reg::x(0));});
    reject([]{Instruction::add_imm(Reg::zr(),Reg::x(0),1);});
    reject([]{Instruction::add_imm(Reg::sp(),Reg::sp(),8);});
    reject([]{Instruction::movz(Reg::x(0),1,8);});
    reject([]{Instruction::movz(Reg::w(0),1,32);});
    reject([]{Instruction::add_imm(Reg::sp(Width::W32),Reg::sp(Width::W32),16);});
    reject([]{Instruction::pair(Reg::x(0),Reg::x(0),Reg::sp(),0,true);});
    reject([]{Instruction::pair(Reg::fp(),Reg::lr(),Reg::sp(),8,false,Index::Pre);});
    reject([]{Instruction::pair(Reg::x(0),Reg::x(1),Reg::x(0),16,true,Index::Post);});
    reject([]{Instruction::pair(Reg::x(0),Reg::x(1),Reg::sp(),0,true,static_cast<Index>(99));});
    reject([]{Instruction::branch(0,UINT64_C(1)<<27);});
    reject([]{Instruction::branch(UINT64_C(1)<<28,(UINT64_C(1)<<27)-4);});
    reject([]{Instruction::branch(1,4);});reject([]{Instruction::branch(0,2);});
    reject([]{Instruction::branch(0,UINT64_MAX-3);});
    reject([]{Instruction::cond(0,1<<20,0);});reject([]{Instruction::cond(0,4,15);});
    reject([]{Instruction::adr(Reg::x(0),0,1<<20);});
    reject([]{Instruction::adr(Reg::x(0),0,UINT64_C(1)<<32,true);});
    reject([]{Instruction::literal(Reg::x(0),0,1<<20);});
    reject([]{Instruction::cmp_imm(Reg::w(0),4096);});
    reject([]{Instruction::memory(Reg::x(0),Reg::sp(),1);});
    reject([]{Instruction::memory(Reg::x(0),Reg::sp(),32768);});
    reject([]{apply_fixups(words({0,0}),0,{{FixupKind::Branch26,0,4}});});
    reject([]{apply_fixups(words({0,0}),0,{{static_cast<FixupKind>(99),0,4}});});
    reject([]{apply_fixups(words({0x1800001d,0}),0,{{FixupKind::Literal19,0,0}});});
    reject([]{apply_fixups(words({0x14000000,0}),0,{{FixupKind::Branch26,2,4}});});
    reject([]{apply_fixups(words({0x14000000,0}),0,{{FixupKind::Branch26,0,4},{FixupKind::Branch26,0,0}});});
    reject([]{apply_fixups(words({0x91400000,0}),0,{{FixupKind::AddLo12,0,4}});});
    reject([]{apply_fixups(words({0,0}),UINT64_MAX-3,{});});
    reject([]{apply_fixups(words({0,0}),0,{{FixupKind::Abs64,0,0,-1}});});
    reject([]{apply_fixups(words({0,0}),0,{{FixupKind::Abs64,0,UINT64_MAX,1}});});
    reject([]{RegisterRoleLayout roles;roles.scratch={Reg::x(9),Reg::x(9)};roles.validate();});
    reject([]{RegisterRoleLayout roles;roles.scratch={Reg::platform()};roles.validate();});
    reject([]{RegisterRoleLayout roles;roles.scratch={Reg::fp()};roles.validate();});
    reject([]{RegisterRoleLayout roles;roles.scratch={Reg::x(19)};roles.validate();});
    reject([]{Emitter e;auto l=e.label();e.reference(FixupKind::Branch26,l,Instruction::branch(0,0));e.finish(0);});
    reject([]{Emitter e,f;auto l=e.label();f.bind(l);});
    reject([]{Emitter e;auto l=e.label();e.bind(l);e.bind(l);});
    reject([]{Emitter e;auto l=e.label(LabelKind::Data);e.reference(FixupKind::Branch26,l,Instruction::branch(0,0));e.bind(l);e.emit(Instruction::nop());e.finish(0);});
    reject([]{Emitter e;auto l=e.label();e.reference(FixupKind::Branch26,l,Instruction::branch(0,0));e.bind(l);e.finish(0);});
    reject([]{Emitter e;auto l=e.label(LabelKind::Data);e.reference(FixupKind::Literal19,l,Instruction::literal(Reg::x(0),0,0));e.bind(l);e.emit(Instruction::nop());e.finish(0);});
    auto original=words({0x14000000,0x7100015f});auto copy=original;
    reject([&]{apply_fixups(original,0,{{FixupKind::Branch26,0,4},{FixupKind::CmpImm12,4,99999}});});
    check(original==copy,"failed patch mutated original bytes");
    auto min=Instruction::branch(1<<27,0).word();check(min==0x16000000,"minimum branch boundary");
    auto max=Instruction::branch(0,(1<<27)-4).word();check(max==0x15ffffff,"maximum branch boundary");
    std::cout<<"CODEGEN_SELFTEST_PASS negatives="<<negatives<<" transactional=1\n";
}
void cases(){
    constexpr std::uint64_t base=UINT64_C(0x100000000);std::size_t index=0;
    auto pc=[&]{return base+index*4;};
    auto add=[&](std::string text,Instruction i){std::cout<<std::hex<<i.word()<<'\t'<<text<<'\n';++index;};
    for(unsigned immediate:{0u,1u,32768u,65535u})add("brk #"+std::to_string(immediate),Instruction::brk(immediate));
    for(unsigned r=0;r<18;r++){
        for(unsigned imm:{0u,1u,255u,4095u}){
            add("cmp w"+std::to_string(r)+", #"+std::to_string(imm),Instruction::cmp_imm(Reg::w(r),imm));
            add("add x"+std::to_string(r)+", x"+std::to_string(r)+", #"+std::to_string(imm),Instruction::add_imm(Reg::x(r),Reg::x(r),imm));
        }
        for(unsigned shift:{0u,16u,32u,48u})add("movz x"+std::to_string(r)+", #4660, lsl #"+std::to_string(shift),Instruction::movz(Reg::x(r),4660,shift));
        for(unsigned shift:{0u,16u,32u,48u})add("movk x"+std::to_string(r)+", #65535, lsl #"+std::to_string(shift),Instruction::movz(Reg::x(r),65535,shift,true));
        for(unsigned shift:{0u,16u}){
            add("movz w"+std::to_string(r)+", #4660, lsl #"+std::to_string(shift),Instruction::movz(Reg::w(r),4660,shift));
            add("movk w"+std::to_string(r)+", #65535, lsl #"+std::to_string(shift),Instruction::movz(Reg::w(r),65535,shift,true));
        }
        add("mov w"+std::to_string(r)+", wzr",Instruction::mov(Reg::w(r),Reg::zr(Width::W32)));
    }
    for(auto delta:{-134217728LL,-4LL,0LL,4LL,134217724LL}){
        add("b ."+std::string(delta<0?"":"+")+std::to_string(delta),Instruction::branch(pc(),addend(pc(),delta)));
        add("bl ."+std::string(delta<0?"":"+")+std::to_string(delta),Instruction::branch(pc(),addend(pc(),delta),true));
    }
    for(auto delta:{-1048576LL,-4LL,0LL,4LL,1048572LL}){
        add("b.eq ."+std::string(delta<0?"":"+")+std::to_string(delta),Instruction::cond(pc(),addend(pc(),delta),0));
        add("ldr x9, ."+std::string(delta<0?"":"+")+std::to_string(delta),Instruction::literal(Reg::x(9),pc(),addend(pc(),delta)));
        add("ldr w10, ."+std::string(delta<0?"":"+")+std::to_string(delta),Instruction::literal(Reg::w(10),pc(),addend(pc(),delta)));
    }
    for(auto delta:{-1048576LL,-1LL,0LL,1LL,1048575LL})add("adr x9, ."+std::string(delta<0?"":"+")+std::to_string(delta),Instruction::adr(Reg::x(9),pc(),addend(pc(),delta)));
    for(auto delta:{-4294967296LL,-4096LL,0LL,4096LL,4294963200LL})add("adrp x16, ."+std::string(delta<0?"":"+")+std::to_string(delta),Instruction::adr(Reg::x(16),pc(),addend(pc(),delta),true));
    for(int off:{-512,-16,0,16,504}){
        add("stp x29, x30, [sp, #"+std::to_string(off)+"]",Instruction::pair(Reg::fp(),Reg::lr(),Reg::sp(),off,false));
        add("ldp x29, x30, [sp, #"+std::to_string(off)+"]",Instruction::pair(Reg::fp(),Reg::lr(),Reg::sp(),off,true));
    }
    add("stp x29, x30, [sp, #-16]!",Instruction::pair(Reg::fp(),Reg::lr(),Reg::sp(),-16,false,Index::Pre));
    add("ldp x29, x30, [sp], #16",Instruction::pair(Reg::fp(),Reg::lr(),Reg::sp(),16,true,Index::Post));
    add("sub sp, sp, #32",Instruction::add_imm(Reg::sp(),Reg::sp(),32,true));
    add("add sp, sp, #32",Instruction::add_imm(Reg::sp(),Reg::sp(),32));
    add("ldr x9, [sp, #32760]",Instruction::memory(Reg::x(9),Reg::sp(),32760));
    add("str w9, [sp, #16380]",Instruction::memory(Reg::w(9),Reg::sp(),16380,false));
    add("add x0, x0, x9",Instruction::add_reg(Reg::x(0),Reg::x(0),Reg::x(9)));
    add("mov x9, x18",Instruction::mov(Reg::x(9),Reg::platform()));
    add("br x16",Instruction::br(Reg::x(16)));add("blr x17",Instruction::br(Reg::x(17),true));
    add("ret",Instruction::br(Reg::lr(),false,true));add("nop",Instruction::nop());
}
void execute(){
#if defined(__aarch64__)
    auto* memory=static_cast<std::uint8_t*>(mmap(nullptr,8192,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0));check(memory!=MAP_FAILED,"mmap failed");
    Emitter e;auto start=e.label(),helper=e.label(),good=e.label(),skip=e.label(),data=e.label(LabelKind::Data),address_data=e.label(LabelKind::Data);
    e.bind(helper);e.emit(Instruction::add_imm(Reg::x(0),Reg::x(0),3));e.emit(Instruction::br(Reg::lr(),false,true));
    const auto entry_offset=e.offset();e.bind(start);e.emit(Instruction::pair(Reg::fp(),Reg::lr(),Reg::sp(),-16,false,Index::Pre));
    e.reference(FixupKind::Branch26,skip,Instruction::branch(0,0));e.emit(Instruction::movz(Reg::x(0),65535));e.bind(skip);
    e.reference(FixupKind::Call26,helper,Instruction::branch(0,0,true));
    e.reference(FixupKind::Adr21,helper,Instruction::adr(Reg::x(12),0,0));e.emit(Instruction::br(Reg::x(12),true));
    e.reference(FixupKind::Literal19,data,Instruction::literal(Reg::x(9),0,0));
    e.emit(Instruction::cmp_imm(Reg::w(9),97));
    e.reference(FixupKind::Cond19,good,Instruction::cond(0,0,0));
    e.emit(Instruction::movz(Reg::x(0),65535));e.bind(good);
    e.reference(FixupKind::Adrp21,address_data,Instruction::adr(Reg::x(10),0,0,true));
    e.reference(FixupKind::AddLo12,address_data,Instruction::add_imm(Reg::x(10),Reg::x(10),0));
    e.emit(Instruction::memory(Reg::x(10),Reg::x(10),0));
    e.emit(Instruction::memory(Reg::x(10),Reg::x(10),0));
    e.reference(FixupKind::Adr21,data,Instruction::adr(Reg::x(11),0,0));
    e.emit(Instruction::memory(Reg::x(11),Reg::x(11),0));
    e.emit(Instruction::add_reg(Reg::x(0),Reg::x(0),Reg::x(9)));
    e.emit(Instruction::add_reg(Reg::x(0),Reg::x(0),Reg::x(10)));
    e.emit(Instruction::add_reg(Reg::x(0),Reg::x(0),Reg::x(11)));
    e.emit(Instruction::add_imm(Reg::x(0),Reg::x(0),7));
    e.emit(Instruction::pair(Reg::fp(),Reg::lr(),Reg::sp(),16,true,Index::Post));e.emit(Instruction::br(Reg::lr(),false,true));
    e.align(4096);e.bind(data);e.data64(97);e.bind(address_data);e.pointer(data);
    auto bytes=e.finish(reinterpret_cast<std::uintptr_t>(memory));std::memcpy(memory,bytes.data(),bytes.size());
    __builtin___clear_cache(reinterpret_cast<char*>(memory),reinterpret_cast<char*>(memory+bytes.size()));check(mprotect(memory,8192,PROT_READ|PROT_EXEC)==0,"mprotect failed");
    std::uint64_t before=0,after=0;__asm__ volatile("mov %0, x18":"=r"(before));
    auto fn=reinterpret_cast<std::uint64_t(*)(std::uint64_t)>(memory+entry_offset);for(unsigned i=0;i<1024;i++)check(fn(i)==i+304,"generated code execution mismatch");
    __asm__ volatile("mov %0, x18":"=r"(after));check(before==after,"generated code changed x18");
    check(munmap(memory,8192)==0,"munmap failed");std::cout<<"CODEGEN_AARCH64_EXECUTION_PASS calls=1024 RW_then_RX=1 x18_preserved=1 backward_call=1 cross_page_data=1\n";
#else
    check(false,"execution requires native AArch64 instructions");
#endif
}
}
int main(int argc,char** argv){try{check(argc==2,"use --cases/--selftest/--execute");std::string mode=argv[1];if(mode=="--cases")cases();else if(mode=="--selftest")selftest();else if(mode=="--execute")execute();else check(false,"unknown mode");return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
