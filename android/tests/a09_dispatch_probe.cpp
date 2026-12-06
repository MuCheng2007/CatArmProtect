// SPDX-License-Identifier: GPL-3.0-only
#include "codegen/dispatch.hpp"
#include <functional>
#include <iostream>
using namespace catprotect::a64;
static unsigned checks=0;
static void expect(bool value){check(value,"dispatch probe assertion");++checks;}
static void rejects(const std::function<void()>& f){try{f();}catch(const std::invalid_argument&){++checks;return;}throw std::runtime_error("invalid dispatch accepted");}
static void word(std::vector<std::uint8_t>& bytes,std::uint32_t value){for(unsigned n=0;n<4;++n)bytes.push_back(static_cast<std::uint8_t>(value>>(n*8)));}
static DispatchTemplate fixture(){
    std::vector<std::uint8_t> b;
    append_instruction(b,Instruction::branch(0,16));
    for(unsigned n=0;n<3;++n)append_instruction(b,Instruction::movz(Reg::x(0),99)); // unused body
    append_instruction(b,Instruction::br(Reg::x(17)));
    word(b,0x3700001cu|(3<<5)); // tbnz w28,#0,32
    append_instruction(b,Instruction::movz(Reg::x(0),42));
    append_instruction(b,Instruction::branch(28,36));
    append_instruction(b,Instruction::movz(Reg::x(0),42));
    append_instruction(b,Instruction::br(Reg::lr(),false,true));
    append_instruction(b,Instruction::brk(0xc006));append_instruction(b,Instruction::branch(44,40));
    b.resize(48+32+16+1024);
    return {b,48,80,80,88,96,b.size(),40};
}
static void selftest(){
    auto t=fixture();std::vector<DispatchHandler> handlers{{1,5,20,"used"},{1,7,20,"alias"}};
    auto a=emit_dispatch(t,handlers,0,7),b=emit_dispatch(t,handlers,1,7);
    expect(a.code!=b.code&&a.kept_instructions<t.code_end/4&&b.kept_instructions<t.code_end/4);
    expect(a.handlers.size()==2&&a.handlers[0].source.logical==a.handlers[1].source.logical);
    for(const auto& h:a.handlers)expect(sign_extend(dispatch_word(a.code,a.table+h.source.physical*4),32)<0);
    rejects([&]{auto bad=a;bad.code[bad.table+5*4]=0xff;validate_dispatch(bad);});
    rejects([&]{auto bad=a;bad.code[bad.table+6*4]=4;validate_dispatch(bad);});
    rejects([&]{auto bad=a;bad.handlers[0].body=bad.gates_begin;validate_dispatch(bad);});
    rejects([&]{auto bad=a;bad.handlers[0].gate++;validate_dispatch(bad);});
    rejects([&]{auto bad=a;bad.handlers.push_back(bad.handlers[0]);validate_dispatch(bad);});
    rejects([&]{auto bad=a;bad.code[bad.handlers[0].gate]^=0x40;validate_dispatch(bad);});
    rejects([&]{auto bad=t;bad.code_end=47;emit_dispatch(bad,handlers,0,7);});
    rejects([&]{auto bad=handlers;bad[0].body=48;emit_dispatch(t,bad,0,7);});
    rejects([&]{auto bad=handlers;bad[0].body=21;emit_dispatch(t,bad,0,7);});
    rejects([&]{auto bad=handlers;bad[1].physical=5;emit_dispatch(t,bad,0,7);});
    rejects([&]{auto bad=t;auto adr=Instruction::adr(Reg::x(16),0,112).word();for(unsigned n=0;n<4;++n)bad.bytes[n]=static_cast<std::uint8_t>(adr>>(n*8));emit_dispatch(bad,handlers,0,7);});
    rejects([]{pc_operand(0x90000010,0);});
    rejects([]{apply_fixups(std::vector<std::uint8_t>(4),0,{{FixupKind::Relative32,0,UINT64_C(1)<<31}});});
    rejects([]{apply_fixups(std::vector<std::uint8_t>(4),UINT64_C(1)<<32,{{FixupKind::Relative32,0,0}});});
    for(auto kind:{FixupKind::CompareBranch19,FixupKind::TestBranch14}){
        std::vector<std::uint8_t> input;word(input,kind==FixupKind::CompareBranch19?0x34000003:0x36280003);
        unsigned bits=kind==FixupKind::CompareBranch19?19:14;
        for(auto delta:{-(INT64_C(1)<<(bits+1)),(INT64_C(1)<<(bits+1))-4}){
            auto output=apply_fixups(input,0x100000000,{{kind,0,addend(0x100000000,delta)}});
            expect(pc_operand(dispatch_word(output,0),0x100000000)->target==addend(0x100000000,delta));
        }
        rejects([&]{apply_fixups(input,0,{{kind,0,UINT64_C(1)<<(bits+1)}});});
        rejects([&]{apply_fixups(input,0,{{kind,0,1}});});
        rejects([&]{apply_fixups(std::vector<std::uint8_t>(4),0,{{kind,0,0}});});
    }
    std::cout<<"A09_DISPATCH_SELFTEST_PASS checks="<<checks<<" pruned="<<t.code_end/4-a.kept_instructions<<" aliases=2 signed_backward=1\n";
}
static void cases(){
    constexpr std::uint64_t base=UINT64_C(0x100000000);unsigned n=0;
    for(auto kind:{FixupKind::CompareBranch19,FixupKind::TestBranch14}){
        unsigned bits=kind==FixupKind::CompareBranch19?19:14;
        for(bool nonzero:{false,true})for(auto delta:{-(INT64_C(1)<<(bits+1)),INT64_C(-4),INT64_C(4),(INT64_C(1)<<(bits+1))-4}){
            std::vector<std::uint8_t> input;word(input,(kind==FixupKind::CompareBranch19?0xb4000003u:0x36280003u)|(nonzero?0x1000000u:0));
            auto output=apply_fixups(input,base+n*4,{{kind,0,addend(base+n*4,delta)}});
            std::cout<<std::hex<<dispatch_word(output,0)<<'\t'<<(kind==FixupKind::CompareBranch19?(nonzero?"cbnz x3, ":"cbz x3, "):(nonzero?"tbnz w3,#5, ":"tbz w3,#5, "))<<'.'<<(delta<0?"":"+")<<std::dec<<delta<<'\n';++n;
        }
    }
    for(auto delta:{INT64_C(-4),INT64_C(8)}){
        auto output=apply_fixups(std::vector<std::uint8_t>(4),base+n*4,{{FixupKind::Relative32,0,addend(base+n*4,delta)}});
        std::cout<<std::hex<<dispatch_word(output,0)<<'\t'<<".word "<<std::dec<<delta<<'\n';++n;
    }
}
int main(int argc,char**argv){try{if(argc==2&&std::string(argv[1])=="--selftest")selftest();else if(argc==2&&std::string(argv[1])=="--cases")cases();else return 2;return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
