// SPDX-License-Identifier: GPL-3.0-only
#include "codegen/handler.hpp"
#include "codegen/patch.hpp"
#include <cstring>
#include <iostream>
#include <sys/mman.h>
using namespace catprotect::a64;
static unsigned checks=0;
static void expect(bool ok){check(ok,"handler probe assertion");++checks;}
template<class F> static void rejects(F f){try{f();}catch(const std::invalid_argument&){++checks;return;}throw std::runtime_error("invalid plan accepted");}
static void selftest(){
    rejects([]{HandlerPlan p;p.frame(8);});
    rejects([]{HandlerPlan p;p.frame(4096);});
    rejects([]{HandlerPlan p;p.ret();});
    rejects([]{HandlerPlan p;p.frame(16);p.save(Reg::x(0),16);});
    rejects([]{HandlerPlan p;p.frame(16);p.save(Reg::x(0),0);p.save(Reg::w(1),4);});
    rejects([]{HandlerPlan p;p.frame(16);p.save(Reg::x(0),0);p.restore(Reg::x(1),0);});
    rejects([]{HandlerPlan p;p.frame(16);p.call(0);p.ret();});
    rejects([]{HandlerPlan p;p.frame(16);p.save(Reg::lr(),0);p.call(0);p.restore(Reg::lr(),0);p.ret();});
    rejects([]{HandlerPlan p;p.frame(0);p.constant(Reg::x(19),1);p.ret();});
    rejects([]{HandlerPlan p;p.frame(0);p.move(Reg::platform(),Reg::x(0));});
    rejects([]{HandlerPlan p;p.frame(0);p.constant(Reg::w(0),UINT64_MAX);});
    rejects([]{HandlerPlan p;p.frame(16);p.copy_stack_arguments(72);});
    rejects([]{HandlerPlan p;p.frame(16);p.save(Reg::x(0),0);p.copy_stack_arguments(8);});
    rejects([]{HandlerPlan p;p.frame(16);p.tail(0);});
    rejects([]{HandlerPlan p;p.frame(0);p.finish(0);});
    rejects([]{HandlerPlan p;p.frame(0);p.ret();p.move(Reg::x(0),Reg::x(1));});
    rejects([]{auto p=constructor_plan({UINT64_C(0x200000000)});p.finish(0);});
    rejects([]{allocate_registers({{1,1,1,false}},{Reg::x(9)});});
    rejects([]{allocate_registers({{1,0,1,false},{1,2,3,false}},{Reg::x(9)});});
    rejects([]{allocate_registers({{1,0,1,false}},{Reg::x(9),Reg::x(9)});});
    rejects([]{allocate_registers({{1,0,1,false}},{Reg::x(0)});});
    rejects([]{allocate_registers({{1,0,1,true}},{Reg::x(9)});});
    rejects([]{allocate_registers({{1,0,2,false},{2,1,3,false}},{Reg::x(9)});});
    auto alloc=allocate_registers({{1,0,1,false},{2,1,3,false},{3,1,2,true}},{Reg::x(9),Reg::x(19)});
    expect(alloc.get(1).index==9&&alloc.get(2).index==9&&alloc.get(3).index==19&&alloc.save_bytes()==16);
    rejects([&]{alloc.get(4);});
    std::vector<std::uint8_t> b;append_instruction(b,Instruction::cmp_imm(Reg::w(10),1));append_instruction(b,Instruction::cmp_imm(Reg::w(10),2));
    const auto original=b;TemplatePatchPlan patch(b);
    rejects([&]{patch.comparisons(Instruction::cmp_imm(Reg::w(10),0).word(),std::array<std::uint8_t,1>{3},0,8);});expect(b==original&&patch.finish()==original);
    rejects([&]{TemplatePatchPlan p(b);p.comparisons(Instruction::cmp_imm(Reg::w(11),0).word(),std::array<std::uint8_t,1>{3},0,8);});
    rejects([&]{TemplatePatchPlan p(b);p.literal64(0,0,3);});
    rejects([&]{TemplatePatchPlan p(b);p.read(8,8);});
    TemplatePatchPlan good(b);good.comparisons(Instruction::cmp_imm(Reg::w(10),0).word(),std::array<std::uint8_t,2>{3,4},0,8);
    expect(good.finish()!=b&&b==original);
    std::cout<<"A08_HANDLER_SELFTEST_PASS checks="<<checks<<'\n';
}
#if defined(__aarch64__)
extern "C" std::uint64_t checked_call(void*);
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
blr x0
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
static void execute(){
    constexpr std::size_t far=0x8001000,total=far+4096;
    auto* memory=static_cast<unsigned char*>(mmap(nullptr,total,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE,-1,0));
    if(memory==MAP_FAILED)throw std::runtime_error("reserve");
    const auto base=reinterpret_cast<std::uint64_t>(memory);
    std::vector<std::uint8_t> helper;append_instruction(helper,Instruction::movz(Reg::x(0),3));append_instruction(helper,Instruction::br(Reg::lr(),false,true));
    if(mprotect(memory+far,4096,PROT_READ|PROT_WRITE))throw std::runtime_error("helper RW");
    std::memcpy(memory+far,helper.data(),helper.size());__builtin___clear_cache(reinterpret_cast<char*>(memory+far),reinterpret_cast<char*>(memory+total));
    if(mprotect(memory+far,4096,PROT_READ|PROT_EXEC))throw std::runtime_error("helper RX");
    for(unsigned mode=0;mode<2;++mode){
        auto allocation=allocate_registers({{0,0,3,true}},mode?std::vector<Reg>{Reg::x(10),Reg::x(20)}:std::vector<Reg>{Reg::x(9),Reg::x(19)});
        auto held=allocation.get(0);expect(allocation.preserve.size()==1);
        HandlerPlan p;p.frame(32);p.save(held,0);p.save(Reg::lr(),8);p.save(Reg::platform(),16);
        p.constant(held,42);p.call(base+far);p.move(Reg::x(0),held);p.restore(held,0);p.restore(Reg::lr(),8);p.restore(Reg::platform(),16);p.ret();
        auto code=p.finish(base);
        if(mprotect(memory,4096,PROT_READ|PROT_WRITE))throw std::runtime_error("handler RW");
        std::memcpy(memory,code.data(),code.size());__builtin___clear_cache(reinterpret_cast<char*>(memory),reinterpret_cast<char*>(memory+4096));
        if(mprotect(memory,4096,PROT_READ|PROT_EXEC))throw std::runtime_error("handler RX");
        for(unsigned n=0;n<1024;++n)expect(checked_call(memory)==42);
    }
    munmap(memory,total);std::cout<<"A08_HANDLER_EXECUTE_PASS calls=2048 far_blr=1 callee_saved_x18_fp_lr_sp=1 allocation_layouts=2\n";
}
#endif
int main(int argc,char**argv){try{
    if(argc==2&&std::string(argv[1])=="--selftest")selftest();
#if defined(__aarch64__)
    else if(argc==2&&std::string(argv[1])=="--execute")execute();
#endif
    else {return 2;}
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
