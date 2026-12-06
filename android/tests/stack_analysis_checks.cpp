// SPDX-License-Identifier: GPL-3.0-only
#include "../backend/stack_analysis.hpp"
#include <iostream>
#include <functional>
using myvmp::ir::Program;
using myvmp::ir::Condition;
static unsigned cases=0;
static void pass(Program p,std::uint64_t expected) {
    const auto actual=catprotect::analyze_stack(p,0).maximum_bytes;
    if(actual!=expected)throw std::runtime_error("unexpected proven stack bound");
    ++cases;
}
static void reject(Program p,const char* reason) {
    try {catprotect::analyze_stack(p,0);}
    catch(const std::exception& e) {
        if(std::string(e.what()).find(reason)==std::string::npos)throw;
        ++cases;return;
    }
    throw std::runtime_error("unsafe stack program was accepted");
}
int main() {
    {Program p;p.sub_imm_set_flags(31,0,0,true);p.return_reg(0);pass(p,0);}
    {Program p;p.add_imm_set_flags(31,31,0,false);p.return_reg(0);pass(p,0);}
    {Program p;p.sub_imm(31,31,65536);p.add_imm(31,31,65536);p.return_reg(0);pass(p,65536);}
    {Program p;p.sub_imm(31,31,65552);p.add_imm(31,31,65552);p.return_reg(0);reject(p,"bounded aligned frame");}
    {Program p;p.sub_reg_extended(31,31,0,myvmp::ir::ExtendKind::Uxtx,0);p.return_reg(0);reject(p,"unproven SP");}
    {Program p;p.add_reg_extended(9,31,0,myvmp::ir::ExtendKind::Uxtx,0);p.store_mem(0,9,0,8);p.return_reg(0);reject(p,"SP-derived");}
    {Program p;p.sub_imm(31,31,16);p.return_reg(0);reject(p,"restore entry SP");}
    {Program p;p.branch_reg_zero(0,true,2);p.sub_imm(31,31,16);p.return_reg(0);reject(p,"SP");}
    {Program p;p.sub_imm(31,31,16);p.branch_reg_zero(0,true,0);p.add_imm(31,31,16);p.return_reg(0);reject(p,"stack-drifting");}
    {Program p;p.sub_imm(31,31,32);p.add_imm(29,31,16);p.sub_imm(31,29,16);p.add_imm(31,31,32);p.return_reg(0);pass(p,32);}
    {Program p;p.sub_imm(31,31,32);p.add_imm(29,31,16);p.store_mem(29,31,0,8);p.load_mem(20,31,0,8);p.sub_imm(31,20,16);p.add_imm(31,31,32);p.return_reg(0);pass(p,32);}
    {Program p;p.sub_imm(31,31,32);p.add_imm(29,31,16);p.store_mem(29,31,0,8);p.store_mem(0,31,0,4);p.load_mem(20,31,0,8);p.sub_imm(31,20,16);p.return_reg(0);reject(p,"unproven SP");}
    {Program p;p.sub_imm(31,31,32);p.add_imm(29,31,16);p.store_mem(29,31,0,8);p.call_native(0x1000,0x2000);p.load_mem(20,31,0,8);p.sub_imm(31,20,16);p.return_reg(0);reject(p,"unproven SP");}
    {Program p;p.sub_imm(31,31,16);p.store_mem(0,31,UINT64_C(0xfffffffffffffff0),8);p.add_imm(31,31,16);p.return_reg(0);reject(p,"outside allocated");}
    {Program p;p.sub_imm(31,31,16);p.load_reg_offset_mem(0,31,1,myvmp::ir::ExtendKind::Uxtx,0,8);p.add_imm(31,31,16);p.return_reg(0);reject(p,"unbounded indexed");}
    {Program p;p.sub_imm(31,31,32);p.call_native(0x1000,0x2000,64);p.add_imm(31,31,32);p.return_reg(0);reject(p,"outgoing stack");}
    {Program p;p.sub_imm(31,31,16);p.add_imm(29,31,0);p.call_native(0x1000,0x2000);p.add_imm(31,29,16);p.return_reg(0);pass(p,16);}
    {Program p;p.sub_imm(31,31,32);p.branch_reg_zero(0,true,3);p.call_vm(0);p.add_imm(31,31,32);p.return_reg(0);pass(p,8224);}
    {Program p;p.sub_imm(31,31,512);p.branch_reg_zero(0,true,3);p.call_vm(0);p.add_imm(31,31,512);p.return_reg(0);reject(p,"recursion stack bound");}
    std::cout<<"STACK_ANALYSIS_PASS cases="<<cases<<'\n';
}
