// SPDX-License-Identifier: GPL-3.0-only
#pragma once
#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <stdexcept>
#include <vector>

namespace catprotect::a64 {
inline void check(bool ok,const char* why){if(!ok)throw std::invalid_argument(why);}
enum class Width { W32, X64 };
enum class Role { General, Stack, Zero, Platform, Frame, Link };
struct Reg {
    unsigned index;Width width;Role role;
    static Reg x(unsigned n,Width w=Width::X64){check(n<29&&n!=18,"use explicit platform/FP/LR/SP/ZR roles");return {n,w,Role::General};}
    static Reg w(unsigned n){return x(n,Width::W32);}
    static Reg sp(Width w=Width::X64){return {31,w,Role::Stack};}
    static Reg zr(Width w=Width::X64){return {31,w,Role::Zero};}
    static Reg platform(){return {18,Width::X64,Role::Platform};}
    static Reg fp(){return {29,Width::X64,Role::Frame};}
    static Reg lr(){return {30,Width::X64,Role::Link};}
};
inline void valid(Reg r,bool write=false){
    check(r.width==Width::W32||r.width==Width::X64,"unknown register width");
    bool ok=false;
    switch(r.role){
    case Role::General:ok=r.index<29&&r.index!=18;break;
    case Role::Stack:ok=r.index==31&&(!write||r.width==Width::X64);break;
    case Role::Zero:ok=r.index==31;break;
    case Role::Platform:ok=r.index==18&&r.width==Width::X64&&!write;break;
    case Role::Frame:ok=r.index==29&&r.width==Width::X64;break;
    case Role::Link:ok=r.index==30&&r.width==Width::X64;break;
    }
    check(ok,"register role/encoding mismatch or platform write");
}
inline void gpr(Reg r,bool write=false){valid(r,write);check(r.role!=Role::Stack,"SP is not a zero/general register operand");}
inline Reg decoded(unsigned n,Width w,bool stack=false){
    if(n==31)return stack?Reg::sp(w):Reg::zr(w);
    if(n==18){check(w==Width::X64,"platform W register is outside this subset");return Reg::platform();}
    if(n==29||n==30)check(w==Width::X64,"W FP/LR operands are outside this subset");
    if(n==29)return Reg::fp();
    if(n==30)return Reg::lr();
    return Reg::x(n,w);
}
struct RegisterRoleLayout {
    std::vector<Reg> scratch{Reg::x(9),Reg::x(10),Reg::x(11)};
    void validate()const{std::set<unsigned> used;for(auto r:scratch){valid(r,true);check(r.role==Role::General&&r.width==Width::X64&&r.index>=9&&r.index<=17,"scratch must use caller-saved x9..x17");check(used.insert(r.index).second,"duplicate register role");}}
};
inline std::uint64_t address(std::uint64_t base,std::uint64_t offset){check(offset<=UINT64_MAX-base,"address overflow");return base+offset;}
inline std::uint64_t addend(std::uint64_t value,std::int64_t add){
    if(add>=0)return address(value,static_cast<std::uint64_t>(add));
    const auto magnitude=std::uint64_t{0}-static_cast<std::uint64_t>(add);check(value>=magnitude,"address underflow");return value-magnitude;
}
inline std::int64_t distance(std::uint64_t from,std::uint64_t to){
    if(to>=from){check(to-from<=INT64_MAX,"PC distance overflow");return static_cast<std::int64_t>(to-from);}
    const auto n=from-to;check(n<=(std::uint64_t{1}<<63),"PC distance overflow");
    return n==(std::uint64_t{1}<<63)?INT64_MIN:-static_cast<std::int64_t>(n);
}
inline std::uint32_t signed_bits(std::int64_t value,unsigned bits){
    const auto bound=std::int64_t{1}<<(bits-1);check(value>=-bound&&value<bound,"fixup distance out of range");
    return static_cast<std::uint32_t>(static_cast<std::uint64_t>(value)&((std::uint64_t{1}<<bits)-1));
}
enum class Index { Offset, Pre, Post };
class Instruction {
    std::uint32_t word_;
    explicit Instruction(std::uint32_t word):word_(word){}
public:
    std::uint32_t word()const{return word_;}
    static Instruction nop(){return Instruction(0xd503201f);}
    static Instruction brk(unsigned immediate){check(immediate<=65535,"BRK immediate range");return Instruction(0xd4200000u|(immediate<<5));}
    static Instruction ldrsw(Reg d,Reg base,unsigned offset=0){gpr(d,true);valid(base);check(d.width==Width::X64&&base.width==Width::X64&&base.role!=Role::Zero&&offset%4==0&&offset/4<=4095,"LDRSW operands");return Instruction(0xb9800000u|((offset/4)<<10)|(base.index<<5)|d.index);}
    static Instruction movz(Reg d,unsigned imm,unsigned shift=0,bool keep=false){
        gpr(d,true);check(imm<=65535&&shift%16==0&&shift<(d.width==Width::X64?64u:32u),"invalid MOV wide immediate");
        return Instruction((d.width==Width::X64?(keep?0xf2800000u:0xd2800000u):(keep?0x72800000u:0x52800000u))|(shift/16<<21)|(imm<<5)|d.index);
    }
    static Instruction mov(Reg d,Reg n){gpr(d,true);gpr(n);check(d.width==n.width,"MOV widths differ");return Instruction((d.width==Width::X64?0xaa0003e0u:0x2a0003e0u)|(n.index<<16)|d.index);}
    static Instruction add_imm(Reg d,Reg n,unsigned imm,bool sub=false){
        valid(d,true);valid(n);check(d.role!=Role::Zero&&n.role!=Role::Zero&&d.width==n.width&&imm<=4095,"invalid ADD/SUB immediate operands");
        if(d.role==Role::Stack)check(imm%16==0,"SP adjustment must preserve 16-byte alignment");
        return Instruction((d.width==Width::X64?(sub?0xd1000000u:0x91000000u):(sub?0x51000000u:0x11000000u))|(imm<<10)|(n.index<<5)|d.index);
    }
    static Instruction add_reg(Reg d,Reg n,Reg m){gpr(d,true);gpr(n);gpr(m);check(d.width==n.width&&n.width==m.width,"ADD register widths differ");return Instruction((d.width==Width::X64?0x8b000000u:0x0b000000u)|(m.index<<16)|(n.index<<5)|d.index);}
    static Instruction cmp_imm(Reg n,unsigned imm){valid(n);check(n.width==Width::W32&&n.role!=Role::Zero&&imm<=4095,"CMP subset requires W register and imm12");return Instruction(0x7100001fu|(imm<<10)|(n.index<<5));}
    static Instruction branch(std::uint64_t pc,std::uint64_t target,bool link=false){check(pc%4==0&&target%4==0,"branch target/PC alignment");auto delta=distance(pc,target);return Instruction((link?0x94000000u:0x14000000u)|signed_bits(delta/4,26));}
    static Instruction cond(std::uint64_t pc,std::uint64_t target,unsigned condition){check(condition<14&&pc%4==0&&target%4==0,"invalid conditional branch operands");return Instruction(0x54000000u|(signed_bits(distance(pc,target)/4,19)<<5)|condition);}
    static Instruction adr(Reg d,std::uint64_t pc,std::uint64_t target,bool page=false){
        gpr(d,true);check(d.width==Width::X64&&d.role!=Role::Zero&&pc%4==0,"invalid ADR destination/PC");
        auto delta=page?distance(pc&~UINT64_C(4095),target&~UINT64_C(4095))/4096:distance(pc,target);auto imm=signed_bits(delta,21);
        return Instruction((page?0x90000000u:0x10000000u)|((imm&3)<<29)|((imm>>2)<<5)|d.index);
    }
    static Instruction literal(Reg d,std::uint64_t pc,std::uint64_t target){gpr(d,true);check(pc%4==0&&target%4==0,"literal alignment");return Instruction((d.width==Width::X64?0x58000000u:0x18000000u)|(signed_bits(distance(pc,target)/4,19)<<5)|d.index);}
    static Instruction memory(Reg value,Reg base,unsigned offset,bool load=true){
        gpr(value,load);valid(base);check(base.width==Width::X64&&base.role!=Role::Zero,"invalid memory base");
        unsigned scale=value.width==Width::X64?8:4;check(offset%scale==0&&offset/scale<=4095,"memory offset alignment/range");
        return Instruction((value.width==Width::X64?(load?0xf9400000u:0xf9000000u):(load?0xb9400000u:0xb9000000u))|((offset/scale)<<10)|(base.index<<5)|value.index);
    }
private:
    friend class HandlerPlan;
    // Only a checked frame plan may use this for a previously saved platform value.
    static Instruction restore_platform(unsigned offset){
        check(offset%8==0&&offset/8<=4095,"platform restore offset");
        return Instruction(0xf94003f2u|((offset/8)<<10));
    }
public:
    static Instruction pair(Reg a,Reg b,Reg base,int offset,bool load,Index index=Index::Offset){
        gpr(a,load);gpr(b,load);valid(base,index!=Index::Offset);check(a.width==Width::X64&&b.width==Width::X64&&base.width==Width::X64&&base.role!=Role::Zero,"pair subset requires X registers");
        check(offset%8==0&&offset>=-512&&offset<=504,"pair offset range/alignment");
        check(!load||a.index!=b.index,"LDP duplicate destinations");
        if(index!=Index::Offset){check(base.index!=a.index&&base.index!=b.index,"writeback base aliases pair register");if(base.role==Role::Stack)check(offset%16==0,"SP pair writeback alignment");}
        std::uint32_t op=0;
        switch(index){case Index::Offset:op=load?0xa9400000u:0xa9000000u;break;case Index::Pre:op=load?0xa9c00000u:0xa9800000u;break;case Index::Post:op=load?0xa8c00000u:0xa8800000u;break;default:check(false,"unknown pair index kind");}
        return Instruction(op|(signed_bits(offset/8,7)<<15)|(b.index<<10)|(base.index<<5)|a.index);
    }
    static Instruction br(Reg target,bool link=false,bool ret=false){gpr(target);check(target.width==Width::X64&&target.role!=Role::Zero&&target.role!=Role::Platform&&!(link&&ret),"invalid control register");return Instruction((ret?0xd65f0000u:link?0xd63f0000u:0xd61f0000u)|(target.index<<5));}
};
enum class FixupKind { Branch26, Call26, Cond19, Adr21, Adrp21, Literal19, AddLo12, Abs64, CmpImm12, CompareBranch19, TestBranch14, Relative32, RelativeSite32 };
struct RelocationFixup {FixupKind kind;std::size_t offset;std::uint64_t value;std::int64_t add=0;};
inline std::vector<std::uint8_t> apply_fixups(const std::vector<std::uint8_t>& input,std::uint64_t base,const std::vector<RelocationFixup>& fixups){
    check(base%4==0,"code base alignment");address(base,input.size());auto output=input;std::set<std::size_t> touched;
    for(auto f:fixups){
        std::size_t size=4;
        switch(f.kind){case FixupKind::Abs64:size=8;break;case FixupKind::Branch26:case FixupKind::Call26:case FixupKind::Cond19:case FixupKind::Adr21:case FixupKind::Adrp21:case FixupKind::Literal19:case FixupKind::AddLo12:case FixupKind::CmpImm12:case FixupKind::CompareBranch19:case FixupKind::TestBranch14:case FixupKind::Relative32:case FixupKind::RelativeSite32:break;default:check(false,"unknown fixup kind");}
        check(f.offset%size==0&&f.offset<=output.size()&&size<=output.size()-f.offset,"fixup site alignment/range");
        for(std::size_t i=0;i<size;i++)check(touched.insert(f.offset+i).second,"overlapping fixups");
        auto value=addend(f.value,f.add);std::uint32_t word=0;for(unsigned i=0;i<4;i++)word|=std::uint32_t(input[f.offset+i])<<(i*8);
        const auto pc=address(base,f.offset);std::uint64_t result=0;
        switch(f.kind){
        case FixupKind::Branch26:case FixupKind::Call26:check((word&0xfc000000u)==(f.kind==FixupKind::Call26?0x94000000u:0x14000000u),"branch fixup template mismatch");result=Instruction::branch(pc,value,f.kind==FixupKind::Call26).word();break;
        case FixupKind::Cond19:check((word&0xff000010u)==0x54000000u,"conditional fixup template mismatch");result=Instruction::cond(pc,value,word&15).word();break;
        case FixupKind::Adr21:case FixupKind::Adrp21:check((word&0x9f000000u)==(f.kind==FixupKind::Adr21?0x10000000u:0x90000000u),"ADR fixup template mismatch");result=Instruction::adr(decoded(word&31,Width::X64),pc,value,f.kind==FixupKind::Adrp21).word();break;
        case FixupKind::Literal19:check((word&0xff000000u)==0x58000000u||(word&0xff000000u)==0x18000000u,"literal fixup template mismatch");result=Instruction::literal(decoded(word&31,(word&0x40000000u)?Width::X64:Width::W32),pc,value).word();break;
        case FixupKind::AddLo12:check((word&0xffc00000u)==0x91000000u&&(word&31)<29&&((word>>5)&31)<29,"ADD low12 fixup template mismatch");result=Instruction::add_imm(Reg::x(word&31),Reg::x((word>>5)&31),value&4095).word();break;
        case FixupKind::Abs64:result=value;break;
        case FixupKind::CmpImm12:check((word&0xffc0001fu)==0x7100001fu&&f.add==0&&value<=4095,"CMP fixup template/value mismatch");result=Instruction::cmp_imm(decoded((word>>5)&31,Width::W32,true),static_cast<unsigned>(value)).word();break;
        case FixupKind::CompareBranch19:case FixupKind::TestBranch14:{
            const bool test=f.kind==FixupKind::TestBranch14;
            check((word&0x7e000000u)==(test?0x36000000u:0x34000000u),"CB/TB fixup template mismatch");
            check(value%4==0,"CB/TB target alignment");auto imm=signed_bits(distance(pc,value)/4,test?14:19);
            const auto mask=test?0x0007ffe0u:0x00ffffe0u;result=(word&~mask)|(imm<<5);break;
        }
        case FixupKind::Relative32:result=signed_bits(distance(base,value),32);break;
        case FixupKind::RelativeSite32:result=signed_bits(distance(pc,value),32);break;
        }
        for(std::size_t i=0;i<size;i++)output[f.offset+i]=static_cast<std::uint8_t>(result>>(i*8));
    }
    return output;
}
enum class LabelKind { Code, Data };
struct Label {std::uint64_t owner;std::size_t id;LabelKind kind;};
class Emitter {
    struct Binding {LabelKind kind;bool bound=false;std::size_t offset=0;};
    struct Pending {FixupKind kind;std::size_t offset;Label label;};
    std::uint64_t owner_;std::vector<std::uint8_t> bytes_;std::vector<Binding> labels_;std::vector<Pending> pending_;std::set<std::size_t> instructions_;
    static std::uint64_t owner(){static std::atomic<std::uint64_t> next{1};auto n=next.load();for(;;){check(n!=UINT64_MAX,"label owner space exhausted");if(next.compare_exchange_weak(n,n+1))return n;}}
    const Binding& binding(Label l)const{check(l.owner==owner_&&l.id<labels_.size()&&labels_[l.id].kind==l.kind,"foreign/unknown label");return labels_[l.id];}
public:
    explicit Emitter(const RegisterRoleLayout& roles={}):owner_(owner()){roles.validate();}
    Emitter(const Emitter&)=delete;Emitter& operator=(const Emitter&)=delete;
    std::size_t offset()const{return bytes_.size();}
    Label label(LabelKind kind=LabelKind::Code){check(kind==LabelKind::Code||kind==LabelKind::Data,"unknown label kind");labels_.push_back({kind});return {owner_,labels_.size()-1,kind};}
    void bind(Label l){binding(l);auto& b=labels_[l.id];check(!b.bound,"duplicate label binding");if(l.kind==LabelKind::Code)check(offset()%4==0,"code label alignment");b.bound=true;b.offset=offset();}
    void align(unsigned alignment){check(alignment&&alignment<=4096&&(alignment&(alignment-1))==0,"invalid alignment");while(offset()%alignment)bytes_.push_back(0);}
    void emit(Instruction i){check(offset()%4==0,"instruction alignment");instructions_.insert(offset());for(unsigned s=0;s<32;s+=8)bytes_.push_back(static_cast<std::uint8_t>(i.word()>>s));}
    void data64(std::uint64_t n){check(offset()%8==0,"data64 alignment");for(unsigned s=0;s<64;s+=8)bytes_.push_back(static_cast<std::uint8_t>(n>>s));}
    void reference(FixupKind kind,Label l,Instruction placeholder){binding(l);check(kind!=FixupKind::Abs64&&kind!=FixupKind::CmpImm12&&kind!=FixupKind::Relative32&&kind!=FixupKind::RelativeSite32,"reference requires an address instruction fixup");pending_.push_back({kind,offset(),l});emit(placeholder);}
    void pointer(Label l){binding(l);check(offset()%8==0,"pointer alignment");pending_.push_back({FixupKind::Abs64,offset(),l});data64(0);}
    std::vector<std::uint8_t> finish(std::uint64_t base)const{
        std::vector<RelocationFixup> fixes;
        for(auto p:pending_){auto& b=binding(p.label);check(b.bound,"unbound label");
            if(p.kind==FixupKind::Branch26||p.kind==FixupKind::Call26||p.kind==FixupKind::Cond19||p.kind==FixupKind::CompareBranch19||p.kind==FixupKind::TestBranch14)check(b.kind==LabelKind::Code&&instructions_.contains(b.offset),"control label must name an instruction");
            if(p.kind==FixupKind::Literal19)check(b.kind==LabelKind::Data&&b.offset<=bytes_.size()&&8<=bytes_.size()-b.offset,"literal label must name at least eight data bytes");
            fixes.push_back({p.kind,p.offset,address(base,b.offset)});
        }
        return apply_fixups(bytes_,base,fixes);
    }
};
} // namespace catprotect::a64
