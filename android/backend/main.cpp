// SPDX-License-Identifier: GPL-3.0-only
// Android adaptation of the pinned myVMP frontend/runtime. No ELF rewriting here.
#include "myvmp/protect/aarch64.hpp"
#include "myvmp/runtime/aarch64.hpp"
#include "myvmp/ir/analysis.hpp"
#include "myvmp/arm64/decoder.hpp"
#include "stack_analysis.hpp"
#include "codegen/entry.hpp"
#include "codegen/mutation.hpp"
#include "codegen/handler.hpp"
#include "codec/constants.hpp"
#include "codegen/layout_constants.hpp"
#include <fstream>
#include <algorithm>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <map>
#include <set>
#include <sstream>

namespace {
bool supported_jni_target(std::uint64_t target) {
    if ((target >> 16) != UINT64_C(0x4a4e00000000) || target%4) return false;
    switch ((target & 0xffff) >> 2) {
    case 4: case 17: case 168: case 169: case 170: case 171: case 184: case 192: case 228: return true;
    default: return false;
    }
}
std::string json_string(const std::string& value) {
    std::string result = "\"";
    constexpr char hex[] = "0123456789abcdef";
    for (const unsigned char ch : value) {
        if (ch == '"' || ch == '\\') { result += '\\'; result += char(ch); }
        else if (ch < 0x20) {
            result += "\\u00";
            result += hex[ch >> 4]; result += hex[ch & 15];
        } else result += char(ch);
    }
    return result + '"';
}

std::string entry_fields(const catprotect::a64::EntryPlan& entry,std::uint64_t span,std::uint32_t seed) {
    std::ostringstream hex;hex<<std::hex<<std::setfill('0');
    for(auto b:entry.bytes)hex<<std::setw(2)<<static_cast<unsigned>(b);
    std::ostringstream tail;tail<<std::hex<<std::setfill('0');
    for(auto b:catprotect::a64::erase_tail(span,entry.bytes.size(),seed))tail<<std::setw(2)<<static_cast<unsigned>(b);
    return ",\"entry_kind\":"+json_string(entry.name())+",\"entry_hex\":"+json_string(hex.str())+",\"entry_tail_hex\":"+json_string(tail.str())+
        ",\"entry_size\":"+std::to_string(entry.bytes.size())+",\"entry_scratch\":"+std::to_string(entry.scratch)+
        ",\"entry_position_independent\":"+(entry.position_independent?"true":"false");
}

std::string mutation_fields(const std::string& mode,const catprotect::a64::NativeMutation& m){
    std::uint64_t hash=UINT64_C(14695981039346656037);for(auto b:m.code){hash^=b;hash*=UINT64_C(1099511628211);}
    std::ostringstream out;out<<",\"protection_mode\":"<<json_string(mode)<<",\"executed_passes\":"<<(mode=="mutation"?"[\"arm64-native-mutation\"]":"[\"arm64-native-mutation\",\"arm64-vm\"]")
        <<",\"mutation_rewrites\":"<<m.rewritten<<",\"mutation_relocations\":"<<m.relocated<<",\"mutation_fixed_pc\":"<<(m.fixed?"true":"false")
        <<",\"mutation_output_bytes\":"<<m.code.size()<<",\"mutation_output_fnv64\":"<<json_string(std::to_string(hash))<<",\"mutation_live_policy\":\"all-gpr-and-nzcv-live\",\"mutation_rows\":[";
    bool first=true;for(auto r:m.rows){if(!first)out<<',';first=false;out<<"{\"source\":"<<r.source<<",\"output\":"<<r.output<<",\"kind\":"<<json_string(r.kind)<<",\"words\":"<<r.words<<'}';}
    out<<']';return out.str();
}

std::string handler_fields(const myvmp::runtime::Aarch64RuntimeLayout& layout){
    std::string result="[";bool first=true;
    for(const auto& h:layout.handlers){if(!first)result+=",";first=false;
        result+="{\"logical\":"+std::to_string(h.logical)+",\"physical\":"+std::to_string(h.physical)+",\"gate\":"+std::to_string(h.gate)+",\"body\":"+std::to_string(h.body)+",\"name\":"+json_string(h.name)+",\"branch_first\":"+(h.branch_first?"true":"false")+"}";}
    return result+"]";
}
std::string call_pc_fields(const myvmp::bytecode::Image& image,const myvmp::vm::SiblingVmImage* sibling){
    const auto bytes=myvmp::bytecode::decode_payload(image);std::ostringstream out;out<<'[';bool first=true;
    for(std::size_t pc=0;pc<bytes.size();){
        const auto* profile=&image.profile;
        if(sibling){
            auto block=std::find_if(image.blocks.begin(),image.blocks.end(),[&](const auto& b){return b.payload_offset<=pc&&pc<b.payload_offset+b.payload_size;});
            if(block==image.blocks.end())throw std::runtime_error("call PC outside CFG");
            auto n=static_cast<std::size_t>(block-image.blocks.begin());
            profile=sibling->block_profile_ids[n]==sibling->partition.primary_profile_id?&sibling->primary_profile:&sibling->secondary_profile;
        }
        auto op=profile->logical(bytes.at(pc));auto next=pc+1+myvmp::bytecode::operand_size(op);
        if(op==myvmp::bytecode::Opcode::CallNative||op==myvmp::bytecode::Opcode::CallNativeReg){
            auto at=pc+(op==myvmp::bytecode::Opcode::CallNative?9:2);std::uint64_t link=0;
            for(unsigned n=0;n<8;++n)link|=std::uint64_t(bytes.at(at+n))<<(8*n);
            if(!first)out<<',';
            first=false;out<<"{\"bytecode_pc\":"<<pc<<",\"continuation_pc\":"<<next<<",\"guest_call_pc\":"<<(link?link-4:0)<<",\"guest_return_pc\":"<<link<<",\"tail_call\":"<<(link?"false":"true")<<'}';
        }
        pc=next;
    }
    out<<']';return out.str();
}
std::string layout_fields(const myvmp::runtime::Aarch64RuntimeLayout& layout){
    std::ostringstream out;out<<",\"dispatch_banks\":"<<layout.banks<<",\"dispatch_bank_stride\":"<<unsigned(layout.stride)<<",\"runtime_role_layout\":"<<layout.role<<",\"runtime_role_registers\":[";
    for(unsigned n=0;n<8;++n){if(n)out<<',';out<<layout.scratch[n];}out<<"],\"runtime_layout_spec_sha256\":"<<json_string(catprotect::a64::kLayoutSpecSha256)<<",\"runtime_instruction_slots\":[";bool first=true;
    for(auto i:layout.instructions){if(!first)out<<',';first=false;out<<"{\"pc\":"<<i.pc<<",\"slot\":"<<unsigned(i.slot)<<'}';}
    out<<"],\"runtime_threaded_tails\":[";first=true;
    for(auto t:layout.tails){if(!first)out<<',';first=false;out<<"{\"code\":"<<t.code<<",\"literal\":"<<t.literal<<",\"target\":"<<t.target<<'}';}
    out<<']';return out.str();
}

std::string profile_rejection(const myvmp::ir::Program& program, bool allow_calls = false, bool allow_fp = false, bool atomic = false, bool hardened = false) {
    using O = myvmp::ir::Opcode;
    for (const auto& i : program.instructions()) {
        switch (i.opcode) {
        case O::PacReturn: if(!hardened)return "PAC requires hardened lab profile"; break;
        case O::ReadThreadPointer:
            if (allow_calls) break;
            return "v1 rejects thread context: ReadThreadPointer";
        case O::CallNative: case O::CallNativeReg: case O::CallVm:
            if (allow_calls) break;
            return "v1 rejects calls/atomics: " + myvmp::ir::to_string(i.opcode);
        case O::ClearExclusive:
        case O::LoadAcquire: case O::StoreRelease:
        case O::LoadExclusive: case O::StoreExclusive:
        case O::LoadExclusivePair: case O::StoreExclusivePair: case O::CompareSwap:
            if(atomic)break;
            return "v1 rejects calls/atomics: " + myvmp::ir::to_string(i.opcode);
        default: break;
        }
        if (((i.opcode == O::ReadFpState || i.opcode == O::WriteFpState) || (i.opcode >= O::LoadFpImm64 && i.opcode <= O::FpSelect) ||
            (i.opcode >= O::VectorBinary && i.opcode <= O::VectorMoveImmZero)) && !allow_fp)
            return "v1 rejects FP/SIMD: " + myvmp::ir::to_string(i.opcode);
    }
    return {};
}

void inspect(const myvmp::elf::ElfFile& image, const myvmp::elf::Symbol& symbol) {
    const auto bytes = image.read_va(symbol.value, symbol.size);
    if (!bytes || bytes->empty() || bytes->size() % 4)
        throw std::runtime_error("inspection needs a nonempty aligned region");
    const auto artifact = myvmp::protect::Aarch64Protector{}.dry_run(image, symbol, 1);
    auto reason = artifact.liftable ? profile_rejection(artifact.program) : artifact.reason;
    if(reason.empty()) {
        try {catprotect::analyze_stack(artifact.program);}
        catch(const std::exception& error) {reason=error.what();}
    }
    const bool enabled = artifact.liftable && reason.empty();
    std::cout << "{\"schema\":1,\"bytecode_revision\":4,\"instructions\":[";
    bool first = true;
    bool decoded_all = true;
    for (std::size_t offset=0; offset<bytes->size(); offset+=4) {
        std::uint32_t word = 0;
        for (unsigned b=0;b<4;++b) word |= std::uint32_t((*bytes)[offset+b]) << (b*8);
        const auto decoded = myvmp::arm64::Decoder{}.decode(word);
        decoded_all &= decoded.has_value();
        if (!first) std::cout << ',';
        first = false;
        std::cout << "{\"offset\":" << offset << ",\"word\":" << word
                  << ",\"decoded\":" << (decoded ? "true" : "false")
                  << ",\"mnemonic\":" << json_string(decoded ? myvmp::arm64::to_string(decoded->mnemonic) : "unknown") << '}';
    }
    std::cout << "],\"stages\":{\"decode_only\":" << (decoded_all ? "true" : "false")
              << ",\"modeled\":" << (artifact.program.instructions().empty() ? "false" : "true")
              << ",\"runtime_implemented\":" << (enabled ? "true" : "null")
              << ",\"profile_enabled\":" << (enabled ? "true" : "false")
              << ",\"target_verified\":false},\"reason\":" << json_string(reason) << "}\n";
}
}

int main(int argc, char** argv) {
    try {
        if(argc>=4 && std::string(argv[1])=="--stub") {
            using namespace catprotect::a64;
            const std::string kind=argv[2];auto number=[&](int n){return std::stoull(argv[n],nullptr,0);};
            const auto va=number(3);std::vector<std::uint8_t> bytes;unsigned frame=0,calls=0;
            if(kind=="call"&&argc==5){append_instruction(bytes,Instruction::branch(va,number(4),true));calls=1;}
            else {
                HandlerPlan plan;
                if(kind=="constructor"&&argc>=5){std::vector<std::uint64_t> targets;for(int n=4;n<argc;++n)targets.push_back(number(n));plan=constructor_plan(targets);}
                else if(kind=="gateway"&&argc==8){check(number(7)<=64,"gateway stack limit");plan=gateway_plan(number(4),number(5),number(6),static_cast<unsigned>(number(7)));}
                else if(kind=="relro"&&argc==7)plan=relro_plan(number(4),number(5),number(6));
                else if(kind=="jni"&&argc==6){check(number(4)<30&&number(4)!=18,"JNI source register");plan=jni_plan(static_cast<unsigned>(number(4)),number(5));}
                else throw std::invalid_argument("unknown stub kind/arguments");
                bytes=plan.finish(va);frame=plan.frame_bytes();calls=plan.call_count();
            }
            std::ostringstream hex;hex<<std::hex<<std::setfill('0');for(auto b:bytes)hex<<std::setw(2)<<static_cast<unsigned>(b);
            std::cout<<"{\"schema\":1,\"code_hex\":"<<json_string(hex.str())<<",\"code_bytes\":"<<bytes.size()<<",\"frame_bytes\":"<<frame<<",\"calls\":"<<calls<<"}\n";return 0;
        }
        if(argc==6 && std::string(argv[1])=="--entry") {
            const std::string policy=argv[5];
            if(policy!="pie" && policy!="exec")throw std::invalid_argument("invalid entry policy");
            const auto entry=catprotect::a64::plan_entry(std::stoull(argv[2],nullptr,0),std::stoull(argv[3],nullptr,0),std::stoull(argv[4],nullptr,0),policy=="pie");
            std::cout<<"{\"schema\":1"<<entry_fields(entry,std::stoull(argv[4],nullptr,0),0)<<"}\n";return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--inspect") {
            const auto image = myvmp::elf::ElfFile::parse(argv[2]);
            const myvmp::elf::Symbol symbol{.name="inspection", .info=2, .section_index=1,
                .value=std::stoull(argv[3],nullptr,0), .size=std::stoull(argv[4],nullptr,0)};
            inspect(image,symbol);
            return 0;
        }
        if (argc != 8 && argc != 9) throw std::runtime_error(
            "usage: catprotect-arm64 input.so va size payload-va seed output.bin profile");
        auto image = myvmp::elf::ElfFile::parse(argv[1]);
        myvmp::elf::Symbol symbol{.name="selected-region", .info=2, .section_index=1,
            .value=std::stoull(argv[2], nullptr, 0), .size=std::stoull(argv[3], nullptr, 0)};
        const auto seed = static_cast<std::uint32_t>(std::stoull(argv[5], nullptr, 0));
        if (!seed) throw std::runtime_error("seed must be nonzero");
        auto profile = std::string(argv[7]);std::string mode="vm";
        if(profile.ends_with("+mutation")){mode="mutation";profile.resize(profile.size()-9);}
        const bool hardened=profile.ends_with("+hardened");if(hardened)profile.resize(profile.size()-9);
        const bool atomic=profile.ends_with("+atomic");if(atomic)profile.resize(profile.size()-7);
        const bool a12=profile.ends_with("+a12");
        if(a12)profile.resize(profile.size()-4);
        const bool fp = profile=="fp-call-lab-v2"||profile=="fp-leaf-lab-v2";
        const bool lab = profile == "integer-call-lab-v1"||profile=="fp-call-lab-v2";
        if ((!lab && ((profile != "integer-leaf-v1"&&profile!="fp-leaf-lab-v2") || argc != 8)) || (lab && argc != 9))
            throw std::runtime_error("unsupported profile or missing lab ABI contracts");
        std::uint64_t registry_va=0;
        if(lab) {
            const auto registry=image.find_symbol("catprotect_stack_registry");
            const auto guard_abi=image.find_symbol("catprotect_stack_guard_abi");
            if(!guard_abi || guard_abi->size!=8 ||
                image.read_value_va(guard_abi->value,8)!=UINT64_C(0x4350475347000001))
                throw std::runtime_error("call lab requires stack_guard ABI version 1");
            if(!registry || !registry->section_index || (registry->info&15)!=1 ||
               registry->size!=128*64 || registry->value%64)
                throw std::runtime_error("call lab requires the linked stack_guard registry provider");
            bool writable=false;
            for(const auto& segment:image.segments())if(segment.type==1 && (segment.flags&2) &&
                segment.vaddr<=registry->value && registry->value+registry->size<=segment.vaddr+segment.memsz)writable=true;
            if(!writable)throw std::runtime_error("guard registry is not in writable LOAD memory");
            for(const auto& segment:image.segments())if(segment.type==0x6474e552u &&
                registry->value<segment.vaddr+segment.memsz && segment.vaddr<registry->value+registry->size)
                throw std::runtime_error("guard registry overlaps RELRO");
            registry_va=registry->value;
        }
        std::map<std::uint64_t,myvmp::arm64::NativeCallContract> contracts;
        std::set<std::uint64_t> used;
        unsigned incoming_bytes=64;
        myvmp::arm64::NativeCallContracts resolver;
        if (lab) {
            std::ifstream file(argv[8]);
            std::string line;
            if (!std::getline(file,line) || (line != "CATPROTECT_CALL_ABI_V2" && line != "CATPROTECT_CALL_ABI_V3" && line != "CATPROTECT_CALL_ABI_V4"))
                throw std::runtime_error("invalid lab ABI contract header");
            const bool v4=line=="CATPROTECT_CALL_ABI_V4";
            const bool v3 = v4 || line == "CATPROTECT_CALL_ABI_V3";
            if(!std::getline(file,line))throw std::runtime_error("missing entry stack ABI");
            std::istringstream entry_row(line);
            std::string entry_tag,entry_extra;
            if(!(entry_row>>entry_tag>>std::hex>>incoming_bytes) || entry_tag!="ENTRY" ||
                incoming_bytes>64 || incoming_bytes%8 || (entry_row>>entry_extra))
                throw std::runtime_error("invalid entry stack ABI");
            while (std::getline(file,line)) {
                if (line.empty()) continue;
                std::istringstream row(line);
                std::uint64_t pc=0,stack=0,target=0,flags=0,landing=0;
                std::string extra;
                if (!(row >> std::hex >> pc >> stack >> target) || (v3 && !(row >> flags)) || (v4 && !(row >> landing)) || (landing && (landing<symbol.value||landing>=symbol.value+symbol.size||landing%4)) || flags>1 || (row >> extra) ||
                    (flags && (stack || target>=(UINT64_C(1)<<48))) ||
                    pc < symbol.value || pc >= symbol.value+symbol.size || pc%4 ||
                    stack > 64 || stack%8 || !target || target%4 || symbol.value>=(UINT64_C(1)<<48) ||
                    (target>=(UINT64_C(1)<<48) && !supported_jni_target(target)) ||
                    ((target>>16)==UINT64_C(0x4a4e00000000) && stack!=0) ||
                    !contracts.emplace(pc,myvmp::arm64::NativeCallContract{
                        static_cast<std::uint8_t>(stack),target,flags!=0,landing,v4}).second)
                    throw std::runtime_error("invalid or duplicate lab ABI call site");
            }
            resolver = [&](std::uint64_t pc) {
                const auto it=contracts.find(pc);
                if (it==contracts.end()) throw std::runtime_error("missing ABI contract for call site");
                used.insert(pc);
                return it->second;
            };
        }
        catprotect::a64::NativeMutation mutation;
        // VM always receives the PC/length-preserving native mutation pass.
        // Native call sites and guest exception/nonlocal PC maps stay valid.
        if(mode=="vm"){
            auto original=image.read_va(symbol.value,symbol.size);if(!original)throw std::invalid_argument("mutation input unavailable");
            mutation=catprotect::a64::mutate_native(*original,symbol.value,symbol.value,seed,true);
            image=image.with_code_bytes(symbol.value,mutation.code);
        }
        auto artifact = myvmp::protect::Aarch64Protector{}.dry_run(image, symbol, seed, std::nullopt, resolver);
        if (!artifact.liftable) throw std::runtime_error(artifact.reason);
        if (lab && used.size()!=contracts.size()) throw std::runtime_error("unused ABI call site declaration");
        // V1 deliberately excludes call/atomic/FP/SIMD instructions until target gates
        // cover their semantics and ABI. An unsupported function never becomes a no-op.
        const auto rejection = profile_rejection(artifact.program,lab,fp,atomic,hardened);
        if (!rejection.empty()) throw std::runtime_error(rejection);
        const auto stack=catprotect::analyze_stack(artifact.program,incoming_bytes);
        const auto entry=catprotect::a64::plan_entry(symbol.value,std::stoull(argv[4],nullptr,0),symbol.size,image.is_pie_or_shared());
        if(mode=="mutation"){
            auto original=image.read_va(symbol.value,symbol.size);if(!original)throw std::invalid_argument("mutation input unavailable");
            if(entry.name()!=std::string("b26"))throw std::invalid_argument("native mutation requires a scratch-free direct entry");
            mutation=catprotect::a64::mutate_native(*original,symbol.value,std::stoull(argv[4],nullptr,0),seed);
            std::ofstream out(argv[6],std::ios::binary);out.write(reinterpret_cast<const char*>(mutation.code.data()),mutation.code.size());if(!out)throw std::runtime_error("cannot write mutated payload");
            std::cout<<"{\"payload_bytes\":"<<mutation.code.size()<<entry_fields(entry,symbol.size,seed)<<mutation_fields(mode,mutation)
                <<",\"native_abi_preserved\":true,\"thread_stack_guard\":false,\"bytecode_revision\":0,\"a12_enabled\":false,\"experimental\":"<<(lab?"true":"false")<<",\"profile\":"<<json_string(profile)<<"}\n";return 0;
        }
        if(a12){
            if(myvmp::ir::CFGAnalysis::build(artifact.program).blocks().size()>1){
                auto peer=seed^0x9e3779b9u;if(!peer||peer==seed)peer=seed+1;
                artifact.sibling_bytecode=myvmp::vm::encode_sibling(artifact.program,{.primary_seed=seed,.secondary_seed=peer,.partition_seed=seed^0xc1234567u,.key=artifact.bytecode.key,.native_fusion=true});
                artifact.bytecode=artifact.sibling_bytecode->image;
            }else artifact.bytecode=myvmp::bytecode::encode(artifact.program,{.key=artifact.bytecode.key,.profile=artifact.bytecode.profile,.diversify_immediates=true,.diversification_seed=seed,.shuffle_blocks=true,.native_fusion=true});
        }
        auto layout=artifact.sibling_bytecode?myvmp::runtime::aarch64_runtime_layout(*artifact.sibling_bytecode):myvmp::runtime::aarch64_runtime_layout(artifact.bytecode);
        const auto codec=artifact.sibling_bytecode?myvmp::runtime::aarch64_runtime_codec_layout(*artifact.sibling_bytecode):myvmp::runtime::aarch64_runtime_codec_layout(artifact.bytecode);
        const myvmp::runtime::Aarch64RuntimeContext runtime_context{.function_va=symbol.value,.payload_va=std::stoull(argv[4],nullptr,0),.stack_registry_va=registry_va};
        auto payload=artifact.sibling_bytecode?myvmp::runtime::build_aarch64_runtime_payload(*artifact.sibling_bytecode,runtime_context):myvmp::runtime::build_aarch64_runtime_payload(artifact.bytecode,runtime_context);
        if(hardened)for(auto& h:layout.handlers){
            const auto branch=catprotect::a64::Instruction::branch(h.gate+4,h.body).word();
            for(unsigned n=0;n<4;++n){payload.at(h.gate+n)=static_cast<std::uint8_t>(0xd50324dfu>>(8*n));payload.at(h.gate+4+n)=static_cast<std::uint8_t>(branch>>(8*n));}h.branch_first=false;
        }
        std::ostringstream source_map;source_map<<'[';bool source_first=true;
        for(auto [source,pc]:artifact.bytecode.source_pcs){if(!source_first)source_map<<',';source_first=false;source_map<<"{\"guest_pc\":"<<source<<",\"bytecode_pc\":"<<pc<<'}';}source_map<<']';
        std::ofstream out(argv[6], std::ios::binary);
        out.write(reinterpret_cast<const char*>(payload.data()), payload.size());
        if (!out) throw std::runtime_error("cannot write payload");
        std::cout << "{\"payload_bytes\":" << payload.size()<<entry_fields(entry,symbol.size,seed)<<mutation_fields(mode,mutation)
                  << ",\"atomic_lab_enabled\":"<<(atomic?"true":"false")<<",\"hardened_bti\":"<<(hardened?"true":"false")
                  << ",\"fp_lab_enabled\":"<<(fp?"true":"false")<< ",\"a12_enabled\":"<<(a12?"true":"false")<<",\"sibling_profiles\":"<<(artifact.sibling_bytecode?2:1)
                  << ",\"state_bridge\":"<<json_string(artifact.sibling_bytecode?"integer-copy-all-v1":"none")
                  << ",\"static_cross_profile_edges\":"<<(artifact.sibling_bytecode?artifact.sibling_bytecode->partition.bridges.size():0)
                  << ",\"native_fused_handlers\":"<<std::count_if(layout.handlers.begin(),layout.handlers.end(),[](auto h){return h.logical==0x1d;})
                  << ",\"blocks\":" << artifact.bytecode.blocks.size()
                  << ",\"runtime_bytes\":" << layout.code_size
                  << ",\"runtime_template_bytes\":"<<layout.template_size
                  << ",\"runtime_dispatch\":"<<json_string(layout.threaded?"relative-threaded-v1":"relative-table-v1")<<",\"dispatch_table_offset\":"<<layout.table<<layout_fields(layout)
                  << ",\"dispatch_gates_begin\":"<<layout.gates_begin<<",\"dispatch_gates_end\":"<<layout.gates_end
                  << ",\"runtime_kept_instructions\":"<<layout.kept_instructions<<",\"runtime_original_instructions\":"<<layout.original_instructions
                  << ",\"runtime_handlers\":"<<handler_fields(layout)
                  << ",\"native_call_pc_map\":"<<call_pc_fields(artifact.bytecode,artifact.sibling_bytecode?&*artifact.sibling_bytecode:nullptr)
                  << ",\"source_pc_map\":"<<source_map.str()
                  << ",\"runtime_variant_mask\":"<<artifact.bytecode.profile.handler_variant_mask
                  << ",\"dispatch_index_xor\":"<<static_cast<unsigned>(artifact.bytecode.profile.dispatcher_xor_key)
                  << ",\"runtime_first_slot\":"<<static_cast<unsigned>(myvmp::bytecode::decode_payload(artifact.bytecode).at(0)^artifact.bytecode.profile.dispatcher_xor_key)
                  << ",\"field_codec\":\"arx-field-v1\",\"codec_spec_sha256\":"<<json_string(catprotect::codec::kSpecSha256)
                  << ",\"bytecode_bytes\":"<<codec.payload_bytes<<",\"codec_instruction_count\":"<<codec.instructions<<",\"codec_control_edges\":"<<codec.edges
                  << ",\"codec_bitmap_bytes\":"<<codec.bitmap_bytes<<",\"bytecode_offset\":"<<(artifact.sibling_bytecode?myvmp::runtime::aarch64_runtime_bytecode_offset(*artifact.sibling_bytecode):myvmp::runtime::aarch64_runtime_bytecode_offset(artifact.bytecode))
                  << ",\"bytecode_revision\":4,\"experimental\":" << ((lab||fp||atomic||hardened)?"true":"false")
                  << ",\"thread_stack_guard\":" << (lab?"true":"false")
                  << ",\"jni_slot_contracts\":true,\"jni_supported_slots\":[4,17,168,169,170,171,184,192,228],\"noreturn_contracts\":true,\"thread_pointer_read\":true"
                  << ",\"stack_analysis\":{\"status\":\"proven\",\"maximum_bytes\":" << stack.maximum_bytes
                  << ",\"indexed_access_checks\":" << stack.indexed_access_checks
                  << ",\"procedures\":" << stack.procedures << ",\"checked_instructions\":" << stack.checked_instructions
                  << ",\"scope\":\"selected_ir_and_internal_callvm\",\"window_bytes\":65536,\"internal_depth_limit\":256"
                  << ",\"incoming_stack_bytes\":" << incoming_bytes << "}"
                  << ",\"profile\":" << json_string(profile) << "}\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "protection rejected: " << e.what() << '\n';
        return 2;
    }
}
