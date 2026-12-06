#include "myvmp/runtime/aarch64.hpp"
#include "codegen/a64.hpp"
#include "codegen/patch.hpp"
#include "codegen/dispatch.hpp"
#include "codec/cfg.hpp"
#include "myvmp/runtime/state_bridge.hpp"
#include "myvmp/runtime/format.hpp"
#include "myvmp/runtime/profile_tables.hpp"
#include "myvmp/vm/multi_vm.hpp"

#include <array>
#include <algorithm>
#include <iterator>
#include <stdexcept>

namespace myvmp::runtime {
namespace {

namespace variant_0_0 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_blob.inc"
};
#include "myvmp/runtime/aarch64_layout.inc"
}
namespace variant_0_1 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_r0_t1_blob.inc"
};
#include "myvmp/runtime/aarch64_r0_t1_layout.inc"
}
namespace variant_1_0 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_r1_t0_blob.inc"
};
#include "myvmp/runtime/aarch64_r1_t0_layout.inc"
}
namespace variant_1_1 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_r1_t1_blob.inc"
};
#include "myvmp/runtime/aarch64_r1_t1_layout.inc"
}
namespace variant_2_0 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_r2_t0_blob.inc"
};
#include "myvmp/runtime/aarch64_r2_t0_layout.inc"
}
namespace variant_2_1 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_r2_t1_blob.inc"
};
#include "myvmp/runtime/aarch64_r2_t1_layout.inc"
}
namespace variant_3_0 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_r3_t0_blob.inc"
};
#include "myvmp/runtime/aarch64_r3_t0_layout.inc"
}
namespace variant_3_1 {
constexpr std::uint8_t kRuntimeCode[]{
#include "myvmp/runtime/aarch64_r3_t1_blob.inc"
};
#include "myvmp/runtime/aarch64_r3_t1_layout.inc"
}
using namespace variant_0_0;
constexpr std::size_t kRuntimeBytecodeCapacity = 64 * 1024 - 32;
// Runtime header: payload size, master key, handler mask, block count, dispatcher XOR
// key (stored as u32 for aligned native loading), and entry delta.
constexpr std::size_t kRuntimeHeaderSize = 4 + 4 + 4 + 4 + 4 + 8 + 4;
constexpr std::size_t kBlockBoundarySize = 4;
constexpr std::size_t kOperandSizeTableSize = 256;
constexpr auto kRollingKeyInitialXor = catprotect::codec::kBlockInitial;

constexpr auto kRollingKeyProfileMix = catprotect::codec::kProfileMix;

struct TemplateVariant {catprotect::a64::DispatchTemplate image;std::vector<catprotect::a64::DispatchHandler> handlers;};
template<std::size_t N,class H,std::size_t M> TemplateVariant load_variant(const std::uint8_t(&bytes)[N],std::size_t code,std::size_t end,std::size_t begin,std::size_t gates_end,std::size_t table,std::size_t header,std::size_t bad,std::size_t dispatch,std::size_t resume,const H(&handlers)[M]){
    TemplateVariant result{{std::vector<std::uint8_t>(bytes,bytes+N),code,end,begin,gates_end,table,header,bad,dispatch},{}};
    result.image.extra_roots.push_back(resume);
    for(auto h:handlers){result.handlers.push_back({h.logical,0,h.offset,h.name});}
    return result;
}
TemplateVariant select_variant(const catprotect::a64::RuntimeDispatchPlan& plan){
#define CP_VARIANT(R,T) case R*2+T: return load_variant(variant_##R##_##T::kRuntimeCode,variant_##R##_##T::kLayout_myvmp_stack_guard_meta,variant_##R##_##T::kLayout_myvmp_vector_byte_indices+16,variant_##R##_##T::kLayout_myvmp_dispatch_gates_begin,variant_##R##_##T::kLayout_myvmp_dispatch_gates_end,variant_##R##_##T::kLayout_myvmp_dispatch_table,variant_##R##_##T::kLayout_myvmp_bytecode,variant_##R##_##T::kLayout_myvmp_bad_opcode,variant_##R##_##T::kLayout_myvmp_dispatch,variant_##R##_##T::kLayout_myvmp_exception_resume,variant_##R##_##T::kTemplateHandlers)
    switch(plan.role*2+plan.threaded){CP_VARIANT(0,0);CP_VARIANT(0,1);CP_VARIANT(1,0);CP_VARIANT(1,1);CP_VARIANT(2,0);CP_VARIANT(2,1);CP_VARIANT(3,0);CP_VARIANT(3,1);default:throw std::invalid_argument("unknown runtime role/family");}
#undef CP_VARIANT
}

void needed_opcodes(const std::vector<std::uint8_t>& payload,const bytecode::VmProfile& profile,std::size_t begin,std::size_t end,std::set<std::uint8_t>& needed){
    if(begin>end||end>payload.size())throw std::invalid_argument("handler inventory bytecode range");
    while(begin<end){auto logical=profile.logical(payload[begin]);needed.insert(static_cast<std::uint8_t>(logical));
        const auto bytes=1+bytecode::operand_size(logical);if(bytes>end-begin)throw std::invalid_argument("handler inventory truncated operand");begin+=bytes;}
}
catprotect::a64::DispatchEmission compile_dispatch(const std::set<std::uint8_t>& needed,const bytecode::VmProfile& profile,std::optional<std::uint32_t> variant,std::uint32_t seed){
    const auto plan=catprotect::a64::RuntimeDispatchPlan::from_key(seed);auto variant_template=select_variant(plan);
    std::vector<catprotect::a64::DispatchHandler> handlers;std::set<std::uint8_t> covered;
    for(const auto& h:variant_template.handlers){if(!needed.contains(h.logical))continue;covered.insert(h.logical);
        auto logical=static_cast<bytecode::Opcode>(h.logical);auto physical=profile.physical(logical);
        handlers.push_back({h.logical,static_cast<std::uint8_t>(physical^profile.dispatcher_xor_key),h.body,h.name});auto alias=profile.duplicate_physical(logical);
        if(alias!=physical)handlers.push_back({h.logical,static_cast<std::uint8_t>(alias^profile.dispatcher_xor_key),h.body,h.name});}
    if(covered!=needed)throw std::invalid_argument("bytecode requires unknown native handler");
    return catprotect::a64::emit_dispatch(variant_template.image,handlers,variant,seed,plan);
}
catprotect::a64::DispatchEmission compile_runtime(const bytecode::Image& image){
    auto payload=bytecode::decode_payload(image);std::set<std::uint8_t> needed;needed_opcodes(payload,image.profile,0,payload.size(),needed);
    auto e=compile_dispatch(needed,image.profile,image.profile.handler_variant_mask,image.key);
    for(std::size_t pc=0;pc<payload.size();){e.instructions.push_back({pc,static_cast<std::uint8_t>(payload[pc]^image.profile.dispatcher_xor_key)});pc+=1+bytecode::operand_size(image.profile.logical(payload[pc]));}
    return e;
}
catprotect::a64::DispatchEmission compile_runtime(const vm::SiblingVmImage& sibling){
    sibling.validate();auto payload=bytecode::decode_payload(sibling.image);std::set<std::uint8_t> needed;
    for(std::size_t n=0;n<sibling.image.blocks.size();++n){const auto& block=sibling.image.blocks[n];
        const auto& profile=sibling.block_profile_ids[n]==sibling.partition.primary_profile_id?sibling.primary_profile:sibling.secondary_profile;
        needed_opcodes(payload,profile,block.payload_offset,block.payload_offset+block.payload_size,needed);}
    auto transport=bytecode::fixed_profile();auto e=compile_dispatch(needed,transport,std::nullopt,sibling.image.key);
    for(std::size_t n=0;n<sibling.image.blocks.size();++n){auto b=sibling.image.blocks[n];const auto& p=sibling.block_profile_ids[n]==sibling.partition.primary_profile_id?sibling.primary_profile:sibling.secondary_profile;
        for(auto pc=b.payload_offset;pc<b.payload_offset+b.payload_size;){auto op=p.logical(payload[pc]);e.instructions.push_back({pc,transport.physical(op)});pc+=1+bytecode::operand_size(op);}}
    return e;
}
Aarch64RuntimeLayout describe(const catprotect::a64::DispatchEmission& e){
    Aarch64RuntimeLayout result{e.code.size(),e.template_bytes,e.table,e.gates_begin,e.gates_end,e.original_instructions,e.kept_instructions,{}};
    for(const auto& h:e.handlers){result.handlers.push_back({h.source.logical,h.source.physical,h.gate,h.body,h.source.name,h.branch_first});}
    result.banks=e.plan.banks;result.role=e.plan.role;result.stride=e.plan.stride;result.threaded=e.plan.threaded;result.scratch=e.plan.scratch;
    for(auto i:e.instructions)result.instructions.push_back({i.pc,i.slot});
    for(auto tail:e.tails)result.tails.push_back({tail.code,tail.literal,tail.target});
    return result;
}

std::array<std::uint8_t, 256> opcode_translation(const bytecode::VmProfile& source,
                                                 const bytecode::VmProfile& transport,
                                                 std::uint32_t key,
                                                 std::uint32_t profile_index) {
    std::array<std::uint8_t, 256> table{};
    table.fill(0xffu);
    for (std::size_t physical = 0; physical < table.size(); ++physical) {
        try {
            table[physical] = transport.physical(source.logical(static_cast<std::uint8_t>(physical)));
        } catch (const std::runtime_error&) {
            // Invalid physical values remain fail-closed and reach myvmp_bad_opcode.
        }
        table[physical] ^= static_cast<std::uint8_t>(key) ^
                           static_cast<std::uint8_t>(profile_index * catprotect::codec::kTranslationProfileMix) ^
                           static_cast<std::uint8_t>(physical * catprotect::codec::kTranslationIndexMix);
    }
    return table;
}

void encode_operand_window(std::vector<std::uint8_t>& payload, std::size_t pc,
                           bytecode::Opcode opcode, std::uint32_t key) {
    const auto count = bytecode::operand_size(opcode);
    if (pc >= payload.size() || count > payload.size() - pc - 1) {
        throw std::runtime_error("AArch64 runtime operand window is truncated");
    }
    const auto seed=catprotect::codec::KeyTransition::entry(key,static_cast<std::uint32_t>(pc),payload[pc]);
    catprotect::codec::transform_window(payload,pc+1,count,seed);
}

void encode_runtime_operands(std::vector<std::uint8_t>& payload,
                             const bytecode::VmProfile& profile,
                             std::uint32_t key) {
    for (std::size_t pc = 0; pc < payload.size();) {
        const auto opcode = profile.logical(payload[pc]);
        payload[pc]^=catprotect::a64::RuntimeDispatchPlan::from_key(key).mask(pc);
        encode_operand_window(payload, pc, opcode, key);
        pc += 1 + bytecode::operand_size(opcode);
    }
}

void encode_multi_runtime_operands(std::vector<std::uint8_t>& payload,
                                   const vm::SiblingVmImage& sibling) {
    for (std::size_t block_index = 0; block_index < sibling.image.blocks.size(); ++block_index) {
        const auto& block = sibling.image.blocks[block_index];
        const auto& profile = sibling.block_profile_ids[block_index] ==
                                      sibling.partition.primary_profile_id
                                  ? sibling.primary_profile : sibling.secondary_profile;
        const auto end = block.payload_offset + block.payload_size;
        const auto owner = sibling.block_profile_ids[block_index] ==
                                   sibling.partition.primary_profile_id ? 0u : 1u;
        const auto opcode_mask = static_cast<std::uint8_t>(sibling.image.key) ^
                                 static_cast<std::uint8_t>(block_index * catprotect::codec::kBlockWhitening) ^
                                 static_cast<std::uint8_t>(owner * catprotect::codec::kProfileWhitening);
        for (std::size_t pc = block.payload_offset; pc < end;) {
            const auto opcode = profile.logical(payload[pc]);
            payload[pc] ^= opcode_mask^catprotect::a64::RuntimeDispatchPlan::from_key(sibling.image.key).mask(pc);
            encode_operand_window(payload, pc, opcode, sibling.image.key);
            pc += 1 + bytecode::operand_size(opcode);
        }
    }
}

void require_bytes(const std::vector<std::uint8_t>& payload, std::size_t pc, std::size_t count) {
    if (pc > payload.size() || count > payload.size() - pc) {
        throw std::runtime_error("AArch64 runtime bytecode operand is truncated");
    }
}

std::uint64_t read_u64(const std::vector<std::uint8_t>& payload, std::size_t offset) {
    require_bytes(payload, offset, 8);
    std::uint64_t value = 0;
    for (unsigned shift = 0; shift < 64; shift += 8) {
        value |= static_cast<std::uint64_t>(payload[offset + shift / 8]) << shift;
    }
    return value;
}

void write_u64(std::vector<std::uint8_t>& payload, std::size_t offset, std::uint64_t value) {
    require_bytes(payload, offset, 8);
    for (unsigned shift = 0; shift < 64; shift += 8) {
        payload[offset + shift / 8] = static_cast<std::uint8_t>(value >> shift);
    }
}

void rewrite_branch_targets(std::vector<std::uint8_t>& payload,
                            const bytecode::VmProfile& profile) {
    std::size_t pc = 0;
    std::vector<std::size_t> offsets;
    while (pc < payload.size()) {
        offsets.push_back(pc);
        const auto physical = payload[pc++];
        const auto opcode = profile.logical(physical);
        const auto operands = bytecode::operand_size(opcode);
        require_bytes(payload, pc, operands);
        pc += operands;
        if (opcode == bytecode::Opcode::Halt) {
            if (pc != payload.size()) {
                throw std::runtime_error("AArch64 runtime bytecode continues after Halt");
            }
            break;
        }
    }
    pc = 0;
    while (pc < payload.size()) {
        const auto opcode = profile.logical(payload[pc]);
        const auto operand_offset = bytecode::control_target_offset(opcode);
        if (operand_offset.has_value() && opcode != bytecode::Opcode::JumpBlock) {
            const auto target_offset = pc + *operand_offset;
            const auto target = bytecode::read_u32_le(payload, target_offset);
            if (target >= offsets.size() || offsets[target] > 0xffffffffu) {
                throw std::runtime_error("AArch64 runtime branch target is out of range");
            }
            bytecode::write_u32_le(payload, target_offset, static_cast<std::uint32_t>(offsets[target]));
        }
        const auto operands = bytecode::operand_size(opcode);
        pc += 1 + operands;
        if (opcode == bytecode::Opcode::Halt) {
            break;
        }
    }
}

std::uint32_t next_block_key(std::uint32_t key,std::uint32_t index){return catprotect::codec::KeyTransition::block(key,index);}

void crypt_aarch64_runtime_payload(std::vector<std::uint8_t>& payload, std::uint32_t key,
                                   const std::vector<bytecode::BasicBlock>& blocks) {
    catprotect::codec::crypt_stream(payload, key);
    if (blocks.empty()) return;
    std::uint32_t block_key = key ^ kRollingKeyInitialXor;
    std::size_t expected_offset = 0;
    for (std::size_t block_index = 0; block_index < blocks.size(); ++block_index) {
        const auto& block = blocks[block_index];
        if (block.payload_offset != expected_offset || block.payload_offset > payload.size() ||
            block.payload_size > payload.size() - block.payload_offset) {
            throw std::runtime_error("AArch64 bytecode block range is invalid");
        }
        if (block_index != 0) block_key = next_block_key(block_key, static_cast<std::uint32_t>(block_index));
        for (std::size_t relative = 0; relative < block.payload_size; ++relative) {
            payload[block.payload_offset + relative] ^=
                static_cast<std::uint8_t>(block_key >> ((relative & 3u) * 8u));
        }
        expected_offset += block.payload_size;
    }
    if (expected_offset != payload.size()) {
        throw std::runtime_error("AArch64 bytecode blocks do not cover the payload");
    }
}

void crypt_multi_runtime_payload(std::vector<std::uint8_t>& payload, std::uint32_t key,
                                 const std::vector<bytecode::BasicBlock>& blocks,
                                 const std::vector<std::uint32_t>& profile_ids,
                                 std::uint32_t primary_profile_id) {
    catprotect::codec::crypt_stream(payload, key);
    if (blocks.size() != profile_ids.size()) {
        throw std::runtime_error("AArch64 multi-VM rolling-key ownership mismatch");
    }
    std::uint32_t block_key = key ^ kRollingKeyInitialXor;
    std::size_t expected_offset = 0;
    for (std::size_t index = 0; index < blocks.size(); ++index) {
        const auto& block = blocks[index];
        if (block.payload_offset != expected_offset ||
            block.payload_size > payload.size() - block.payload_offset) {
            throw std::runtime_error("AArch64 multi-VM bytecode block range is invalid");
        }
        if (index != 0) block_key = next_block_key(block_key, static_cast<std::uint32_t>(index));
        const auto owner = profile_ids[index] == primary_profile_id ? 0u : 1u;
        block_key ^= owner * kRollingKeyProfileMix;
        for (std::size_t relative = 0; relative < block.payload_size; ++relative) {
            payload[block.payload_offset + relative] ^=
                static_cast<std::uint8_t>(block_key >> ((relative & 3u) * 8u));
        }
        expected_offset += block.payload_size;
    }
    if (expected_offset != payload.size()) {
        throw std::runtime_error("AArch64 multi-VM blocks do not cover the payload");
    }
}

void rewrite_native_operands(std::vector<std::uint8_t>& payload, std::size_t pc,
                             bytecode::Opcode opcode, std::uint64_t function_va) {
    if (opcode == bytecode::Opcode::CallNative) {
        if (function_va == 0) {
            throw std::invalid_argument("native call bytecode requires runtime addresses");
        }
        write_u64(payload, pc + 1, read_u64(payload, pc + 1) - function_va);
        const auto link = read_u64(payload, pc + 9);
        if (link != 0) {
            write_u64(payload, pc + 9, link - function_va);
        }
    } else if (opcode == bytecode::Opcode::CallNativeReg) {
        if (function_va == 0) {
            throw std::invalid_argument("native call bytecode requires runtime addresses");
        }
        const auto link = read_u64(payload, pc + 2);
        if (link != 0) {
            write_u64(payload, pc + 2, link - function_va);
        }
        const auto expected=read_u64(payload,pc+11);
        // A07: tagged JNI table slots are policy operands, not image addresses.
        if((expected>>16)!=UINT64_C(0x4a4e00000000))
            write_u64(payload, pc + 11, expected - function_va);
    } else if (opcode == bytecode::Opcode::LoadAddress64) {
        if (function_va == 0) {
            throw std::invalid_argument("address bytecode requires runtime addresses");
        }
        write_u64(payload, pc + 2, read_u64(payload, pc + 2) - function_va);
    }
}

void patch_stack_registry(std::vector<std::uint8_t>& code, Aarch64RuntimeContext context) {
    catprotect::a64::TemplatePatchPlan plan(code);
    std::size_t matches=0;
    for(std::size_t offset=0;offset+16<=code.size();offset+=8) {
        if(plan.read(offset,8)!=0x4350475541524431ull)continue;
        plan.literal64(offset+8,0,context.stack_registry_va ? context.stack_registry_va-context.payload_va : 0);
        ++matches;
    }
    if(matches!=1)throw std::runtime_error("AArch64 stack guard descriptor out of sync");
    code=plan.finish();
}

catprotect::codec::CfgStateContract state_contract(const std::vector<std::uint8_t>& payload,const std::vector<bytecode::BasicBlock>& blocks,
    const bytecode::VmProfile& primary,const bytecode::VmProfile* secondary=nullptr,const std::vector<std::uint32_t>& owners={},std::uint32_t primary_id=0){
    using namespace catprotect::codec;
    require(!payload.empty()&&payload.size()<=65504,"CFG payload capacity");
    CfgStateContract contract{static_cast<std::uint32_t>(payload.size()),{},{},{}};
    if(!owners.empty()&&owners.size()!=blocks.size())throw std::invalid_argument("CFG profile ownership size");
    for(std::size_t n=0;n<blocks.size();++n){auto owner=owners.empty()||owners[n]==primary_id?0u:1u;
        require(blocks[n].payload_offset<=payload.size()&&blocks[n].payload_size<=payload.size()-blocks[n].payload_offset,"CFG block range");
        contract.blocks.push_back({static_cast<std::uint32_t>(blocks[n].payload_offset),static_cast<std::uint32_t>(blocks[n].payload_offset+blocks[n].payload_size),owner});}
    std::size_t block_index=0;
    for(std::size_t pc=0;pc<payload.size();){
        std::uint32_t owner=0;
        if(!contract.blocks.empty()){
            while(block_index<contract.blocks.size()&&pc>=contract.blocks[block_index].end)++block_index;
            require(block_index<contract.blocks.size()&&contract.blocks[block_index].begin<=pc,"missing CFG block");owner=contract.blocks[block_index].owner;}
        require(owner==0||secondary,"missing secondary codec profile");const auto& profile=owner?*secondary:primary;
        auto op=profile.logical(payload[pc]);auto bytes=1+bytecode::operand_size(op);require(bytes<=payload.size()-pc,"truncated CFG instruction");
        contract.instructions.push_back({static_cast<std::uint32_t>(pc),static_cast<std::uint32_t>(bytes),owner});
        if(auto offset=bytecode::control_target_offset(op))contract.edges.push_back({static_cast<std::uint32_t>(pc),bytecode::read_u32_le(payload,pc+*offset),op==bytecode::Opcode::CallVm});
        pc+=bytes;
    }
    contract.validate();return contract;
}

void rewrite_native_call_addresses(std::vector<std::uint8_t>& payload,
                                   const bytecode::VmProfile& profile,
                                   std::uint64_t function_va,
                                   bool shuffled) {
    std::size_t pc = 0;
    while (pc < payload.size()) {
        const auto opcode = profile.logical(payload[pc]);
        rewrite_native_operands(payload, pc, opcode, function_va);
        pc += 1 + bytecode::operand_size(opcode);
        if (opcode == bytecode::Opcode::Halt && !shuffled) {
            break;
        }
    }
}

void append_transfers(std::vector<std::uint8_t>& output,const Aarch64RuntimeLayout& layout,std::size_t payload_bytes){
    if(!layout.threaded)return;
    std::vector<std::uint8_t> records(payload_bytes*8);std::vector<catprotect::a64::RelocationFixup> fixes;
    for(auto i:layout.instructions){auto h=std::find_if(layout.handlers.begin(),layout.handlers.end(),[&](auto h){return h.physical==i.slot;});if(h==layout.handlers.end())throw std::invalid_argument("missing threaded instruction gate");
        fixes.push_back({catprotect::a64::FixupKind::RelativeSite32,i.pc*8,h->gate});fixes.push_back({catprotect::a64::FixupKind::RelativeSite32,i.pc*8+4,h->gate,-4});}
    records=catprotect::a64::apply_fixups(records,output.size(),fixes);output.insert(output.end(),records.begin(),records.end());
}

} // namespace

std::vector<std::uint8_t> build_aarch64_runtime_payload(const bytecode::Image& image,
                                                        Aarch64RuntimeContext context) {
    auto payload = bytecode::decode_payload(image);
    if (!image.branch_targets_are_offsets) rewrite_branch_targets(payload, image.profile);
    if ((context.function_va == 0) != (context.payload_va == 0)) {
        throw std::invalid_argument("AArch64 runtime addresses must be supplied together");
    }
    rewrite_native_call_addresses(payload, image.profile, context.function_va,
                                  image.branch_targets_are_offsets);
    const auto boundaries=state_contract(payload,image.blocks,image.profile).bitmap();
    encode_runtime_operands(payload, image.profile, image.key);
    if (payload.size() > kRuntimeBytecodeCapacity) {
        throw std::runtime_error("AArch64 runtime bytecode exceeds the 64 KiB frame capacity");
    }
    crypt_aarch64_runtime_payload(payload, image.key, image.blocks);

    auto emission=compile_runtime(image);auto native_layout=describe(emission);auto runtime_code=std::move(emission.code);
    patch_stack_registry(runtime_code,context);
    std::vector<std::uint8_t> output;
    output.reserve(runtime_code.size() + kRuntimeHeaderSize +
                   image.blocks.size() * kBlockBoundarySize + kOperandSizeTableSize +
                   payload.size());
    output.insert(output.end(), runtime_code.begin(), runtime_code.end());
    append_u32_le(output, static_cast<std::uint32_t>(payload.size()));
    append_u32_le(output, image.key);
    append_u32_le(output, image.profile.handler_variant_mask);
    append_u32_le(output, static_cast<std::uint32_t>(image.blocks.size()));
    append_u32_le(output, image.profile.dispatcher_xor_key);
    const auto header_va = context.payload_va + runtime_code.size();
    const auto entry_delta = context.function_va == 0 ? 0 : context.function_va - header_va;
    append_u64_le(output, entry_delta);
    append_u32_le(output, 0);
    for (const auto& block : image.blocks) {
        const auto end = block.payload_offset + block.payload_size;
        if (end > 0xffffffffu) throw std::runtime_error("AArch64 bytecode block offset is too large");
        append_u32_le(output, static_cast<std::uint32_t>(end));
    }
    const auto sizes = physical_operand_size_table(image.profile,
                                                    image.profile.dispatcher_xor_key);
    output.insert(output.end(), sizes.begin(), sizes.end());
    append_transfers(output,native_layout,payload.size());
    append_u32_le(output,0x43460000u|catprotect::codec::kVersion);
    output.insert(output.end(),boundaries.begin(),boundaries.end());
    output.insert(output.end(), payload.begin(), payload.end());
    return output;
}

std::vector<std::uint8_t> build_aarch64_runtime_payload(const vm::SiblingVmImage& sibling,
                                                        Aarch64RuntimeContext context) {
    sibling.validate();
    auto payload = bytecode::decode_payload(sibling.image);
    if (!sibling.image.branch_targets_are_offsets) {
        throw std::invalid_argument("sibling VM runtime requires explicit byte-offset targets");
    }
    if ((context.function_va == 0) != (context.payload_va == 0)) {
        throw std::invalid_argument("AArch64 runtime addresses must be supplied together");
    }
    for (std::size_t index = 0; index < sibling.image.blocks.size(); ++index) {
        const auto& block = sibling.image.blocks[index];
        const auto& profile = sibling.block_profile_ids[index] == sibling.partition.primary_profile_id
                                  ? sibling.primary_profile : sibling.secondary_profile;
        std::size_t pc = block.payload_offset;
        const auto end = block.payload_offset + block.payload_size;
        while (pc < end) {
            const auto opcode = profile.logical(payload[pc]);
            rewrite_native_operands(payload, pc, opcode, context.function_va);
            pc += 1 + bytecode::operand_size(opcode);
        }
        if (pc != end) throw std::runtime_error("sibling VM block ends inside an instruction");
    }
    if (payload.size() > kRuntimeBytecodeCapacity) {
        throw std::runtime_error("AArch64 sibling VM bytecode exceeds the 64 KiB frame capacity");
    }
    const auto boundaries=state_contract(payload,sibling.image.blocks,sibling.primary_profile,&sibling.secondary_profile,sibling.block_profile_ids,sibling.partition.primary_profile_id).bitmap();
    encode_multi_runtime_operands(payload, sibling);
    crypt_multi_runtime_payload(payload, sibling.image.key, sibling.image.blocks,
                                sibling.block_profile_ids,
                                sibling.partition.primary_profile_id);

    const auto transport = bytecode::fixed_profile();
    auto emission=compile_runtime(sibling);auto native_layout=describe(emission);auto runtime_code=std::move(emission.code);
    patch_stack_registry(runtime_code,context);
    std::vector<std::uint8_t> output;
    output.reserve(runtime_code.size() + kRuntimeHeaderSize + sibling.image.blocks.size() * 8 +
                   8 + 512 + kOperandSizeTableSize + payload.size());
    output.insert(output.end(), runtime_code.begin(), runtime_code.end());
    append_u32_le(output, static_cast<std::uint32_t>(payload.size()));
    append_u32_le(output, sibling.image.key);
    append_u32_le(output, sibling.primary_profile.handler_variant_mask);
    append_u32_le(output, static_cast<std::uint32_t>(sibling.image.blocks.size()));
    append_u32_le(output, 0);
    const auto header_va = context.payload_va + runtime_code.size();
    const auto entry_delta = context.function_va == 0 ? 0 : context.function_va - header_va;
    append_u64_le(output, entry_delta);
    constexpr std::uint32_t kProfileCount = 2;
    append_u32_le(output, kProfileCount);
    for (const auto& block : sibling.image.blocks) {
        const auto end = block.payload_offset + block.payload_size;
        if (end > 0xffffffffu) throw std::runtime_error("AArch64 sibling VM block offset is too large");
        append_u32_le(output, static_cast<std::uint32_t>(end));
    }
    for (std::size_t index = 0; index < sibling.block_profile_ids.size(); ++index) {
        const auto owner = sibling.block_profile_ids[index] == sibling.partition.primary_profile_id ? 0u : 1u;
        append_u32_le(output, owner ^ sibling.image.key ^
                           (static_cast<std::uint32_t>(index) * catprotect::codec::kOwnerMix));
    }
    append_u32_le(output, sibling.primary_profile.handler_variant_mask);
    append_u32_le(output, sibling.secondary_profile.handler_variant_mask);
    const auto primary_map = opcode_translation(sibling.primary_profile, transport,
                                                sibling.image.key, 0);
    const auto secondary_map = opcode_translation(sibling.secondary_profile, transport,
                                                  sibling.image.key, 1);
    output.insert(output.end(), primary_map.begin(), primary_map.end());
    output.insert(output.end(), secondary_map.begin(), secondary_map.end());
    for(const auto* r:{&sibling.primary_state_representation,&sibling.secondary_state_representation}){
        auto descriptor=integer_state_descriptor(*r);output.insert(output.end(),descriptor.begin(),descriptor.end());
    }
    append_u64_le(output,context.state_trace_va);
    const auto sizes = physical_operand_size_table(transport);
    output.insert(output.end(), sizes.begin(), sizes.end());
    append_transfers(output,native_layout,payload.size());
    append_u32_le(output,0x43460000u|catprotect::codec::kVersion);
    output.insert(output.end(),boundaries.begin(),boundaries.end());
    output.insert(output.end(), payload.begin(), payload.end());
    return output;
}

std::size_t aarch64_runtime_code_size() noexcept {
    return sizeof(kRuntimeCode);
}

Aarch64RuntimeLayout aarch64_runtime_layout(const bytecode::Image& image){return describe(compile_runtime(image));}
Aarch64RuntimeLayout aarch64_runtime_layout(const vm::SiblingVmImage& image){return describe(compile_runtime(image));}
Aarch64CodecLayout aarch64_runtime_codec_layout(const bytecode::Image& image){
    auto payload=bytecode::decode_payload(image);if(!image.branch_targets_are_offsets)rewrite_branch_targets(payload,image.profile);
    auto c=state_contract(payload,image.blocks,image.profile);return {payload.size(),c.instructions.size(),c.edges.size(),c.bitmap().size()};
}
Aarch64CodecLayout aarch64_runtime_codec_layout(const vm::SiblingVmImage& image){
    auto payload=bytecode::decode_payload(image.image);auto c=state_contract(payload,image.image.blocks,image.primary_profile,&image.secondary_profile,image.block_profile_ids,image.partition.primary_profile_id);
    return {payload.size(),c.instructions.size(),c.edges.size(),c.bitmap().size()};
}

std::size_t aarch64_runtime_bytecode_offset(const bytecode::Image& image) {
    return compile_runtime(image).code.size() + kRuntimeHeaderSize + image.blocks.size() * kBlockBoundarySize +
           kOperandSizeTableSize+4+(bytecode::decode_payload(image).size()+7)/8+(compile_runtime(image).plan.threaded?bytecode::decode_payload(image).size()*8:0);
}

std::size_t aarch64_runtime_bytecode_offset(const vm::SiblingVmImage& image) {
    constexpr std::size_t kProfileHandlerMasksSize = 8;
    constexpr std::size_t kOpcodeTranslationTablesSize = 2 * 256;
    return compile_runtime(image).code.size() + kRuntimeHeaderSize +
           image.image.blocks.size() * (kBlockBoundarySize + sizeof(std::uint32_t)) +
           kProfileHandlerMasksSize + kOpcodeTranslationTablesSize + kSiblingStateMetadataBytes + kOperandSizeTableSize+4+(bytecode::decode_payload(image.image).size()+7)/8+(compile_runtime(image).plan.threaded?bytecode::decode_payload(image.image).size()*8:0);
}

} // namespace myvmp::runtime
