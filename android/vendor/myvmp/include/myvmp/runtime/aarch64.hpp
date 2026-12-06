#pragma once

#include "myvmp/bytecode/bytecode.hpp"

#include <cstdint>
#include <vector>
#include <array>

namespace myvmp::vm { struct SiblingVmImage; }

namespace myvmp::runtime {

struct Aarch64HandlerLayout {std::uint8_t logical,physical;std::size_t gate,body;std::string name;bool branch_first;};
struct Aarch64InstructionDispatch {std::size_t pc;std::uint8_t slot;};
struct Aarch64ThreadedTail {std::size_t code,literal,target;};
struct Aarch64RuntimeLayout {
    std::size_t code_size,template_size,table,gates_begin,gates_end,original_instructions,kept_instructions;
    std::vector<Aarch64HandlerLayout> handlers;
    unsigned banks=1,role=0;std::uint8_t stride=1;bool threaded=false;
    std::array<unsigned,8> scratch{10,11,12,13,14,15,16,17};
    std::vector<Aarch64InstructionDispatch> instructions{};
    std::vector<Aarch64ThreadedTail> tails{};
};
struct Aarch64CodecLayout {std::size_t payload_bytes,instructions,edges,bitmap_bytes;};
Aarch64CodecLayout aarch64_runtime_codec_layout(const bytecode::Image& image);
Aarch64CodecLayout aarch64_runtime_codec_layout(const vm::SiblingVmImage& image);

struct Aarch64RuntimeContext {
    std::uint64_t function_va{};
    std::uint64_t payload_va{};
    std::uint64_t stack_registry_va{};
    std::uint64_t state_trace_va{};
};

// Builds a position-independent AArch64 interpreter followed by encrypted physical
// bytecode. Addresses in native call gates are rebased through the protected function.
std::vector<std::uint8_t> build_aarch64_runtime_payload(
    const bytecode::Image& image, Aarch64RuntimeContext context = {});
std::vector<std::uint8_t> build_aarch64_runtime_payload(
    const vm::SiblingVmImage& image, Aarch64RuntimeContext context = {});
std::size_t aarch64_runtime_code_size() noexcept;
Aarch64RuntimeLayout aarch64_runtime_layout(const bytecode::Image& image);
Aarch64RuntimeLayout aarch64_runtime_layout(const vm::SiblingVmImage& image);
std::size_t aarch64_runtime_bytecode_offset(const bytecode::Image& image);
std::size_t aarch64_runtime_bytecode_offset(const vm::SiblingVmImage& image);

} // namespace myvmp::runtime
