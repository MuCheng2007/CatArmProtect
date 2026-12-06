#include "myvmp/patch/aarch64_trampoline.hpp"
#include "codegen/entry.hpp"
#include <algorithm>

namespace myvmp::patch {
std::optional<std::uint32_t> encode_aarch64_b(std::uint64_t from,std::uint64_t to) {
    try {return catprotect::a64::Instruction::branch(from,to).word();}
    catch(const std::invalid_argument&) {return std::nullopt;}
}
std::optional<std::array<std::uint32_t,3>> encode_aarch64_page_jump(std::uint64_t from,std::uint64_t to,std::uint8_t scratch) {
    try {
        const auto plan=catprotect::a64::page_entry(from,to,scratch);std::array<std::uint32_t,3> words{};
        for(unsigned i=0;i<3;i++)for(unsigned j=0;j<4;j++)words[i]|=std::uint32_t(plan.bytes[i*4+j])<<(j*8);
        return words;
    } catch(const std::invalid_argument&) {return std::nullopt;}
}
std::array<std::uint8_t,16> encode_aarch64_absolute_jump(std::uint64_t to) {
    const auto plan=catprotect::a64::absolute_entry(to);std::array<std::uint8_t,16> bytes{};
    std::copy(plan.bytes.begin(),plan.bytes.end(),bytes.begin());return bytes;
}
} // namespace myvmp::patch
