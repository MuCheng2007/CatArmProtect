// Generated from layout_spec.json; do not edit.
#pragma once
#include <array>
namespace catprotect::a64 {
inline constexpr unsigned kLayoutBanks=4;
inline constexpr unsigned kLayoutRoleShift=1;
inline constexpr unsigned kLayoutRoleMask=3;
inline constexpr unsigned kLayoutStrideMask=127;
inline constexpr unsigned kLayoutStrideShift=1;
inline constexpr unsigned kLayoutStrideOr=1;
inline constexpr unsigned kLayoutBankShift=10;
inline constexpr std::array<std::array<unsigned,8>,4> kRoleMaps{{{{10,11,12,13,14,15,16,17}},{{12,13,14,15,16,17,10,11}},{{14,15,16,17,10,11,12,13}},{{16,17,10,11,12,13,14,15}}}};
inline constexpr const char* kLayoutSpecSha256="5da15bd24427da85db382867dfb2a3d28e45b6c4436559e56c7849db844f2f1f";
}
