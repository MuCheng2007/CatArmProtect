// SPDX-License-Identifier: GPL-3.0-only
#ifndef CATPROTECT_STACK_GUARD_H
#define CATPROTECT_STACK_GUARD_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
// Call at a safe thread entry point, before any protected function. Reconfigure
// only while no VM frame is active. Returns 0 or a negative errno value.
int catprotect_stack_register(uint64_t budget_bytes,uint32_t max_depth,uint64_t native_reserve);
int catprotect_stack_unregister(void);
struct catprotect_stack_status {
    uintptr_t low,high,floor,checkpoint;
    uint64_t budget_bytes,native_reserve;
    uint32_t depth,max_depth;
};
int catprotect_stack_status(struct catprotect_stack_status* result);
#ifdef __cplusplus
}
#endif
#endif
