#include <stdint.h>
__attribute__((noinline,visibility("protected")))
uint32_t cp_ndk_c(uint64_t a,uint64_t b) {
    uint32_t x=(uint32_t)a,y=(uint32_t)b;
    for(unsigned i=0;i<3;i++) { x=(x*33)^y; y+=7; }
    return x;
}
