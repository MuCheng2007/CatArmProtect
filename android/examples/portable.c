// Freestanding C fixture: also compiled for Android without an NDK dependency.
// Production C/C++ applications continue to use their normal NDK build.
typedef unsigned long long u64;
typedef unsigned int u32;

__attribute__((visibility("default"), noinline))
u64 cp_c_checksum(const unsigned char* bytes, u64 length) {
    u64 state=0xcbf29ce484222325ULL;
    for(u64 i=0;i<length;i++) state=(state^bytes[i])*0x100000001b3ULL;
    return state;
}

__attribute__((visibility("default"), noinline))
u32 cp_c_license(u32 serial, u32 product) {
    u32 x=serial ^ (product*0x9e3779b9U);
    x^=x>>16;
    x*=0x85ebca6bU;
    x^=x>>13;
    return x==0x12345678U ? 1U : (x&0xffffU);
}
