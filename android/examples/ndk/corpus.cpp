#include <cstdint>
#include <jni.h>

// Ordinary NDK dynamic linkage, constructors, PIC globals and stack protection.
extern "C" {
__attribute__((visibility("default"))) volatile std::uint64_t cp_ndk_state;
std::uint32_t cp_ndk_c(std::uint64_t,std::uint64_t);
}
__attribute__((constructor)) static void initialize() { cp_ndk_state = 0x1234; }

extern "C" __attribute__((noinline,visibility("protected")))
std::uint64_t cp_ndk_integer(std::uint64_t a, std::uint64_t b) {
    std::uint32_t low = static_cast<std::uint32_t>(a);
    if (low == 0) a += 5;
    return (a * 17) ^ (b + 3);
}

extern "C" __attribute__((noinline,visibility("hidden")))
std::uint64_t cp_ndk_global(std::uint64_t a) { return a + cp_ndk_state; }

extern "C" __attribute__((noinline,visibility("protected")))
std::uint64_t cp_ndk_canary(std::uint64_t a) {
    volatile unsigned char buffer[64];
    const auto index = (a >> 8) & 63;
    buffer[index] = static_cast<unsigned char>(a);
    return buffer[index];
}

extern "C" JNIEXPORT jlong JNICALL
Java_org_catprotect_corpus_MainActivity_nativeCase(JNIEnv*,jclass,jlong a,jlong b,jint kind) {
    if (kind == 0) return cp_ndk_integer(a,b);
    if (kind == 1) return cp_ndk_global(a);
    if (kind == 3) return cp_ndk_c(a,b);
    return cp_ndk_canary(a);
}
