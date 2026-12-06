// SPDX-License-Identifier: GPL-3.0-only
#include <jni.h>
#include <stdint.h>

// The application chooses to clear an exception and return a sentinel. The
// protector preserves this policy; it does not clear exceptions on its own.
__attribute__((noinline,visibility("protected")))
uint64_t cp_jni_utf(JNIEnv* e,jstring text) {
    if ((*e)->ExceptionCheck(e)) {
        (*e)->ExceptionClear(e);
        return (uint64_t)-2;
    }
    if (!text) return (uint64_t)-1;
    jsize length=(*e)->GetStringUTFLength(e,text);
    if ((*e)->ExceptionCheck(e)) {
        (*e)->ExceptionClear(e);
        return (uint64_t)-2;
    }
    const char* bytes=(*e)->GetStringUTFChars(e,text,0);
    if (!bytes) {
        if ((*e)->ExceptionCheck(e)) (*e)->ExceptionClear(e);
        return (uint64_t)-3;
    }
    uint32_t sum=0;
    for(jsize i=0;i<length;++i)sum=sum*33+(unsigned char)bytes[i];
    (*e)->ReleaseStringUTFChars(e,text,bytes);
    return ((uint64_t)(uint32_t)length<<32)|sum;
}
