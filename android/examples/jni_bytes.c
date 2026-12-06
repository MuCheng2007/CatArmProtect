// SPDX-License-Identifier: GPL-3.0-only
#include <jni.h>
#include <stdint.h>

__attribute__((noinline,visibility("protected")))
uint64_t cp_jni_bytes(JNIEnv* e,jbyteArray array,jint mode) {
    if((*e)->ExceptionCheck(e)){(*e)->ExceptionClear(e);return (uint64_t)-2;}
    if(!array)return (uint64_t)-1;
    if((uint32_t)mode>3)return (uint64_t)-4;
    jsize length=(*e)->GetArrayLength(e,array);
    jboolean copied=JNI_FALSE;
    jbyte* bytes=(*e)->GetByteArrayElements(e,array,&copied);
    if(!bytes){if((*e)->ExceptionCheck(e))(*e)->ExceptionClear(e);return (uint64_t)-3;}
    uint32_t sum=0;
    for(jsize i=0;i<length;i++){
        unsigned char value=(unsigned char)bytes[i];
        if(mode!=2){value++;bytes[i]=(jbyte)value;}
        sum=sum*33+value;
    }
    // COMMIT copies data back but keeps the buffer live. A second release is
    // required. ABORT discards a copy; it does not undo writes to direct storage.
    if(mode==1)(*e)->ReleaseByteArrayElements(e,array,bytes,JNI_COMMIT);
    (*e)->ReleaseByteArrayElements(e,array,bytes,mode>=2?JNI_ABORT:0);
    return ((uint64_t)(copied!=JNI_FALSE)<<63)|((uint64_t)(uint32_t)length<<32)|sum;
}
