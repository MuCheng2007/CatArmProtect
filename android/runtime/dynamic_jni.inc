// SPDX-License-Identifier: GPL-3.0-only
// Included after the stack guard helpers. Integer/reference conventional JNI.
struct cp_jni_method {const char* name;const char* signature;void* function;};
struct cp_dynamic_binding {_Atomic(uintptr_t) function;unsigned stack_bytes;};
static struct cp_dynamic_binding dynamic_bindings[128];
static pthread_mutex_t dynamic_mutex=PTHREAD_MUTEX_INITIALIZER;
struct cp_dynamic_call {uintptr_t function;uint64_t stack_bytes,acquired;};
EXPORT void catprotect_dynamic_acquire(unsigned index,struct cp_dynamic_call* call) {
    if(index>=128)abort();
    const uintptr_t function=atomic_load_explicit(&dynamic_bindings[index].function,memory_order_acquire);
    if(!function)abort();
    call->function=function;call->stack_bytes=dynamic_bindings[index].stack_bytes;
    call->acquired=catprotect_stack_enter();
}
#define TLS_SLOT(index) extern void catprotect_jni_stub_##index(void);
#include "tls_slots.inc"
#undef TLS_SLOT
static void(*const dynamic_stubs[128])(void)={
#define TLS_SLOT(index) catprotect_jni_stub_##index,
#include "tls_slots.inc"
#undef TLS_SLOT
};
#define CP_STRING0(x) #x
#define CP_STRING(x) CP_STRING0(x)
__asm__(".text\n"
#define TLS_SLOT(index) ".global catprotect_jni_stub_" CP_STRING(index) "\n.type catprotect_jni_stub_" CP_STRING(index) ",%function\ncatprotect_jni_stub_" CP_STRING(index) ":\nmov w17,#" CP_STRING(index) "\nb catprotect_dynamic_common\n"
#include "tls_slots.inc"
#undef TLS_SLOT
".type catprotect_dynamic_common,%function\ncatprotect_dynamic_common:\n"
"sub sp,sp,#256\n"
"stp x0,x1,[sp,#64]\nstp x2,x3,[sp,#80]\nstp x4,x5,[sp,#96]\nstp x6,x7,[sp,#112]\nstr x8,[sp,#128]\nstp x18,x30,[sp,#208]\n"
"mov w0,w17\nadd x1,sp,#224\nbl catprotect_dynamic_acquire\n"
"ldr x9,[sp,#232]\nmov x10,#0\n1:\ncmp x10,x9\nb.hs 2f\nadd x11,sp,#256\nldr x12,[x11,x10]\nstr x12,[sp,x10]\nadd x10,x10,#8\nb 1b\n2:\n"
"ldp x0,x1,[sp,#64]\nldp x2,x3,[sp,#80]\nldp x4,x5,[sp,#96]\nldp x6,x7,[sp,#112]\nldr x8,[sp,#128]\nldr x18,[sp,#208]\nldr x16,[sp,#224]\nblr x16\n"
"stp x0,x1,[sp,#64]\nldr w0,[sp,#240]\nbl catprotect_stack_leave\nldp x0,x1,[sp,#64]\nldp x18,x30,[sp,#208]\nadd sp,sp,#256\nret\n");
#undef CP_STRING
#undef CP_STRING0
static int jni_value(const char* text,unsigned length,unsigned* position,int result) {
    unsigned i=*position,arrays=0;
    while(i<length&&text[i]=='['){arrays++;i++;}
    if(i>=length||arrays>255)return -1;
    const char kind=text[i++];
    if(kind=='L') {
        const unsigned first=i;
        while(i<length&&text[i]!=';'){if(text[i]=='['||text[i]=='.'||text[i]=='('||text[i]==')')return -1;i++;}
        if(i==first||i>=length)return -1;
        i++;
    } else if(kind=='V') {if(!result||arrays)return -1;}
    else if(!strchr("ZBCSIJFD",kind)||(!arrays&&(kind=='F'||kind=='D')))return -1;
    *position=i;return 0;
}
static int jni_stack_bytes(const char* signature,unsigned* bytes) {
    if(!signature)return -1;
    const unsigned length=(unsigned)strnlen(signature,1024);
    if(length<3||length==1024||signature[0]!='(')return -1;
    unsigned i=1,count=2;
    while(i<length&&signature[i]!=')'){if(jni_value(signature,length,&i,0)||++count>16)return -1;}
    if(i>=length)return -1;
    i++;
    if(jni_value(signature,length,&i,1)||i!=length)return -1;
    *bytes=count>8?(count-8)*8:0;return 0;
}
EXPORT int catprotect_register_natives(void* env,void* cls,const struct cp_jni_method* methods,int count,void* real) {
    // JNI RegisterNatives index, checked against the actual incoming JNIEnv.
    if(!env||!real||real!=(*(void***)env)[215]||count<0||count>256||(!methods&&count))return -1;
    typedef int(*registrar)(void*,void*,const struct cp_jni_method*,int);
    if(!count)return ((registrar)real)(env,cls,methods,count);
    struct cp_jni_method* copy=malloc((size_t)count*sizeof(*copy));
    unsigned* sizes=malloc((size_t)count*sizeof(*sizes));
    if(!copy||!sizes){free(copy);free(sizes);return -1;}
    for(int i=0;i<count;i++) {
        copy[i]=methods[i];
        if(!copy[i].name||!copy[i].name[0]||strnlen(copy[i].name,1024)==1024||!copy[i].function||jni_stack_bytes(copy[i].signature,&sizes[i])){free(copy);free(sizes);return -1;}
    }
    if(pthread_mutex_lock(&dynamic_mutex)){free(copy);free(sizes);return -1;}
    unsigned fresh[128],fresh_count=0;int failed=0;
    for(int i=0;i<count;i++) {
        unsigned index=128,empty=128;
        for(unsigned j=0;j<128;j++) {
            const uintptr_t fn=atomic_load_explicit(&dynamic_bindings[j].function,memory_order_relaxed);
            if(fn==(uintptr_t)methods[i].function&&dynamic_bindings[j].stack_bytes==sizes[i]){index=j;break;}
            if(!fn&&empty==128)empty=j;
        }
        if(index==128) {
            index=empty;if(index==128){failed=1;break;}
            dynamic_bindings[index].stack_bytes=sizes[i];
            atomic_store_explicit(&dynamic_bindings[index].function,(uintptr_t)methods[i].function,memory_order_release);
            fresh[fresh_count++]=index;
        }
        copy[i].function=(void*)dynamic_stubs[index];
    }
    if(failed)for(unsigned i=0;i<fresh_count;i++)atomic_store_explicit(&dynamic_bindings[fresh[i]].function,0,memory_order_release);
    pthread_mutex_unlock(&dynamic_mutex);free(sizes);
    if(failed){free(copy);return -1;}
    // Keep identities even on JNI_ERR: a VM may have accepted an earlier row.
    const int status=((registrar)real)(env,cls,copy,count);free(copy);return status;
}
