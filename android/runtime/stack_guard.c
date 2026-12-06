// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE
#include "stack_guard.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <string.h>

#define EXPORT __attribute__((visibility("protected")))
static uintptr_t relro_low,relro_high;
EXPORT void catprotect_lock_relro(void* address,uint64_t bytes) {
    const long page=sysconf(_SC_PAGESIZE);
    const uintptr_t begin=(uintptr_t)address;
    if((page!=4096 && page!=16384)||!bytes||bytes>UINTPTR_MAX-begin || begin+bytes>UINTPTR_MAX-(page-1))abort();
    const uintptr_t low=begin&~((uintptr_t)page-1),high=(begin+bytes+page-1)&~((uintptr_t)page-1);
    if(mprotect((void*)low,high-low,PROT_READ))abort();
    relro_low=low;relro_high=high;
}
EXPORT int catprotect_relro_bounds(uintptr_t* low,uintptr_t* high) {
    if(!low||!high||relro_low>=relro_high)return -EINVAL;
    *low=relro_low;*high=relro_high;return 0;
}
struct guard_slot {
    _Atomic uint32_t tid,depth;
    uintptr_t low,high,floor;
    uint64_t max_depth;
    uintptr_t checkpoint;
    uint64_t budget_bytes,native_reserve;
};
_Static_assert(sizeof(struct guard_slot)==64,"guard registry ABI stride");
_Static_assert(offsetof(struct guard_slot,floor)==24,"guard floor ABI");
_Static_assert(offsetof(struct guard_slot,max_depth)==32,"guard depth ABI");
EXPORT __attribute__((aligned(64))) struct guard_slot catprotect_stack_registry[128];
EXPORT const uint64_t catprotect_stack_guard_abi=UINT64_C(0x4350475347000001);
EXPORT const uint64_t catprotect_context_guard_abi=UINT64_C(0x4350474358000002);
static pthread_once_t once=PTHREAD_ONCE_INIT;
static pthread_key_t key;
static int key_error;
static _Atomic int key_ready;
// Bind optional hooks only to the SDK linked into this DSO. An unrelated
// RTLD_GLOBAL library must not silently become this registry's owner.
extern int catprotect_context_local_prepare(void) __attribute__((weak,visibility("hidden")));
extern void catprotect_context_local_release(void) __attribute__((weak,visibility("hidden")));
extern void catprotect_context_local_registered(void*) __attribute__((weak,visibility("hidden")));
static void release_slot(void* value) {
    struct guard_slot* slot=value;
    if(!slot)return;
    if(atomic_load(&slot->tid)!=(uint32_t)syscall(SYS_gettid))return;
    if(atomic_load_explicit(&slot->depth,memory_order_relaxed))abort();
    if(catprotect_context_local_release)catprotect_context_local_release();
    atomic_store_explicit(&slot->tid,0,memory_order_release);
}
static void create_key(void) {
    key_error=pthread_key_create(&key,release_slot);
    if(!key_error)atomic_store(&key_ready,1);
}
EXPORT int catprotect_stack_register(uint64_t budget,uint32_t max_depth,uint64_t reserve) {
    if(budget<136048+reserve || budget>64*1024*1024 || !max_depth || max_depth>128 ||
       reserve<16384 || reserve>1024*1024)return -EINVAL;
    int error=pthread_once(&once,create_key);
    if(error || key_error)return -(error?error:key_error);
    const long current_tid=syscall(SYS_gettid);
    if(current_tid<=0 || (unsigned long)current_tid>=UINT32_MAX)return -ENOSYS;
    const uint32_t tid=(uint32_t)current_tid;
    struct guard_slot* slot=pthread_getspecific(key);
    if(slot && atomic_load(&slot->tid)!=tid){pthread_setspecific(key,0);slot=0;}
    if(slot && atomic_load(&slot->depth))return -EBUSY;
    if(catprotect_context_local_prepare){int prepared=catprotect_context_local_prepare();if(prepared)return prepared;}
    pthread_attr_t attributes;
    error=pthread_getattr_np(pthread_self(),&attributes);
    if(error)return -error;
    void* base=0;size_t size=0,guard=0;
    error=pthread_attr_getstack(&attributes,&base,&size);
    if(!error)error=pthread_attr_getguardsize(&attributes,&guard);
    pthread_attr_destroy(&attributes);
    if(error)return -error;
    uintptr_t checkpoint;
    __asm__ volatile("mov %0, sp":"=r"(checkpoint));
    const uintptr_t raw_low=(uintptr_t)base;
    if(size>UINTPTR_MAX-raw_low || guard>size)return -ERANGE;
    // Conservatively exclude the reported guard even on libcs that already
    // exclude it from the stack range; never count a guard page as usable.
    const uintptr_t low=raw_low+guard,high=raw_low+size;
    if(checkpoint<low || checkpoint>high || reserve+64>high-low)return -ERANGE;
    if(!slot) {
        for(unsigned i=0;i<128;i++) {
            uint32_t empty=0;
            if(atomic_compare_exchange_strong(&catprotect_stack_registry[i].tid,&empty,UINT32_MAX)) {
                slot=&catprotect_stack_registry[i];break;
            }
        }
        if(!slot)return -ENOSPC;
    }
    atomic_store_explicit(&slot->tid,UINT32_MAX,memory_order_release);
    slot->low=low;slot->high=high;slot->checkpoint=checkpoint;
    slot->floor=low+16384; // Emergency stack margin, separate from native reserve.
    if(checkpoint>budget && checkpoint-budget>slot->floor)slot->floor=checkpoint-budget;
    slot->max_depth=max_depth;slot->budget_bytes=budget;slot->native_reserve=reserve;
    atomic_store(&slot->depth,0);
    error=pthread_setspecific(key,slot);
    if(error){atomic_store(&slot->tid,0);return -error;}
    atomic_store_explicit(&slot->tid,tid,memory_order_release);
    if(catprotect_context_local_registered)catprotect_context_local_registered(slot);
    return 0;
}
EXPORT int catprotect_stack_unregister(void) {
    if(!atomic_load(&key_ready))return 0;
    struct guard_slot* slot=pthread_getspecific(key);
    if(!slot)return 0;
    if(atomic_load(&slot->tid)!=(uint32_t)syscall(SYS_gettid)){pthread_setspecific(key,0);return -EPERM;}
    if(atomic_load(&slot->depth))return -EBUSY;
    int error=pthread_setspecific(key,0);if(error)return -error;
    release_slot(slot);return 0;
}
EXPORT int catprotect_stack_status(struct catprotect_stack_status* result) {
    if(!result || !atomic_load(&key_ready))return -EINVAL;
    struct guard_slot* slot=pthread_getspecific(key);
    if(!slot || atomic_load(&slot->tid)!=(uint32_t)syscall(SYS_gettid))return -ENOENT;
    *result=(struct catprotect_stack_status){slot->low,slot->high,slot->floor,slot->checkpoint,
        slot->budget_bytes,slot->native_reserve,atomic_load(&slot->depth),(uint32_t)slot->max_depth};
    return 0;
}
// Scoped exported-entry admission. Existing policy (including an active outer
// VM frame) must never be reset or widened by a nested native callback.
EXPORT unsigned catprotect_stack_enter(void) {
    if(atomic_load(&key_ready)) {
        struct guard_slot* slot=pthread_getspecific(key);
        if(slot && atomic_load(&slot->tid)==(uint32_t)syscall(SYS_gettid))return 0;
    }
    if(catprotect_stack_register(2*1024*1024,8,16384))abort();
    return 1;
}
EXPORT void catprotect_stack_leave(unsigned acquired) {
    if(acquired>1 || (acquired && catprotect_stack_unregister()))abort();
}
typedef void (*tls_destructor)(void*);
static _Atomic(tls_destructor) tls_functions[128];
static pthread_mutex_t tls_mutex=PTHREAD_MUTEX_INITIALIZER;
static void invoke_tls_destructor(unsigned index,void* value) {
    tls_destructor function=atomic_load_explicit(&tls_functions[index],memory_order_acquire);
    if(!function)abort();
    const unsigned acquired=catprotect_stack_enter();
    function(value);
    catprotect_stack_leave(acquired);
}
#define TLS_SLOT(index) static void tls_destructor_##index(void* value){invoke_tls_destructor(index,value);}
#include "tls_slots.inc"
#undef TLS_SLOT
static const tls_destructor tls_thunks[128]={
#define TLS_SLOT(index) tls_destructor_##index,
#include "tls_slots.inc"
#undef TLS_SLOT
};
extern int __cxa_thread_atexit_impl(tls_destructor,void*,void*) __attribute__((weak));
EXPORT int catprotect_cxa_thread_atexit(tls_destructor destructor,void* object,void* dso) {
    if(!destructor||!__cxa_thread_atexit_impl){errno=ENOSYS;return -1;}
    int error=pthread_mutex_lock(&tls_mutex);if(error){errno=error;return -1;}
    unsigned index=128,empty=128;
    for(unsigned i=0;i<128;i++) {
        tls_destructor function=atomic_load_explicit(&tls_functions[i],memory_order_relaxed);
        if(function==destructor){index=i;break;}
        if(!function&&empty==128)empty=i;
    }
    const int fresh=index==128;if(fresh)index=empty;
    if(index==128){pthread_mutex_unlock(&tls_mutex);errno=ENOMEM;return -1;}
    if(fresh)atomic_store_explicit(&tls_functions[index],destructor,memory_order_release);
    // Preserve the caller's DSO handle, hence the loader's TLS lifetime pin.
    error=__cxa_thread_atexit_impl(tls_thunks[index],object,dso);
    if(error&&fresh)atomic_store_explicit(&tls_functions[index],0,memory_order_release);
    pthread_mutex_unlock(&tls_mutex);return error;
}
EXPORT int catprotect_pthread_key_create(pthread_key_t* result,tls_destructor destructor) {
    if(!destructor)return pthread_key_create(result,0);
    int error=pthread_mutex_lock(&tls_mutex);
    if(error)return error;
    unsigned index=128,empty=128;
    for(unsigned i=0;i<128;i++) {
        tls_destructor function=atomic_load_explicit(&tls_functions[i],memory_order_relaxed);
        if(function==destructor){index=i;break;}
        if(!function && empty==128)empty=i;
    }
    const int fresh=index==128;
    if(fresh)index=empty;
    if(index==128){pthread_mutex_unlock(&tls_mutex);return EAGAIN;}
    if(fresh)atomic_store_explicit(&tls_functions[index],destructor,memory_order_release);
    error=pthread_key_create(result,tls_thunks[index]);
    // A successfully published callback identity is never rebound, even after
    // key deletion: libc may already have fetched that callback on a peer.
    if(error && fresh)atomic_store_explicit(&tls_functions[index],0,memory_order_release);
    pthread_mutex_unlock(&tls_mutex);
    return error;
}
#include "dynamic_jni.inc"
struct thread_start {
    void* (*routine)(void*);
    void* argument;
};
static void* registered_thread_start(void* opaque) {
    const struct thread_start start=*(struct thread_start*)opaque;
    free(opaque);
    // This runs at the native pthread entry, before any guest VM frame.
    // A child-side registration failure cannot become a pthread_create error
    // after successful creation. Stop rather than silently skip user work.
    if(catprotect_stack_register(2*1024*1024,8,16384))abort();
    void* result=start.routine(start.argument);
    if(catprotect_stack_unregister())abort();
    return result;
}
EXPORT int catprotect_pthread_create(pthread_t* thread,const pthread_attr_t* attr,
                                    void* (*routine)(void*),void* argument) {
    struct thread_start* start=malloc(sizeof(*start));
    if(!start)return ENOMEM;
    *start=(struct thread_start){routine,argument};
    const int error=pthread_create(thread,attr,registered_thread_start,start);
    if(error)free(start);
    return error;
}
__attribute__((constructor(101))) static void register_loading_thread(void) {
    // Convenience for ordinary dlopen/JNI loading. New worker threads must
    // explicitly register; failure leaves entry closed rather than guessing.
    (void)catprotect_stack_register(2*1024*1024,8,16384);
}
__attribute__((destructor(101))) static void destroy_registry(void) {
    if(!atomic_load(&key_ready))return;
    if(catprotect_stack_unregister())abort();
    for(unsigned i=0;i<128;i++)if(atomic_load(&catprotect_stack_registry[i].tid))abort();
    pthread_key_delete(key);
}
