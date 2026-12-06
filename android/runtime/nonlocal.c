// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE
#include "nonlocal.h"
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#define EXPORT __attribute__((visibility("protected")))
#define FRAMES 128
#define BUFFERS 16
#define SIGNALS 16
#define GUARDS 128
struct guard_slot {
    _Atomic uint32_t tid,depth;
    uintptr_t low,high,floor;
    uint64_t max_depth;
    uintptr_t checkpoint;
    uint64_t budget_bytes,native_reserve;
};
extern struct guard_slot catprotect_stack_registry[128];
_Static_assert(sizeof(struct guard_slot)==64,"guard registry ABI");
EXPORT const uint64_t catprotect_nonlocal_abi=UINT64_C(0x43504e4c4a000002);
struct frame_record {unsigned char* frame;uint64_t generation;};
struct saved_guard {struct guard_slot* slot;struct guard_slot saved;};
struct guard_depth {struct guard_slot* slot;uint32_t depth;};
struct signal_scope {struct saved_guard guards[GUARDS];unsigned count,boundary;};
struct jump_record {
    void* buffer;
    unsigned count,signals,vm;
    uint64_t generation;
    unsigned char* frame;
    struct guard_slot* owner;
    unsigned guard_count;
    struct guard_depth guards[GUARDS];
    unsigned char callee[112],vectors[64],control[32],bytecode[65536];
};
struct context {
    uint64_t magic;
    uint32_t tid,references;
    unsigned count,signals;
    unsigned guard_count;
    struct guard_slot* guards[GUARDS];
    uint64_t generation;
    struct frame_record frames[FRAMES];
    struct signal_scope scopes[SIGNALS];
    struct jump_record jumps[BUFFERS];
};
static _Thread_local struct context* state;
static void block(sigset_t* saved){sigset_t all;sigfillset(&all);if(sigprocmask(SIG_BLOCK,&all,saved))abort();}
static void unblock(const sigset_t* saved){if(sigprocmask(SIG_SETMASK,saved,0))abort();}
static struct context* get(void){if(!state)abort();return state;}
static int owns(struct guard_slot* slot){for(unsigned i=0;i<128;++i)if(slot==&catprotect_stack_registry[i])return 1;return 0;}
static void add_guard(struct context* s,struct guard_slot* slot){
    for(unsigned i=0;i<s->guard_count;++i)if(s->guards[i]==slot)return;
    if(s->guard_count==GUARDS)abort();s->guards[s->guard_count++]=slot;
}
EXPORT void catprotect_context_registered(void* pointer){
    sigset_t mask;block(&mask);struct context* s=get();struct guard_slot* slot=pointer;
    if(atomic_load(&slot->tid)!=s->tid)abort();add_guard(s,slot);unblock(&mask);
}
EXPORT int catprotect_context_prepare(void){
    if(state)return 0;
    struct context* fresh=calloc(1,sizeof(*fresh));if(!fresh)return -ENOMEM;
    fresh->magic=UINT64_C(0x4350435458000002);fresh->tid=(uint32_t)syscall(SYS_gettid);fresh->references=1;
    state=fresh;return 0;
}
EXPORT void* catprotect_context_token(void){if(catprotect_context_prepare())return 0;return state;}
static void destroy(struct context* s){volatile unsigned char* p=(volatile unsigned char*)s;for(size_t i=0;i<sizeof(*s);++i)p[i]=0;free(s);}
EXPORT int catprotect_context_bind(void* token){
    struct context* shared=token;
    if(!shared||shared->magic!=UINT64_C(0x4350435458000002)||shared->tid!=(uint32_t)syscall(SYS_gettid))return -EINVAL;
    sigset_t mask;block(&mask);
    if(shared==state){unblock(&mask);return 0;}
    if(shared->count||shared->signals||(state&&(state->count||state->signals))){unblock(&mask);return -EBUSY;}
    unsigned additions=0;
    for(unsigned i=0;i<128;++i)if(atomic_load(&catprotect_stack_registry[i].tid)==shared->tid){
        unsigned n=0;for(;n<shared->guard_count;++n)if(shared->guards[n]==&catprotect_stack_registry[i])break;
        additions+=n==shared->guard_count;
    }
    if(additions>GUARDS-shared->guard_count){unblock(&mask);return -ENOSPC;}
    if(state){
        for(unsigned i=0;i<state->guard_count;)if(owns(state->guards[i]))state->guards[i]=state->guards[--state->guard_count];else ++i;
        for(unsigned i=0;i<BUFFERS;++i)if(state->jumps[i].owner==catprotect_stack_registry)state->jumps[i].buffer=0;
    }
    for(unsigned i=0;i<128;++i)if(atomic_load(&catprotect_stack_registry[i].tid)==shared->tid)add_guard(shared,&catprotect_stack_registry[i]);
    if(state&&!--state->references)destroy(state);
    ++shared->references;state=shared;unblock(&mask);return 0;
}
EXPORT void catprotect_context_release(void){
    if(!state)return;
    if(state->count||state->signals)abort();
    // Each linked DSO detaches its own reference. Other bound DSOs retain the
    // process context until their safe unregister/thread-destructor boundary.
    struct context* old=state;state=0;
    for(unsigned i=0;i<old->guard_count;)if(owns(old->guards[i]))old->guards[i]=old->guards[--old->guard_count];else ++i;
    for(unsigned k=0;k<BUFFERS;++k)if(old->jumps[k].owner==catprotect_stack_registry)old->jumps[k].buffer=0;
    if(!--old->references)destroy(old);
}
EXPORT int catprotect_context_status(unsigned* frames,unsigned* signals,unsigned* buffers){
    if(!state||!frames||!signals||!buffers)return -EINVAL;
    sigset_t mask;block(&mask);*frames=state->count;*signals=state->signals;*buffers=0;
    for(unsigned i=0;i<BUFFERS;++i)*buffers+=state->jumps[i].buffer!=0;
    unblock(&mask);return 0;
}
static void invalidate(struct context* s){
    for(unsigned i=0;i<BUFFERS;++i){struct jump_record* j=&s->jumps[i];
        if(j->buffer&&(j->count>s->count||j->signals>s->signals||(j->vm&&(j->count==0||s->frames[j->count-1].generation!=j->generation)))){
            j->buffer=0;volatile unsigned char* p=j->bytecode;for(unsigned k=0;k<65536;++k)p[k]=0;
        }
    }
}
EXPORT void catprotect_context_enter(void* frame){
    sigset_t mask;block(&mask);struct context* s=get();
    if(s->count==FRAMES)abort();
    s->frames[s->count]=(struct frame_record){frame,++s->generation};++s->count;
    unblock(&mask);
}
EXPORT void catprotect_context_leave(void* frame){
    sigset_t mask;block(&mask);struct context* s=get();
    if(!s->count||s->frames[s->count-1].frame!=frame)abort();
    --s->count;invalidate(s);unblock(&mask);
}
EXPORT void catprotect_context_abandon(void* frame){
    // A linked SDK can coexist with older VM profiles whose context hooks are
    // disabled. Only frames registered by this profile belong to this chain.
    if(!state)return;
    sigset_t mask;block(&mask);struct context* s=state;unsigned found=s->count;
    for(unsigned i=0;i<s->count;++i)if(s->frames[i].frame==frame){found=i;break;}
    if(found<s->count){if(found+1!=s->count)abort();--s->count;invalidate(s);}
    unblock(&mask);
}
EXPORT void catprotect_context_capture(void* buffer,uintptr_t native_sp,uintptr_t x19){
    sigset_t mask;block(&mask);struct context* s=get();struct jump_record* j=0;
    for(unsigned i=0;i<BUFFERS;++i)if(s->jumps[i].buffer==buffer){j=&s->jumps[i];break;}
    if(!j)for(unsigned i=0;i<BUFFERS;++i)if(!s->jumps[i].buffer){j=&s->jumps[i];break;}
    if(!j)abort();j->buffer=0;j->count=s->count;j->signals=s->signals;j->vm=0;
    j->owner=catprotect_stack_registry;j->guard_count=s->guard_count;
    for(unsigned i=0;i<s->guard_count;++i)j->guards[i]=(struct guard_depth){s->guards[i],atomic_load(&s->guards[i]->depth)};
    if(s->count){
        struct frame_record top=s->frames[s->count-1];
        if(x19==(uintptr_t)top.frame&&native_sp==(uintptr_t)top.frame-64){
            j->vm=1;j->frame=top.frame;j->generation=top.generation;
            // x19..x30 and guest SP. Do not roll back volatile guest locals.
            memcpy(j->callee,top.frame+152,104);
            for(unsigned i=0;i<8;++i)memcpy(j->vectors+i*8,top.frame+400+i*16,8);
            memcpy(j->control,top.frame+784,32);memcpy(j->bytecode,top.frame+816,65536);
        }
    }
    j->buffer=buffer;unblock(&mask);
}
static void restore_scope(struct context* s){
    struct signal_scope* scope=&s->scopes[s->signals-1];
    if(s->count!=scope->boundary)abort();
    for(unsigned i=0;i<scope->count;++i){
        struct saved_guard* saved=&scope->guards[i];struct guard_slot* slot=saved->slot;
        // Same thread, with signals blocked. Preserve the published TID.
        slot->low=saved->saved.low;slot->high=saved->saved.high;slot->floor=saved->saved.floor;
        slot->max_depth=saved->saved.max_depth;slot->checkpoint=saved->saved.checkpoint;
        slot->budget_bytes=saved->saved.budget_bytes;slot->native_reserve=saved->saved.native_reserve;
        atomic_store(&slot->depth,atomic_load(&saved->saved.depth));
    }
    --s->signals;
}
EXPORT void catprotect_context_jump(void* buffer,uintptr_t unused,uintptr_t ignored){
    (void)unused;(void)ignored;sigset_t mask;block(&mask);struct context* s=get();struct jump_record* j=0;
    for(unsigned i=0;i<BUFFERS;++i)if(s->jumps[i].buffer==buffer){j=&s->jumps[i];break;}
    if(!j||j->count>s->count||j->signals>s->signals)abort();
    if(j->vm&&(!j->count||s->frames[j->count-1].generation!=j->generation))abort();
    while(s->count>j->count||s->signals>j->signals){
        if(s->signals>j->signals&&s->count==s->scopes[s->signals-1].boundary){restore_scope(s);continue;}
        unsigned char* frame=s->frames[s->count-1].frame;
        struct guard_slot* slot=*(struct guard_slot**)(frame+784);
        if(slot){uint32_t depth=atomic_load(&slot->depth);if(!depth)abort();atomic_store(&slot->depth,depth-1);}
        volatile unsigned char* p=frame+816;for(unsigned i=0;i<65536;++i)p[i]=0;
        --s->count;
    }
    if(j->vm){
        memcpy(j->frame+152,j->callee,104);
        for(unsigned i=0;i<8;++i)memcpy(j->frame+400+i*16,j->vectors+i*8,8);
        memcpy(j->frame+784,j->control,32);memcpy(j->frame+816,j->bytecode,65536);
    }
    // Include admission/epilogue intervals before/after frame publication.
    // Every bound DSO participates, even if no frame from it was yet pushed.
    for(unsigned i=0;i<s->guard_count;++i){
        struct guard_slot* slot=s->guards[i];uint32_t depth=0;
        for(unsigned k=0;k<j->guard_count;++k)if(j->guards[k].slot==slot){depth=j->guards[k].depth;break;}
        atomic_store(&slot->depth,depth);
    }
    invalidate(s);unblock(&mask);
}

// Immutable action identities avoid publishing a new handler to an old kernel
// action during concurrent sigaction calls. Successful identities are not reused.
static struct sigaction actions[128];
static _Atomic unsigned action_count;
static _Atomic unsigned char action_fired[128];
static void invoke_signal(unsigned index,int number,siginfo_t* info,void* machine){
    if(actions[index].sa_flags&SA_RESETHAND)atomic_store_explicit(&action_fired[index],1,memory_order_release);
    const int saved_errno=errno;sigset_t mask;block(&mask);struct context* s=get();
    if(s->signals==SIGNALS)abort();
    struct signal_scope* scope=&s->scopes[s->signals];scope->count=s->guard_count;scope->boundary=s->count;
    for(unsigned i=0;i<s->guard_count;++i){
        struct guard_slot* slot=s->guards[i];scope->guards[i].slot=slot;scope->guards[i].saved=*slot;
        uintptr_t sp;__asm__ volatile("mov %0,sp":"=r"(sp));
        if(sp<slot->low||sp>slot->high){
            stack_t alt;if(sigaltstack(0,&alt)||!(alt.ss_flags&SS_ONSTACK)||alt.ss_size<196608)abort();
            const uintptr_t low=(uintptr_t)alt.ss_sp,high=low+alt.ss_size;
            if(high<low||sp<low||sp>high)abort();
            slot->low=low;slot->high=high;slot->checkpoint=sp;slot->floor=low+16384;
            if(sp>slot->budget_bytes&&sp-slot->budget_bytes>slot->floor)slot->floor=sp-slot->budget_bytes;
            atomic_store(&slot->depth,0);
        }
    }
    ++s->signals;unblock(&mask);errno=saved_errno;
    const struct sigaction action=actions[index];
    if(action.sa_flags&SA_SIGINFO)action.sa_sigaction(number,info,machine);else action.sa_handler(number);
    const int handler_errno=errno;block(&mask);restore_scope(s);invalidate(s);unblock(&mask);errno=handler_errno;
}
#define SIGNAL_SLOT(i) static void signal_##i(int n,siginfo_t* p,void* c){invoke_signal(i,n,p,c);}
#include "signal_slots.inc"
#undef SIGNAL_SLOT
static void (*const signal_thunks[128])(int,siginfo_t*,void*)={
#define SIGNAL_SLOT(i) signal_##i,
#include "signal_slots.inc"
#undef SIGNAL_SLOT
};
EXPORT int catprotect_sigaction(int number,const struct sigaction* action,struct sigaction* old){
    if(!state&&catprotect_context_prepare()){errno=ENOMEM;return -1;}
    struct sigaction adjusted,previous;const struct sigaction* replacement=action;
    if(action&&action->sa_handler!=SIG_DFL&&action->sa_handler!=SIG_IGN){
        unsigned index=atomic_load(&action_count);
        do {if(index>=128){errno=ENOMEM;return -1;}}while(!atomic_compare_exchange_weak(&action_count,&index,index+1));
        actions[index]=*action;adjusted=*action;adjusted.sa_sigaction=signal_thunks[index];adjusted.sa_flags|=SA_SIGINFO;replacement=&adjusted;
    }
    const int result=sigaction(number,replacement,old?&previous:0);
    if(!result&&old){*old=previous;if(previous.sa_flags&SA_SIGINFO)for(unsigned i=0;i<128;++i)if(previous.sa_sigaction==signal_thunks[i]){
        *old=actions[i];
        // Some native bridges cache the guest action after the kernel resets
        // a one-shot disposition. The immutable callback identity records the
        // delivery and keeps guest queries consistent with that reset.
        if((old->sa_flags&SA_RESETHAND)&&atomic_load_explicit(&action_fired[i],memory_order_acquire))old->sa_handler=SIG_DFL;
        break;
    }}
    return result;
}
__attribute__((visibility("hidden"))) int catprotect_context_local_prepare(void){return catprotect_context_prepare();}
__attribute__((visibility("hidden"))) void catprotect_context_local_release(void){catprotect_context_release();}
__attribute__((visibility("hidden"))) void catprotect_context_local_registered(void* slot){catprotect_context_registered(slot);}
