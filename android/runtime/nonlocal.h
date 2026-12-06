// SPDX-License-Identifier: GPL-3.0-only
#ifndef CATPROTECT_NONLOCAL_H
#define CATPROTECT_NONLOCAL_H
#include <setjmp.h>
#include <signal.h>
#ifdef __cplusplus
extern "C" {
#endif
// Prepare at a safe thread entry, before installing handlers or entering a VM.
int catprotect_context_prepare(void);
// Bind DSOs to one thread-owned context before entering any protected frame.
// The token is opaque and valid only on its originating thread.
void* catprotect_context_token(void);
int catprotect_context_bind(void* token);
int catprotect_context_status(unsigned* frames,unsigned* signals,unsigned* buffers);
int catprotect_setjmp(jmp_buf) __attribute__((returns_twice));
int catprotect__setjmp(jmp_buf) __attribute__((returns_twice));
int catprotect_sigsetjmp(sigjmp_buf,int) __attribute__((returns_twice));
void catprotect_longjmp(jmp_buf,int) __attribute__((noreturn));
void catprotect__longjmp(jmp_buf,int) __attribute__((noreturn));
void catprotect_siglongjmp(sigjmp_buf,int) __attribute__((noreturn));
int catprotect_sigaction(int,const struct sigaction*,struct sigaction*);
#ifdef __cplusplus
}
#endif
#endif
