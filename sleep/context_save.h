#ifndef APN_CONTEXT_SAVE_H
#define APN_CONTEXT_SAVE_H

#include "../common/types.h"

typedef struct apn_context
{
    u64 rbx;
    u64 rbp;
    u64 r12;
    u64 r13;
    u64 r14;
    u64 r15;
    u64 rsp;
    u64 rip;
} apn_context_t;

int apn_ctx_save(apn_context_t *ctx);

void apn_ctx_restore(apn_context_t *ctx) __attribute__((noreturn));

#endif
