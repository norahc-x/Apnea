#include "decrypt_stub_self.h"
#include "../crypto/chacha20_stub.h"
#include "../common/syscall_raw.h"

#include <sys/mman.h>

#pragma GCC optimize("no-tree-vectorize", "no-tree-loop-vectorize", "no-tree-slp-vectorize")

#define DSTUB __attribute__((section(".decrypt_stub.text"), no_stack_protector))

DSTUB
apn_error_t apn_full_cycle_stub_inner(const region_list_t *regions,
                                      const byte_t key[APN_CHACHA20_KEY_LEN],
                                      const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                                      unsigned long seconds,
                                      const apn_rseq_info_t *rseq)
{

    region_list_t local;
    {
        const unsigned long *src = (const unsigned long *)regions;
        unsigned long *dst       = (unsigned long *)&local;
        for (size_t i = 0; i < sizeof(local) / sizeof(unsigned long); i++)
            dst[i] = src[i];
    }

    byte_t local_key[APN_CHACHA20_KEY_LEN];
    byte_t local_nonce[APN_CHACHA20_NONCE_LEN];
    for (size_t i = 0; i < APN_CHACHA20_KEY_LEN; i++)   local_key[i]   = key[i];
    for (size_t i = 0; i < APN_CHACHA20_NONCE_LEN; i++) local_nonce[i] = nonce[i];

    apn_rseq_info_t local_rseq;
    local_rseq.addr = rseq->addr;
    local_rseq.len  = rseq->len;
    local_rseq.sig  = rseq->sig;

    if (local_rseq.addr != (void *)0)
    {
        long rc = sys_rseq(local_rseq.addr, 32,
                           APN_RSEQ_FLAG_UNREGISTER, local_rseq.sig);
        if (rc != 0)
            rc = sys_rseq(local_rseq.addr, 64,
                          APN_RSEQ_FLAG_UNREGISTER, local_rseq.sig);
        if (rc != 0 && local_rseq.len != 0 &&
            local_rseq.len != 32 && local_rseq.len != 64)
            rc = sys_rseq(local_rseq.addr, local_rseq.len,
                          APN_RSEQ_FLAG_UNREGISTER, local_rseq.sig);

    }

    unsigned long saved_mask = 0;
    unsigned long full_mask  = ~0UL;
    (void)sys_rt_sigprocmask(2 , &full_mask, &saved_mask, 8);

    for (size_t i = 0; i < local.count; i++)
    {
        const region_t *r = &local.regions[i];

        if (sys_mprotect(r->addr, r->size, PROT_READ | PROT_WRITE) < 0)
            return APN_ERR_MAP_FAILED;

        chacha20_xor_stub(local_key, local_nonce, 0,
                          (byte_t *)r->addr, r->size);

        if (sys_mprotect(r->addr, r->size, PROT_NONE) < 0)
            return APN_ERR_MAP_FAILED;
    }

    struct apn_kernel_timespec req = { .tv_sec = (long)seconds, .tv_nsec = 0 };
    while (sys_nanosleep(&req, (struct apn_kernel_timespec *)0) < 0)
    {
        break;
    }

    for (size_t i = 0; i < local.count; i++)
    {
        const region_t *r = &local.regions[i];

        if (sys_mprotect(r->addr, r->size, PROT_READ | PROT_WRITE) < 0)
            return APN_ERR_MAP_FAILED;

        chacha20_xor_stub(local_key, local_nonce, 0,
                          (byte_t *)r->addr, r->size);

        if (sys_mprotect(r->addr, r->size, r->prot) < 0)
            return APN_ERR_MAP_FAILED;
    }

    (void)sys_rt_sigprocmask(2 , &saved_mask,
                             (unsigned long *)0, 8);

    if (local_rseq.addr != (void *)0)
    {
        long rc = sys_rseq(local_rseq.addr, 32, 0, local_rseq.sig);
        if (rc != 0)
            rc = sys_rseq(local_rseq.addr, 64, 0, local_rseq.sig);
        if (rc != 0 && local_rseq.len != 0 &&
            local_rseq.len != 32 && local_rseq.len != 64)
            rc = sys_rseq(local_rseq.addr, local_rseq.len, 0, local_rseq.sig);
    }

    return APN_OK;
}
