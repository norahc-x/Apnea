#ifndef APN_DECRYPT_STUB_SELF_H
#define APN_DECRYPT_STUB_SELF_H

#include "region_tracker.h"
#include "../crypto/chacha20.h"
#include "../common/types.h"
#include "../common/errors.h"

typedef struct apn_rseq_info
{
    void         *addr;
    unsigned int  len;
    unsigned int  sig;
} apn_rseq_info_t;

apn_error_t apn_full_cycle_stub_inner(const region_list_t *regions,
                                      const byte_t key[APN_CHACHA20_KEY_LEN],
                                      const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                                      unsigned long seconds,
                                      const apn_rseq_info_t *rseq);

apn_error_t apn_full_cycle_stub_entry(void *stub_stack_top,
                                      const region_list_t *regions,
                                      const byte_t key[APN_CHACHA20_KEY_LEN],
                                      const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                                      unsigned long seconds,
                                      const apn_rseq_info_t *rseq);

#endif
