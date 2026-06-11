#ifndef APN_CHACHA20_STUB_H
#define APN_CHACHA20_STUB_H

#include "chacha20.h"

void chacha20_xor_stub(const byte_t key[APN_CHACHA20_KEY_LEN],
                       const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                       u32 initial_counter,
                       byte_t *data,
                       size_t data_len);

#endif
