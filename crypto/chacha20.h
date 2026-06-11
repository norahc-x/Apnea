#ifndef APN_CHACHA20_H
#define APN_CHACHA20_H

#include <stddef.h>
#include <stdint.h>

#include "../common/types.h"
#include "../common/errors.h"

#define APN_CHACHA20_KEY_LEN     32
#define APN_CHACHA20_NONCE_LEN   12
#define APN_CHACHA20_BLOCK_LEN   64

void chacha20_block(const byte_t key[APN_CHACHA20_KEY_LEN],
                    const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                    u32 counter,
                    byte_t out[APN_CHACHA20_BLOCK_LEN]);

void chacha20_xor(const byte_t key[APN_CHACHA20_KEY_LEN],
                  const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                  u32 initial_counter,
                  byte_t *data,
                  size_t data_len);

#endif
