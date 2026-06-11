#ifndef APN_SLEEP_ENGINE_H
#define APN_SLEEP_ENGINE_H

#include "region_tracker.h"
#include "../crypto/chacha20.h"
#include "../common/types.h"
#include "../common/errors.h"

apn_error_t apn_encrypt_regions(const region_list_t *regions,
                                const byte_t key[APN_CHACHA20_KEY_LEN],
                                const byte_t nonce[APN_CHACHA20_NONCE_LEN]);

apn_error_t apn_decrypt_regions(const region_list_t *regions,
                                const byte_t key[APN_CHACHA20_KEY_LEN],
                                const byte_t nonce[APN_CHACHA20_NONCE_LEN]);

apn_error_t apn_sleep_cycle(unsigned int seconds,
                            uint32_t jitter_pct,
                            const region_list_t *regions);

apn_error_t apn_sleep_cycle_self(unsigned int seconds, uint32_t jitter_pct);

#endif
