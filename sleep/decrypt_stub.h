#ifndef APN_DECRYPT_STUB_H
#define APN_DECRYPT_STUB_H

#include "region_tracker.h"
#include "../crypto/chacha20.h"
#include "../common/types.h"
#include "../common/errors.h"

apn_error_t apn_decrypt_stub_run(const region_t *regions,
                                 size_t count,
                                 const byte_t key[APN_CHACHA20_KEY_LEN],
                                 const byte_t nonce[APN_CHACHA20_NONCE_LEN]);

#endif
