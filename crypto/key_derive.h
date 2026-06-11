#ifndef APN_KEY_DERIVE_H
#define APN_KEY_DERIVE_H

#include "../common/types.h"
#include "../common/errors.h"

#define APN_KEY_LEN 32

apn_error_t key_derive_per_cycle(byte_t key[APN_KEY_LEN]);

#endif
