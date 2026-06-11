#include "key_derive.h"
#include "../common/log.h"
#include "../common/syscall_raw.h"

apn_error_t key_derive_per_cycle(byte_t key[APN_KEY_LEN])
{
    if (key == NULL) return APN_ERR_INVALID_ARG;

    size_t total = 0;
    while (total < APN_KEY_LEN)
    {
        ssize_t n = sys_getrandom(key + total, APN_KEY_LEN - total, 0);
        if (n < 0)
        {
            LOG_ERR("sys_getrandom failed: errno=%ld", (long)-n);
            return APN_ERR_MAP_FAILED;
        }
        total += (size_t)n;
    }

    LOG_INFO("derived fresh 32-byte key");
    return APN_OK;
}
