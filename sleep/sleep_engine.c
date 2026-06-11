#include "sleep_engine.h"
#include "timer_wake.h"
#include "../crypto/key_derive.h"
#include "../common/log.h"
#include "../common/syscall_raw.h"

#include <sys/mman.h>

static void apn_wipe(void *buf, size_t n)
{
    volatile byte_t *p = (volatile byte_t *)buf;
    while (n--) *p++ = 0;
}

apn_error_t apn_encrypt_regions(const region_list_t *regions,
                                const byte_t key[APN_CHACHA20_KEY_LEN],
                                const byte_t nonce[APN_CHACHA20_NONCE_LEN])
{
    if (regions == NULL) return APN_ERR_INVALID_ARG;

    for (size_t i = 0; i < regions->count; i++)
    {
        const region_t *r = &regions->regions[i];

        if (sys_mprotect(r->addr, r->size, PROT_READ | PROT_WRITE) < 0)
        {
            LOG_ERR("encrypt: sys_mprotect RW failed at %p", r->addr);
            return APN_ERR_MAP_FAILED;
        }

        chacha20_xor(key, nonce, 0, (byte_t *)r->addr, r->size);

        if (sys_mprotect(r->addr, r->size, PROT_NONE) < 0)
        {
            LOG_ERR("encrypt: sys_mprotect NONE failed at %p", r->addr);
            return APN_ERR_MAP_FAILED;
        }
    }

    LOG_INFO("encrypted %zu regions", regions->count);
    return APN_OK;
}

apn_error_t apn_decrypt_regions(const region_list_t *regions,
                                const byte_t key[APN_CHACHA20_KEY_LEN],
                                const byte_t nonce[APN_CHACHA20_NONCE_LEN])
{
    if (regions == NULL) return APN_ERR_INVALID_ARG;

    for (size_t i = 0; i < regions->count; i++)
    {
        const region_t *r = &regions->regions[i];

        if (sys_mprotect(r->addr, r->size, PROT_READ | PROT_WRITE) < 0)
        {
            LOG_ERR("decrypt: sys_mprotect RW failed at %p", r->addr);
            return APN_ERR_MAP_FAILED;
        }

        chacha20_xor(key, nonce, 0, (byte_t *)r->addr, r->size);

        if (sys_mprotect(r->addr, r->size, r->prot) < 0)
        {
            LOG_ERR("decrypt: sys_mprotect original failed at %p (prot=0x%x)",
                    r->addr, r->prot);
            return APN_ERR_MAP_FAILED;
        }
    }

    LOG_INFO("decrypted %zu regions", regions->count);
    return APN_OK;
}

static apn_error_t fill_nonce(byte_t nonce[APN_CHACHA20_NONCE_LEN])
{
    size_t got = 0;
    while (got < APN_CHACHA20_NONCE_LEN)
    {
        ssize_t n = sys_getrandom(nonce + got,
                                  APN_CHACHA20_NONCE_LEN - got, 0);
        if (n < 0) return APN_ERR_MAP_FAILED;
        got += (size_t)n;
    }
    return APN_OK;
}

apn_error_t apn_sleep_cycle(unsigned int seconds,
                            uint32_t jitter_pct,
                            const region_list_t *regions)
{
    if (regions == NULL) return APN_ERR_INVALID_ARG;

    byte_t key[APN_CHACHA20_KEY_LEN];
    apn_error_t ret = key_derive_per_cycle(key);
    if (ret != APN_OK)
    {
        LOG_ERR("sleep_cycle: key_derive failed: %d", ret);
        return ret;
    }

    byte_t nonce[APN_CHACHA20_NONCE_LEN];
    ret = fill_nonce(nonce);
    if (ret != APN_OK)
    {
        LOG_ERR("sleep_cycle: nonce_derive failed: %d", ret);
        apn_wipe(key, sizeof(key));
        return ret;
    }

    ret = apn_encrypt_regions(regions, key, nonce);
    if (ret != APN_OK)
    {
        LOG_ERR("sleep_cycle: encrypt failed: %d", ret);
        apn_wipe(key, sizeof(key));
        apn_wipe(nonce, sizeof(nonce));
        return ret;
    }

    LOG_INFO("sleeping %u seconds ±%u%% (regions encrypted)",
             seconds, jitter_pct);
    apn_error_t timer_ret = apn_timer_sleep((u64)seconds, jitter_pct);
    if (timer_ret != APN_OK)
    {
        LOG_ERR("sleep_cycle: timer_sleep failed: %d", timer_ret);

    }

    ret = apn_decrypt_regions(regions, key, nonce);
    if (ret != APN_OK)
    {
        LOG_ERR("sleep_cycle: decrypt failed: %d", ret);
        apn_wipe(key, sizeof(key));
        apn_wipe(nonce, sizeof(nonce));
        return ret;
    }

    apn_wipe(key, sizeof(key));
    apn_wipe(nonce, sizeof(nonce));

    LOG_INFO("sleep_cycle complete");
    return timer_ret;
}
