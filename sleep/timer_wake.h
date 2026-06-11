#ifndef APN_TIMER_WAKE_H
#define APN_TIMER_WAKE_H

#include <stdint.h>

#include "../common/errors.h"

typedef struct apn_timer_wake_s
{
    int            timer_id;
    int            signo;
    unsigned long  wait_mask;
    unsigned long  orig_mask;
} apn_timer_wake_t;

apn_error_t apn_timer_wake_init(apn_timer_wake_t *tw);

apn_error_t apn_timer_wake_arm(const apn_timer_wake_t *tw,
                               uint64_t seconds, uint32_t jitter_pct);

apn_error_t apn_timer_wake_wait(const apn_timer_wake_t *tw);

apn_error_t apn_timer_wake_destroy(apn_timer_wake_t *tw);

apn_error_t apn_timer_sleep(uint64_t seconds, uint32_t jitter_pct);

#endif
