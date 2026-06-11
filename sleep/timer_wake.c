#include "timer_wake.h"
#include "../common/log.h"
#include "../common/types.h"
#include "../common/syscall_raw.h"

#define APN_SIGSETSIZE 8UL

static unsigned long sigmask_only(int signo)
{

    return (signo > 0 && signo <= 64) ? (1UL << (signo - 1)) : 0UL;
}

static u64 jitter_seconds(u64 base, u32 jitter_pct)
{
    if (jitter_pct == 0) return base;

    u64 delta = (base * (u64)jitter_pct) / 100ULL;
    if (delta == 0) return base;

    u32 r = 0;
    ssize_t n = sys_getrandom(&r, sizeof(r), 0);
    if (n != (ssize_t)sizeof(r))
    {
        LOG_WARN("jitter: sys_getrandom failed, using base=%llu",
                 (unsigned long long)base);
        return base;
    }

    u64 range = 2ULL * delta + 1ULL;
    i64 signed_offset = (i64)(r % range) - (i64)delta;

    i64 result = (i64)base + signed_offset;
    if (result < 1) result = 1;
    return (u64)result;
}

apn_error_t apn_timer_wake_init(apn_timer_wake_t *tw)
{
    if (tw == NULL) return APN_ERR_INVALID_ARG;

    tw->signo     = APN_SIGRTMIN;
    tw->wait_mask = sigmask_only(tw->signo);
    tw->orig_mask = 0;
    tw->timer_id  = -1;

    if (sys_rt_sigprocmask(APN_SIG_BLOCK,
                           &tw->wait_mask, &tw->orig_mask,
                           APN_SIGSETSIZE) < 0)
    {
        LOG_ERR("sys_rt_sigprocmask block failed");
        return APN_ERR_TIMER;
    }

    struct apn_sigevent sev;

    {
        volatile byte_t *p = (volatile byte_t *)&sev;
        for (size_t i = 0; i < sizeof(sev); i++) p[i] = 0;
    }
    sev.sigev_signo  = tw->signo;
    sev.sigev_notify = APN_SIGEV_SIGNAL;

    int kid = -1;
    if (sys_timer_create(APN_CLOCK_MONOTONIC, &sev, &kid) < 0)
    {
        LOG_ERR("sys_timer_create failed");

        (void)sys_rt_sigprocmask(APN_SIG_SETMASK,
                                 &tw->orig_mask, (unsigned long *)0,
                                 APN_SIGSETSIZE);
        return APN_ERR_TIMER;
    }
    tw->timer_id = kid;

    LOG_INFO("timer_wake_init: signo=%d kid=%d", tw->signo, kid);
    return APN_OK;
}

apn_error_t apn_timer_wake_arm(const apn_timer_wake_t *tw,
                               u64 seconds, u32 jitter_pct)
{
    if (tw == NULL) return APN_ERR_INVALID_ARG;

    u64 actual = jitter_seconds(seconds, jitter_pct);

    struct apn_itimerspec its;
    its.it_interval.tv_sec  = 0;
    its.it_interval.tv_nsec = 0;
    its.it_value.tv_sec     = (long)actual;
    its.it_value.tv_nsec    = 0;

    if (sys_timer_settime(tw->timer_id, 0, &its, (struct apn_itimerspec *)0) < 0)
    {
        LOG_ERR("sys_timer_settime failed");
        return APN_ERR_TIMER;
    }

    LOG_INFO("timer_wake_arm: %llu seconds (base=%llu jitter=%u%%)",
             (unsigned long long)actual,
             (unsigned long long)seconds, jitter_pct);
    return APN_OK;
}

apn_error_t apn_timer_wake_wait(const apn_timer_wake_t *tw)
{
    if (tw == NULL) return APN_ERR_INVALID_ARG;

    struct apn_siginfo info;
    long got;

    for (;;)
    {
        got = sys_rt_sigtimedwait(&tw->wait_mask, &info,
                                  (const struct apn_kernel_timespec *)0,
                                  APN_SIGSETSIZE);
        if (got >= 0) break;
        if (got == -4 ) continue;
        LOG_ERR("sys_rt_sigtimedwait failed errno=%ld", -got);
        return APN_ERR_TIMER;
    }

    if (info.si_code != APN_SI_TIMER)
    {
        LOG_ERR("unexpected signal source: si_code=%d", info.si_code);
        return APN_ERR_TIMER;
    }

    LOG_INFO("timer_wake_wait: legitimate timer wake");
    return APN_OK;
}

apn_error_t apn_timer_wake_destroy(apn_timer_wake_t *tw)
{
    if (tw == NULL) return APN_ERR_INVALID_ARG;

    apn_error_t result = APN_OK;

    if (sys_timer_delete(tw->timer_id) < 0)
    {
        LOG_ERR("sys_timer_delete failed");
        result = APN_ERR_TIMER;

    }

    if (sys_rt_sigprocmask(APN_SIG_SETMASK,
                           &tw->orig_mask, (unsigned long *)0,
                           APN_SIGSETSIZE) < 0)
    {
        LOG_ERR("sys_rt_sigprocmask restore failed");
        result = APN_ERR_TIMER;
    }

    LOG_INFO("timer_wake_destroy: cleaned up");
    return result;
}

apn_error_t apn_timer_sleep(u64 seconds, u32 jitter_pct)
{
    apn_timer_wake_t tw;

    apn_error_t ret = apn_timer_wake_init(&tw);
    if (ret != APN_OK) return ret;

    ret = apn_timer_wake_arm(&tw, seconds, jitter_pct);
    if (ret != APN_OK)
    {
        (void)apn_timer_wake_destroy(&tw);
        return ret;
    }

    ret = apn_timer_wake_wait(&tw);
    if (ret != APN_OK)
    {
        (void)apn_timer_wake_destroy(&tw);
        return ret;
    }

    return apn_timer_wake_destroy(&tw);
}
