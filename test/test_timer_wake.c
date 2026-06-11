#define _POSIX_C_SOURCE 199309L

#include "../sleep/timer_wake.h"
#include "../common/errors.h"

#include <stdio.h>
#include <time.h>

static int test_init_destroy(void)
{
    printf("Test 1: init/destroy lifecycle\n");

    apn_timer_wake_t tw;
    apn_error_t ret = apn_timer_wake_init(&tw);
    if (ret != APN_OK)
    {
        printf("  [FAIL] init returned %d\n", ret);
        return 0;
    }

    ret = apn_timer_wake_destroy(&tw);
    if (ret != APN_OK)
    {
        printf("  [FAIL] destroy returned %d\n", ret);
        return 0;
    }

    printf("  [PASS] init/destroy clean\n");
    return 1;
}

static int test_short_sleep(void)
{
    printf("\nTest 2: apn_timer_sleep(1, 0) — expect ~1 second\n");

    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    apn_error_t ret = apn_timer_sleep(1, 0);

    clock_gettime(CLOCK_MONOTONIC, &t1);

    if (ret != APN_OK)
    {
        printf("  [FAIL] apn_timer_sleep returned %d\n", ret);
        return 0;
    }

    double elapsed = (double)(t1.tv_sec - t0.tv_sec)
                   + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;

    if (elapsed < 0.9 || elapsed > 1.5)
    {
        printf("  [FAIL] elapsed %.3fs outside expected [0.9, 1.5]\n", elapsed);
        return 0;
    }

    printf("  [PASS] elapsed %.3fs\n", elapsed);
    return 1;
}

static int test_repeated_cycles(void)
{
    printf("\nTest 3: 3 consecutive sleep cycles (1s each)\n");

    for (int i = 0; i < 3; i++)
    {
        apn_error_t ret = apn_timer_sleep(1, 0);
        if (ret != APN_OK)
        {
            printf("  [FAIL] cycle %d returned %d\n", i, ret);
            return 0;
        }
        printf("  cycle %d done\n", i);
    }

    printf("  [PASS] 3 cycles survived\n");
    return 1;
}

int main(void)
{
    int all_pass = 1;

    all_pass &= test_init_destroy();
    all_pass &= test_short_sleep();
    all_pass &= test_repeated_cycles();

    printf("\n=================================\n");
    printf("Result: %s\n", all_pass ? "ALL TESTS PASS" : "SOME TESTS FAILED");
    printf("=================================\n");

    return all_pass ? 0 : 1;
}
