#include "../sleep/sleep_engine.h"
#include "../sleep/region_tracker.h"
#include "../sleep/context_save.h"
#include "../crypto/chacha20.h"
#include "../crypto/key_derive.h"
#include "../common/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define TEST_BUF_SIZE 4096

static int test_encrypt_decrypt_symmetry(void)
{
    printf("Test 1: encrypt/decrypt symmetry (no sleep)\n");

    byte_t *buf = mmap(NULL, TEST_BUF_SIZE,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED)
    {
        printf("  [FAIL] mmap failed\n");
        return 0;
    }

    const char *marker = "ENCRYPT_DECRYPT_SYMMETRY_TEST_PAYLOAD";
    strcpy((char *)buf, marker);

    byte_t original[TEST_BUF_SIZE];
    memcpy(original, buf, TEST_BUF_SIZE);

    region_list_t regions;
    regions.count = 1;
    regions.regions[0].addr = buf;
    regions.regions[0].size = TEST_BUF_SIZE;
    regions.regions[0].prot = PROT_READ | PROT_WRITE;

    byte_t key[APN_CHACHA20_KEY_LEN];
    byte_t nonce[APN_CHACHA20_NONCE_LEN] = { 0 };
    if (key_derive_per_cycle(key) != APN_OK)
    {
        printf("  [FAIL] key_derive_per_cycle\n");
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    apn_error_t ret = apn_encrypt_regions(&regions, key, nonce);
    if (ret != APN_OK)
    {
        printf("  [FAIL] encrypt failed: %d\n", ret);
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    ret = apn_decrypt_regions(&regions, key, nonce);
    if (ret != APN_OK)
    {
        printf("  [FAIL] decrypt failed: %d\n", ret);
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    if (memcmp(buf, original, TEST_BUF_SIZE) != 0)
    {
        printf("  [FAIL] buffer mismatch after encrypt/decrypt\n");
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    printf("  [PASS] %zu byte round-trip OK\n", (size_t)TEST_BUF_SIZE);
    munmap(buf, TEST_BUF_SIZE);
    return 1;
}

static int test_full_sleep_cycle(void)
{
    printf("\nTest 2: full sleep_cycle (encrypt → sleep 1s → decrypt)\n");

    byte_t *buf = mmap(NULL, TEST_BUF_SIZE,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED)
    {
        printf("  [FAIL] mmap failed\n");
        return 0;
    }

    const char *marker = "FULL_SLEEP_CYCLE_TEST_OK";
    strcpy((char *)buf, marker);

    byte_t original[TEST_BUF_SIZE];
    memcpy(original, buf, TEST_BUF_SIZE);

    region_list_t regions;
    regions.count = 1;
    regions.regions[0].addr = buf;
    regions.regions[0].size = TEST_BUF_SIZE;
    regions.regions[0].prot = PROT_READ | PROT_WRITE;

    printf("  starting sleep cycle (will pause ~1 second)...\n");
    fflush(stdout);

    apn_error_t ret = apn_sleep_cycle(1, 0, &regions);
    if (ret != APN_OK)
    {
        printf("  [FAIL] sleep_cycle: %d\n", ret);
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    if (memcmp(buf, original, TEST_BUF_SIZE) != 0)
    {
        printf("  [FAIL] buffer corrupted after sleep cycle\n");
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    printf("  [PASS] buffer integrity preserved through full cycle\n");
    munmap(buf, TEST_BUF_SIZE);
    return 1;
}

static int test_context_save_restore(void)
{
    printf("\nTest 3: context_save / context_restore round-trip\n");

    apn_context_t ctx;
    static int counter = 0;
    counter = 0;

    int rc = apn_ctx_save(&ctx);
    if (rc == 0)
    {

        counter = 42;
        printf("  initial save returned 0 (expected)\n");
        printf("  counter set to %d, calling restore...\n", counter);
        apn_ctx_restore(&ctx);

        printf("  [FAIL] reached code after restore (should be unreachable)\n");
        return 0;
    }

    if (rc != 1)
    {
        printf("  [FAIL] expected rc=1 after restore, got %d\n", rc);
        return 0;
    }
    if (counter != 42)
    {
        printf("  [FAIL] static counter lost: got %d\n", counter);
        return 0;
    }

    printf("  [PASS] save returned 0, restore returned 1, static survived\n");
    return 1;
}

int main(void)
{
    int all_pass = 1;

    all_pass &= test_encrypt_decrypt_symmetry();
    all_pass &= test_full_sleep_cycle();
    all_pass &= test_context_save_restore();

    printf("\n=================================\n");
    printf("Result: %s\n", all_pass ? "ALL TESTS PASS" : "SOME TESTS FAILED");
    printf("=================================\n");

    return all_pass ? 0 : 1;
}
