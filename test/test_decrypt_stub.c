#include "../sleep/sleep_engine.h"
#include "../sleep/decrypt_stub.h"
#include "../sleep/region_tracker.h"
#include "../crypto/chacha20.h"
#include "../crypto/key_derive.h"
#include "../common/types.h"
#include "../common/errors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define TEST_BUF_SIZE 4096

static int test_decrypt_stub_equivalence(void)
{
    printf("Test 1: asm decrypt stub equivalent to C decrypt\n");

    byte_t *buf = mmap(NULL, TEST_BUF_SIZE,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED)
    {
        printf("  [FAIL] mmap failed\n");
        return 0;
    }

    const char *marker = "DECRYPT_STUB_ASM_TEST_OK";
    strcpy((char *)buf, marker);

    byte_t original[TEST_BUF_SIZE];
    memcpy(original, buf, TEST_BUF_SIZE);

    region_list_t regions;
    regions.count = 1;
    regions.regions[0].addr = buf;
    regions.regions[0].size = TEST_BUF_SIZE;
    regions.regions[0].prot = PROT_READ | PROT_WRITE;

    byte_t key[APN_CHACHA20_KEY_LEN];
    byte_t nonce[APN_CHACHA20_NONCE_LEN] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc
    };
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

    ret = apn_decrypt_stub_run(regions.regions, regions.count, key, nonce);
    if (ret != APN_OK)
    {
        printf("  [FAIL] asm decrypt stub failed: %d\n", ret);
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    if (memcmp(buf, original, TEST_BUF_SIZE) != 0)
    {
        printf("  [FAIL] buffer mismatch after asm decrypt\n");
        munmap(buf, TEST_BUF_SIZE);
        return 0;
    }

    printf("  [PASS] asm stub decrypted %zu byte correctly\n",
           (size_t)TEST_BUF_SIZE);
    munmap(buf, TEST_BUF_SIZE);
    return 1;
}

static int test_decrypt_stub_multiple_regions(void)
{
    printf("\nTest 2: asm decrypt stub on multiple regions\n");

    void *bufs[3];
    for (int i = 0; i < 3; i++)
    {
        bufs[i] = mmap(NULL, TEST_BUF_SIZE,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (bufs[i] == MAP_FAILED)
        {
            printf("  [FAIL] mmap %d failed\n", i);
            for (int j = 0; j < i; j++) munmap(bufs[j], TEST_BUF_SIZE);
            return 0;
        }
    }

    char marker[64];
    byte_t originals[3][TEST_BUF_SIZE];
    for (int i = 0; i < 3; i++)
    {
        snprintf(marker, sizeof(marker), "REGION_%d_MARKER_DATA", i);
        strcpy((char *)bufs[i], marker);
        memcpy(originals[i], bufs[i], TEST_BUF_SIZE);
    }

    region_list_t regions;
    regions.count = 3;
    for (int i = 0; i < 3; i++)
    {
        regions.regions[i].addr = bufs[i];
        regions.regions[i].size = TEST_BUF_SIZE;
        regions.regions[i].prot = PROT_READ | PROT_WRITE;
    }

    byte_t key[APN_CHACHA20_KEY_LEN];
    byte_t nonce[APN_CHACHA20_NONCE_LEN] = { 0 };
    key_derive_per_cycle(key);

    if (apn_encrypt_regions(&regions, key, nonce) != APN_OK)
    {
        printf("  [FAIL] encrypt failed\n");
        for (int i = 0; i < 3; i++) munmap(bufs[i], TEST_BUF_SIZE);
        return 0;
    }
    if (apn_decrypt_stub_run(regions.regions, regions.count, key, nonce) != APN_OK)
    {
        printf("  [FAIL] asm decrypt failed\n");
        for (int i = 0; i < 3; i++) munmap(bufs[i], TEST_BUF_SIZE);
        return 0;
    }

    for (int i = 0; i < 3; i++)
    {
        if (memcmp(bufs[i], originals[i], TEST_BUF_SIZE) != 0)
        {
            printf("  [FAIL] region %d mismatch\n", i);
            for (int j = 0; j < 3; j++) munmap(bufs[j], TEST_BUF_SIZE);
            return 0;
        }
    }

    printf("  [PASS] 3 regions decrypted correctly by asm stub\n");
    for (int i = 0; i < 3; i++) munmap(bufs[i], TEST_BUF_SIZE);
    return 1;
}

int main(void)
{
    int all_pass = 1;

    all_pass &= test_decrypt_stub_equivalence();
    all_pass &= test_decrypt_stub_multiple_regions();

    printf("\n=================================\n");
    printf("Result: %s\n", all_pass ? "ALL TESTS PASS" : "SOME TESTS FAILED");
    printf("=================================\n");

    return all_pass ? 0 : 1;
}
