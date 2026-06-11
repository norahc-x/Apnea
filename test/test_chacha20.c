#include "../crypto/chacha20.h"
#include "../crypto/key_derive.h"
#include "../common/types.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int compare_bytes(const byte_t *got, const byte_t *expected, size_t len,
                         const char *label)
{
    if (memcmp(got, expected, len) == 0)
    {
        printf("  [PASS] %s\n", label);
        return 1;
    }

    printf("  [FAIL] %s\n", label);
    printf("    expected: ");
    for (size_t i = 0; i < len; i++) printf("%02x ", expected[i]);
    printf("\n    got:      ");
    for (size_t i = 0; i < len; i++) printf("%02x ", got[i]);
    printf("\n");
    return 0;
}

static int test_block_vector(void)
{
    printf("Test 1: chacha20_block (RFC 8439 §2.3.2)\n");

    byte_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (byte_t)i;

    byte_t nonce[12] = {
        0x00, 0x00, 0x00, 0x09,
        0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00
    };

    u32 counter = 1;

    byte_t out[64];
    chacha20_block(key, nonce, counter, out);

    byte_t expected[64] = {
        0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15,
        0x50, 0x0f, 0xdd, 0x1f, 0xa3, 0x20, 0x71, 0xc4,
        0xc7, 0xd1, 0xf4, 0xc7, 0x33, 0xc0, 0x68, 0x03,
        0x04, 0x22, 0xaa, 0x9a, 0xc3, 0xd4, 0x6c, 0x4e,
        0xd2, 0x82, 0x64, 0x46, 0x07, 0x9f, 0xaa, 0x09,
        0x14, 0xc2, 0xd7, 0x05, 0xd9, 0x8b, 0x02, 0xa2,
        0xb5, 0x12, 0x9c, 0xd1, 0xde, 0x16, 0x4e, 0xb9,
        0xcb, 0xd0, 0x83, 0xe8, 0xa2, 0x50, 0x3c, 0x4e
    };

    return compare_bytes(out, expected, 64, "block keystream");
}

static int test_encrypt_vector(void)
{
    printf("\nTest 2: chacha20_xor / encryption (RFC 8439 §2.4.2)\n");

    byte_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (byte_t)i;

    byte_t nonce[12] = {
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x4a,
        0x00, 0x00, 0x00, 0x00
    };

    u32 counter = 1;

    const char *plaintext =
        "Ladies and Gentlemen of the class of '99: If I could offer "
        "you only one tip for the future, sunscreen would be it.";
    size_t pt_len = strlen(plaintext);

    byte_t buf[256];
    memcpy(buf, plaintext, pt_len);

    chacha20_xor(key, nonce, counter, buf, pt_len);

    byte_t expected[114] = {
        0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80,
        0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d, 0x69, 0x81,
        0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2,
        0x0a, 0x27, 0xaf, 0xcc, 0xfd, 0x9f, 0xae, 0x0b,
        0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab,
        0x8f, 0x59, 0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57,
        0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
        0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8,
        0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d, 0x6a, 0x61,
        0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e,
        0x52, 0xbc, 0x51, 0x4d, 0x16, 0xcc, 0xf8, 0x06,
        0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36,
        0x5a, 0xf9, 0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6,
        0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
        0x87, 0x4d
    };

    return compare_bytes(buf, expected, pt_len, "encryption ciphertext");
}

static int test_roundtrip(void)
{
    printf("\nTest 3: round-trip encrypt(decrypt(x)) == x\n");

    byte_t key[32], nonce[12];
    apn_error_t ret = key_derive_per_cycle(key);
    if (ret != APN_OK)
    {
        printf("  [FAIL] key_derive_per_cycle: error %d\n", ret);
        return 0;
    }

    for (int i = 0; i < 12; i++) nonce[i] = (byte_t)(i + 0xA0);

    byte_t original[1024];
    byte_t buffer[1024];
    for (size_t i = 0; i < sizeof(original); i++)
        original[i] = (byte_t)(rand() & 0xFF);
    memcpy(buffer, original, sizeof(original));

    chacha20_xor(key, nonce, 0, buffer, sizeof(buffer));

    if (memcmp(buffer, original, sizeof(original)) == 0)
    {
        printf("  [FAIL] ciphertext == plaintext (should differ)\n");
        return 0;
    }

    chacha20_xor(key, nonce, 0, buffer, sizeof(buffer));

    return compare_bytes(buffer, original, sizeof(original), "round-trip 1 KB");
}

int main(void)
{
    int all_pass = 1;

    all_pass &= test_block_vector();
    all_pass &= test_encrypt_vector();
    all_pass &= test_roundtrip();

    printf("\n=================================\n");
    printf("Result: %s\n", all_pass ? "ALL TESTS PASS" : "SOME TESTS FAILED");
    printf("=================================\n");

    return all_pass ? 0 : 1;
}
