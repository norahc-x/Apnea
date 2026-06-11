#include "chacha20.h"

#include <string.h>

#define ROTL32(v, c) (((v) << (c)) | ((v) >> (32 - (c))))

#define QR(a, b, c, d) do {           \
    a += b; d ^= a; d = ROTL32(d, 16); \
    c += d; b ^= c; b = ROTL32(b, 12); \
    a += b; d ^= a; d = ROTL32(d, 8);  \
    c += d; b ^= c; b = ROTL32(b, 7);  \
} while (0)

static u32 u32_le(const byte_t *b)
{
    return  (u32)b[0]
         | ((u32)b[1] << 8)
         | ((u32)b[2] << 16)
         | ((u32)b[3] << 24);
}

static void u32_le_write(byte_t *b, u32 v)
{
    b[0] = (byte_t)(v);
    b[1] = (byte_t)(v >> 8);
    b[2] = (byte_t)(v >> 16);
    b[3] = (byte_t)(v >> 24);
}

void chacha20_block(const byte_t key[APN_CHACHA20_KEY_LEN],
                    const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                    u32 counter,
                    byte_t out[APN_CHACHA20_BLOCK_LEN])
{

    u32 state[16];
    state[0]  = 0x61707865u;
    state[1]  = 0x3320646eu;
    state[2]  = 0x79622d32u;
    state[3]  = 0x6b206574u;
    state[4]  = u32_le(key + 0);
    state[5]  = u32_le(key + 4);
    state[6]  = u32_le(key + 8);
    state[7]  = u32_le(key + 12);
    state[8]  = u32_le(key + 16);
    state[9]  = u32_le(key + 20);
    state[10] = u32_le(key + 24);
    state[11] = u32_le(key + 28);
    state[12] = counter;
    state[13] = u32_le(nonce + 0);
    state[14] = u32_le(nonce + 4);
    state[15] = u32_le(nonce + 8);

    u32 ws[16];
    memcpy(ws, state, sizeof(state));

    for (int i = 0; i < 10; i++)
    {

        QR(ws[0], ws[4], ws[8],  ws[12]);
        QR(ws[1], ws[5], ws[9],  ws[13]);
        QR(ws[2], ws[6], ws[10], ws[14]);
        QR(ws[3], ws[7], ws[11], ws[15]);

        QR(ws[0], ws[5], ws[10], ws[15]);
        QR(ws[1], ws[6], ws[11], ws[12]);
        QR(ws[2], ws[7], ws[8],  ws[13]);
        QR(ws[3], ws[4], ws[9],  ws[14]);
    }

    for (int i = 0; i < 16; i++)
    {
        u32 v = ws[i] + state[i];
        u32_le_write(out + i * 4, v);
    }
}

void chacha20_xor(const byte_t key[APN_CHACHA20_KEY_LEN],
                  const byte_t nonce[APN_CHACHA20_NONCE_LEN],
                  u32 initial_counter,
                  byte_t *data,
                  size_t data_len)
{
    byte_t keystream[APN_CHACHA20_BLOCK_LEN];
    u32    counter = initial_counter;
    size_t pos     = 0;

    while (pos < data_len)
    {

        chacha20_block(key, nonce, counter, keystream);

        size_t chunk = data_len - pos;
        if (chunk > APN_CHACHA20_BLOCK_LEN) chunk = APN_CHACHA20_BLOCK_LEN;

        for (size_t j = 0; j < chunk; j++)
            data[pos + j] ^= keystream[j];

        pos     += chunk;
        counter += 1;
    }
}
