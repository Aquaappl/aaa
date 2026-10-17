/*
 * md5.c - public-domain MD5 implementation (based on the RSA reference code,
 * cleaned, no endianness tradeoffs: arm64 is little-endian and we always work
 * in memcpyUint32 style with byte conversion). Provides the libmd API dpkg needs.
 */

#include "md5.h"
#include <string.h>

#define F1(x, y, z) (((x) & (y)) | ((~x) & (z)))
#define F2(x, y, z) (((x) & (z)) | ((y) & (~z)))
#define F3(x, y, z) ((x) ^ (y) ^ (z))
#define F4(x, y, z) ((y) ^ ((x) | (~z)))

#define STEP(f, a, b, c, d, x, t, s) do { \
    (a) += f((b), (c), (d)) + (x) + (t); \
    (a) = (((a) << (s)) | (((a) >> (32 - (s))) & 0xffffffffU)); \
    (a) += (b); \
} while (0)

static void md5_block(MD5_CTX *ctx, const unsigned char *X) {
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t m[16];
    for (int i = 0; i < 16; i++)
        m[i] = (uint32_t)X[i * 4] | ((uint32_t)X[i * 4 + 1] << 8) |
               ((uint32_t)X[i * 4 + 2] << 16) | ((uint32_t)X[i * 4 + 3] << 24);
    uint32_t *p = m;
    STEP(F1, a, b, c, d, p[0],  0xd76aa478, 7);
    STEP(F1, d, a, b, c, p[1],  0xe8c7b756, 12);
    STEP(F1, c, d, a, b, p[2],  0x242070db, 17);
    STEP(F1, b, c, d, a, p[3],  0xc1bdceee, 22);
    STEP(F1, a, b, c, d, p[4],  0xf57c0faf, 7);
    STEP(F1, d, a, b, c, p[5],  0x4787c62a, 12);
    STEP(F1, c, d, a, b, p[6],  0xa8304613, 17);
    STEP(F1, b, c, d, a, p[7],  0xfd469501, 22);
    STEP(F1, a, b, c, d, p[8],  0x698098d8, 7);
    STEP(F1, d, a, b, c, p[9],  0x8b44f7af, 12);
    STEP(F1, c, d, a, b, p[10], 0xffff5bb1, 17);
    STEP(F1, b, c, d, a, p[11], 0x895cd7be, 22);
    STEP(F1, a, b, c, d, p[12], 0x6b901122, 7);
    STEP(F1, d, a, b, c, p[13], 0xfd987193, 12);
    STEP(F1, c, d, a, b, p[14], 0xa679438e, 17);
    STEP(F1, b, c, d, a, p[15], 0x49b40821, 22);

    STEP(F2, a, b, c, d, p[1],  0xf61e2562, 5);
    STEP(F2, d, a, b, c, p[6],  0xc040b340, 9);
    STEP(F2, c, d, a, b, p[11], 0x265e5a51, 14);
    STEP(F2, b, c, d, a, p[0],  0xe9b6c7aa, 20);
    STEP(F2, a, b, c, d, p[5],  0xd62f105d, 5);
    STEP(F2, d, a, b, c, p[10], 0x02441453, 9);
    STEP(F2, c, d, a, b, p[15], 0xd8a1e681, 14);
    STEP(F2, b, c, d, a, p[4],  0xe7d3fbc8, 20);
    STEP(F2, a, b, c, d, p[9],  0x21e1cde6, 5);
    STEP(F2, d, a, b, c, p[14], 0xc33707d6, 9);
    STEP(F2, c, d, a, b, p[3],  0xf4d50d87, 14);
    STEP(F2, b, c, d, a, p[8],  0x455a14ed, 20);
    STEP(F2, a, b, c, d, p[13], 0xa9e3e905, 5);
    STEP(F2, d, a, b, c, p[2],  0xfcefa3f8, 9);
    STEP(F2, c, d, a, b, p[7],  0x676f02d9, 14);
    STEP(F2, b, c, d, a, p[12], 0x8d2a4c8a, 20);

    STEP(F3, a, b, c, d, p[5],  0xfffa3942, 4);
    STEP(F3, d, a, b, c, p[8],  0x8771f681, 11);
    STEP(F3, c, d, a, b, p[11], 0x6d9d6122, 16);
    STEP(F3, b, c, d, a, p[14], 0xfde5380c, 23);
    STEP(F3, a, b, c, d, p[1],  0xa4beea44, 4);
    STEP(F3, d, a, b, c, p[4],  0x4bdecfa9, 11);
    STEP(F3, c, d, a, b, p[7],  0xf6bb4b60, 16);
    STEP(F3, b, c, d, a, p[10], 0xbebfbc70, 23);
    STEP(F3, a, b, c, d, p[13], 0x289b7ec6, 4);
    STEP(F3, d, a, b, c, p[0],  0xeaa127fa, 11);
    STEP(F3, c, d, a, b, p[3],  0xd4ef3085, 16);
    STEP(F3, b, c, d, a, p[6],  0x04881d05, 23);
    STEP(F3, a, b, c, d, p[9],  0xd9d4d039, 4);
    STEP(F3, d, a, b, c, p[12], 0xe6db99e5, 11);
    STEP(F3, c, d, a, b, p[15], 0x1fa27cf8, 16);
    STEP(F3, b, c, d, a, p[2],  0xc4ac5665, 23);

    STEP(F4, a, b, c, d, p[0],  0xf4292244, 6);
    STEP(F4, d, a, b, c, p[7],  0x432aff97, 10);
    STEP(F4, c, d, a, b, p[14], 0xab9423a7, 15);
    STEP(F4, b, c, d, a, p[5],  0xfc93a039, 21);
    STEP(F4, a, b, c, d, p[12], 0x655b59c3, 6);
    STEP(F4, d, a, b, c, p[3],  0x8f0ccc92, 10);
    STEP(F4, c, d, a, b, p[10], 0xffeff47d, 15);
    STEP(F4, b, c, d, a, p[1],  0x85845dd1, 21);
    STEP(F4, a, b, c, d, p[8],  0x6fa87e4f, 6);
    STEP(F4, d, a, b, c, p[15], 0xfe2ce6e0, 10);
    STEP(F4, c, d, a, b, p[6],  0xa3014314, 15);
    STEP(F4, b, c, d, a, p[13], 0x4e0811a1, 21);
    STEP(F4, a, b, c, d, p[4],  0xf7537e82, 6);
    STEP(F4, d, a, b, c, p[11], 0xbd3af235, 10);
    STEP(F4, c, d, a, b, p[2],  0x2ad7d2bb, 15);
    STEP(F4, b, c, d, a, p[9],  0xeb86d391, 21);

    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
}

void MD5Init(MD5_CTX *ctx) {
    ctx->count[0] = ctx->count[1] = 0;
    ctx->state[0] = 0x67452301;
    ctx->state[1] = 0xefcdab89;
    ctx->state[2] = 0x98badcfe;
    ctx->state[3] = 0x10325476;
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

void MD5Update(MD5_CTX *ctx, const unsigned char *input, size_t len) {
    size_t have = (ctx->count[0] >> 3) & 0x3f;
    uint64_t bitlen = ((uint64_t)len) << 3;
    ctx->count[0] += (uint32_t)bitlen;
    if (ctx->count[0] < (uint32_t)bitlen) ctx->count[1]++;
    ctx->count[1] += (uint32_t)(bitlen >> 32);

    if (have) {
        size_t need = 64 - have;
        size_t take = len < need ? len : need;
        memcpy(ctx->buffer + have, input, take);
        if (have + take == 64) { md5_block(ctx, ctx->buffer); have = 0; }
        input += take; len -= take;
    }
    while (len >= 64) { md5_block(ctx, input); input += 64; len -= 64; }
    if (len) memcpy(ctx->buffer, input, len);
}

void MD5Final(unsigned char digest[MD5_DIGEST_LENGTH], MD5_CTX *ctx) {
    unsigned char pad[72];
    unsigned char length[8];
    uint64_t bits = ((uint64_t)ctx->count[1] << 32) | ctx->count[0];
    size_t have = (ctx->count[0] >> 3) & 0x3f;
    size_t padlen = (have < 56) ? (56 - have) : (120 - have);
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    for (int i = 0; i < 8; i++) length[i] = (unsigned char)(bits >> (i * 8));
    MD5Update(ctx, pad, padlen);
    MD5Update(ctx, length, 8);
    for (int i = 0; i < 4; i++) {
        digest[i * 4 + 0] = (unsigned char)(ctx->state[i]);
        digest[i * 4 + 1] = (unsigned char)(ctx->state[i] >> 8);
        digest[i * 4 + 2] = (unsigned char)(ctx->state[i] >> 16);
        digest[i * 4 + 3] = (unsigned char)(ctx->state[i] >> 24);
    }
    memset(ctx, 0, sizeof(*ctx));
}
