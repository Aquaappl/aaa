/*
 * md5.h - public-domain MD5 with the libmd-style API dpkg's buffer.c expects
 * (MD5Init/MD5Update/MD5Final and MD5_CTX with uint32 buffer/state/count).
 */

#ifndef SBH_MD5_H
#define SBH_MD5_H

#include <sys/types.h>
#include <stdint.h>

#define MD5_DIGEST_LENGTH 16

typedef struct MD5Context {
    uint32_t state[4];
    uint32_t count[2];
    unsigned char buffer[64];
} MD5_CTX;

extern void MD5Init(MD5_CTX *ctx);
extern void MD5Update(MD5_CTX *ctx, const unsigned char *input, size_t len);
extern void MD5Final(unsigned char digest[MD5_DIGEST_LENGTH], MD5_CTX *ctx);

#endif /* SBH_MD5_H */
