/***********************************************************************
 * Copyright (c) 2013-2015 Pieter Wuille                               *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Self-contained seeded PRNG for bk tests (Xoshiro256++ + SplitMix64 seeding).
 * Mirrors upstream src/testrand_impl.h without requiring secp256k1_context_static,
 * so it can be used from tests.c (including BK_CURVE=256), test_verify.c, and
 * tests_exhaustive.c under strict C89, C++, MSVC, and MinGW. */

#ifndef BK_TESTRAND_H
#define BK_TESTRAND_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t bk_testrand_state[4];

static uint64_t bk_testrand_splitmix64(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void bk_testrand_seed(const unsigned char seed16[16]) {
    uint64_t s0 = 0, s1 = 0;
    int i;
    for (i = 0; i < 8; i++) {
        s0 = (s0 << 8) | (uint64_t)seed16[i];
        s1 = (s1 << 8) | (uint64_t)seed16[8 + i];
    }
    s0 ^= 0x626b637572766573ULL; /* "bkcurves" */
    s1 ^= 0x7465737472616e64ULL; /* "testrand" */
    bk_testrand_state[0] = bk_testrand_splitmix64(&s0);
    bk_testrand_state[1] = bk_testrand_splitmix64(&s1);
    bk_testrand_state[2] = bk_testrand_splitmix64(&s0);
    bk_testrand_state[3] = bk_testrand_splitmix64(&s1);
    if ((bk_testrand_state[0] | bk_testrand_state[1] |
         bk_testrand_state[2] | bk_testrand_state[3]) == 0) {
        bk_testrand_state[0] = 1;
    }
}

static uint64_t bk_testrand_rotl(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t bk_testrand64(void) {
    const uint64_t result = bk_testrand_rotl(bk_testrand_state[0] + bk_testrand_state[3], 23) + bk_testrand_state[0];
    const uint64_t t = bk_testrand_state[1] << 17;
    bk_testrand_state[2] ^= bk_testrand_state[0];
    bk_testrand_state[3] ^= bk_testrand_state[1];
    bk_testrand_state[1] ^= bk_testrand_state[2];
    bk_testrand_state[0] ^= bk_testrand_state[3];
    bk_testrand_state[2] ^= t;
    bk_testrand_state[3] = bk_testrand_rotl(bk_testrand_state[3], 45);
    return result;
}

static uint64_t bk_testrand_bits(int bits) {
    if (bits <= 0) {
        return 0;
    }
    if (bits >= 64) {
        return bk_testrand64();
    }
    return bk_testrand64() >> (64 - bits);
}

static uint32_t bk_testrand32(void) {
    return (uint32_t)(bk_testrand64() >> 32);
}

static uint32_t bk_testrand_int(uint32_t range) {
    uint32_t mask = 0;
    uint32_t range_copy;
    if (range <= 1) {
        return 0;
    }
    range -= 1;
    range_copy = range;
    while (range_copy) {
        mask = (mask << 1) | 1U;
        range_copy >>= 1;
    }
    for (;;) {
        uint32_t val = (uint32_t)(bk_testrand64() & mask);
        if (val <= range) {
            return val;
        }
    }
}

static void bk_testrand_bytes(unsigned char *out, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint64_t v = bk_testrand64();
        size_t j;
        for (j = 0; j < 8 && i < len; j++, i++) {
            out[i] = (unsigned char)(v >> (8 * j));
        }
    }
}

/* Generate pseudorandom bytes with long runs of 0s and 1s (matching upstream
 * testrand_bytes_test) to stress carry propagation and word-aligned zero runs. */
static void bk_testrand_bytes_test(unsigned char *bytes, size_t len) {
    size_t bits = 0;
    memset(bytes, 0, len);
    while (bits < len * 8) {
        int now = (int)(1 + (bk_testrand_bits(6) * bk_testrand_bits(5) + 16) / 31);
        unsigned int val = (unsigned int)bk_testrand_bits(1);
        while (now > 0 && bits < len * 8) {
            bytes[bits / 8] = (unsigned char)(bytes[bits / 8] | (val << (bits % 8)));
            now--;
            bits++;
        }
    }
}

static void bk_testrand_flip(unsigned char *b, size_t len) {
    b[bk_testrand_int((uint32_t)len)] ^= (unsigned char)(1U << bk_testrand_bits(3));
}

static int bk_testrand_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int bk_testrand_parse_iters(int argc, char **argv, int default_count) {
    const char *s = NULL;
    char *end = NULL;
    long v;
    if (argc > 1) {
        s = argv[1];
    } else {
        s = getenv("SECP256K1_TEST_ITERS");
        if (s != NULL && s[0] == '\0') {
            s = NULL;
        }
    }
    if (s == NULL) {
        return default_count;
    }
    if (s[0] < '0' || s[0] > '9') {
        fprintf(stderr, "invalid iteration count: '%s'\n", s);
        exit(1);
    }
    v = strtol(s, &end, 10);
    if (end == s || *end != '\0' || v < 1 || v > 1000000L) {
        fprintf(stderr, "invalid iteration count: '%s'\n", s);
        exit(1);
    }
    return (int)v;
}

/* Initialize PRNG from an optional even-length hex seed (<= 32 hex chars).
 * NULL or empty string selects a fresh runtime seed. */
static void bk_testrand_init(const char *hexseed) {
    unsigned char seed16[16];
    memset(seed16, 0, sizeof(seed16));
    if (hexseed != NULL && hexseed[0] != '\0') {
        size_t len = strlen(hexseed);
        size_t pos;
        if (len > 32 || (len & 1) != 0) {
            fprintf(stderr, "invalid hex seed (expected even length <= 32 hex chars): '%s'\n", hexseed);
            exit(1);
        }
        for (pos = 0; pos < len / 2; pos++) {
            int hi = bk_testrand_hex_nibble(hexseed[2 * pos]);
            int lo = bk_testrand_hex_nibble(hexseed[2 * pos + 1]);
            if (hi < 0 || lo < 0) {
                fprintf(stderr, "invalid hex character in seed: '%s'\n", hexseed);
                exit(1);
            }
            seed16[pos] = (unsigned char)((hi << 4) | lo);
        }
    } else {
        int got = 0;
#if !defined(_WIN32)
        {
            FILE *frand = fopen("/dev/urandom", "rb");
            if (frand != NULL) {
                if (fread(seed16, 1, sizeof(seed16), frand) == sizeof(seed16)) {
                    got = 1;
                }
                fclose(frand);
            }
        }
#endif
        if (!got) {
            uint64_t t = (uint64_t)time(NULL) * 1337ULL ^ ((uint64_t)clock() << 16);
            uint64_t a = bk_testrand_splitmix64(&t);
            uint64_t b = bk_testrand_splitmix64(&t);
            int i;
            for (i = 0; i < 8; i++) {
                seed16[i] = (unsigned char)(a >> (8 * i));
                seed16[8 + i] = (unsigned char)(b >> (8 * i));
            }
        }
    }
    printf("random seed = %02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x\n",
           seed16[0], seed16[1], seed16[2], seed16[3],
           seed16[4], seed16[5], seed16[6], seed16[7],
           seed16[8], seed16[9], seed16[10], seed16[11],
           seed16[12], seed16[13], seed16[14], seed16[15]);
    fflush(stdout);
    bk_testrand_seed(seed16);
}

#endif /* BK_TESTRAND_H */
