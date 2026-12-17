/***********************************************************************
 * Copyright (c) 2022 Pieter Wuille                                    *
 * Copyright (c) 2026 libbkcurves contributors                         *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_MODULE_ELLSWIFT_MAIN_H
#define BK_MODULE_ELLSWIFT_MAIN_H

#if BK_CURVE == 383
#include "../../../include/bk383_ellswift.h"
#define BK_ELLSWIFT_XDH_HASH_FUNCTION bk383_ellswift_xdh_hash_function
#define BK_ELLSWIFT_ENCODE_TAG "bk383_ellswift_encode"
#define BK_ELLSWIFT_CREATE_TAG "bk383_ellswift_create"
#define BK_ELLSWIFT_BIP324_TAG "bk383_bip324_ellswift_xonly_ecdh"
#elif BK_CURVE == 511
#include "../../../include/bk511_ellswift.h"
#define BK_ELLSWIFT_XDH_HASH_FUNCTION bk511_ellswift_xdh_hash_function
#define BK_ELLSWIFT_ENCODE_TAG "bk511_ellswift_encode"
#define BK_ELLSWIFT_CREATE_TAG "bk511_ellswift_create"
#define BK_ELLSWIFT_BIP324_TAG "bk511_bip324_ellswift_xonly_ecdh"
#else
#error "ellswift requires BK_CURVE 383 or 511"
#endif

static const unsigned char bk_ellswift_p_bytes[BK_L] = BK_FE_P_BYTES;

static const unsigned char bk_ellswift_encode_tag[] = BK_ELLSWIFT_ENCODE_TAG;
static const unsigned char bk_ellswift_create_tag[] = BK_ELLSWIFT_CREATE_TAG;
static const unsigned char bk_ellswift_bip324_tag[] = BK_ELLSWIFT_BIP324_TAG;

/** Decode ElligatorSwift encoding (u, t) to a fraction xn/xd representing a
 *  curve X coordinate.
 *
 *  Uses c0 = 2*beta + 1 (since beta^2 + beta + 1 = 0 => c0^2 = -3 mod p), so
 *    c1 = (c0 - 1)/2 = beta
 *    c2 = (-c0 - 1)/2 = -(beta + 1)
 *  and c1*s + c2*g = beta*(s - g) - g.
 */
static void bk_ellswift_xswiftec_frac_var(secp256k1_fe *xn, secp256k1_fe *xd, const secp256k1_fe *u, const secp256k1_fe *t) {
    secp256k1_fe u1, s, g, p, d, n, l;
    u1 = *u;
    if (EXPECT(secp256k1_fe_normalizes_to_zero_var(&u1), 0)) {
        u1 = secp256k1_fe_one;
    }
    secp256k1_fe_sqr(&s, t);
    if (EXPECT(secp256k1_fe_normalizes_to_zero_var(t), 0)) {
        s = secp256k1_fe_one;
    }
    secp256k1_fe_sqr(&l, &u1);                      /* l = u^2 (mag 1) */
    secp256k1_fe_mul(&g, &l, &u1);                  /* g = u^3 (mag 1) */
    secp256k1_fe_add_int(&g, SECP256K1_B);          /* g = u^3 + B (mag 2) */
    p = g;
    secp256k1_fe_add(&p, &s);                       /* p = g + s (mag 3) */
    if (EXPECT(secp256k1_fe_normalizes_to_zero_var(&p), 0)) {
        secp256k1_fe_mul_int(&s, 4);                /* s = 4*s (mag 4) */
        p = g;
        secp256k1_fe_add(&p, &s);                   /* p = g + s (mag 6) */
    }
    secp256k1_fe_mul(&d, &s, &l);                   /* d = s*u^2 (mag 1) */
    secp256k1_fe_mul_int(&d, 3);                    /* d = 3*s*u^2 (mag 3) */
    secp256k1_fe_sqr(&l, &p);                       /* l = (g+s)^2 (mag 1) */
    secp256k1_fe_negate(&l, &l, 1);                 /* l = -(g+s)^2 (mag 2) */
    secp256k1_fe_mul(&n, &d, &u1);                  /* n = 3*s*u^3 (mag 1) */
    secp256k1_fe_add(&n, &l);                       /* n = 3*s*u^3 - (g+s)^2 (mag 3) */
    if (secp256k1_ge_x_frac_on_curve_var(&n, &d)) {
        /* Return x3 = n/d = (3*s*u^3 - (g+s)^2) / (3*s*u^2) */
        *xn = n;
        *xd = d;
        return;
    }
    *xd = p;
    /* c1*s + c2*g = beta*(s - g) - g */
    secp256k1_fe_negate(&l, &g, 2);                 /* l = -g (mag 3) */
    n = s;
    secp256k1_fe_add(&n, &l);                       /* n = s - g (mag <= 7) */
    secp256k1_fe_mul(&n, &n, &secp256k1_const_beta);/* n = beta*(s - g) (mag 1) */
    secp256k1_fe_add(&n, &l);                       /* n = beta*(s - g) - g (mag 4) */
    secp256k1_fe_mul(&n, &n, &u1);                  /* n = u*(c1*s + c2*g) (mag 1) */
    if (secp256k1_ge_x_frac_on_curve_var(&n, &p)) {
        /* Return x2 = n/p = u*(c1*s + c2*g) / (g + s) */
        *xn = n;
        return;
    }
    secp256k1_fe_mul(&l, &p, &u1);                  /* l = u*(g + s) (mag 1) */
    secp256k1_fe_add(&n, &l);                       /* n = u*(c1*s + c2*g) + u*(g + s) (mag 2) */
    secp256k1_fe_negate(xn, &n, 2);                 /* xn = -(n) (mag 3) */

    VERIFY_CHECK(secp256k1_ge_x_frac_on_curve_var(xn, &p));
}

/** Decode ElligatorSwift encoding (u, t) to X coordinate. */
static void bk_ellswift_xswiftec_var(secp256k1_fe *x, const secp256k1_fe *u, const secp256k1_fe *t) {
    secp256k1_fe xn, xd;
    bk_ellswift_xswiftec_frac_var(&xn, &xd, u, t);
    secp256k1_fe_inv_var(&xd, &xd);
    secp256k1_fe_mul(x, &xn, &xd);
}

/** Decode ElligatorSwift encoding (u, t) to point P. */
static void bk_ellswift_swiftec_var(secp256k1_ge *p, const secp256k1_fe *u, const secp256k1_fe *t) {
    secp256k1_fe x;
    int ret;
    bk_ellswift_xswiftec_var(&x, u, t);
    ret = secp256k1_ge_set_xo_var(p, &x, secp256k1_fe_is_odd(t));
#ifdef VERIFY
    VERIFY_CHECK(ret);
#else
    (void)ret;
#endif
}

/** Try to complete an ElligatorSwift encoding (u, t) for X coordinate x, given
 *  u != 0 and branch index c in [0, 7].
 *
 *  With c3 = (-c0 + 1)/2 = -beta and c4 = (c0 + 1)/2 = beta + 1:
 *    c3*u + v = v - beta*u
 *    c4*u + v = beta*u + u + v.
 */
static int bk_ellswift_xswiftec_inv_var(secp256k1_fe *t, const secp256k1_fe *x_in, const secp256k1_fe *u_in, int c) {
    secp256k1_fe x = *x_in, u = *u_in, g, v, s, m, r, q;
    int ret;

    secp256k1_fe_normalize_weak(&x);
    secp256k1_fe_normalize_weak(&u);

    VERIFY_CHECK(c >= 0 && c < 8);
    VERIFY_CHECK(secp256k1_ge_x_on_curve_var(&x));

    if (!(c & 2)) {
        /* c in {0, 1, 4, 5}: inverse under x1 (c=0,4) or x2 (c=1,5). */
        m = x;
        secp256k1_fe_add(&m, &u);                   /* m = u + x (mag 2) */
        secp256k1_fe_negate(&m, &m, 2);             /* m = -u - x (mag 3) */
        if (secp256k1_ge_x_on_curve_var(&m)) {
            return 0;
        }

        secp256k1_fe_sqr(&s, &m);                   /* s = (u+x)^2 (mag 1) */
        secp256k1_fe_negate(&s, &s, 1);             /* s = -(u+x)^2 (mag 2) */
        secp256k1_fe_mul(&m, &u, &x);               /* m = u*x (mag 1) */
        secp256k1_fe_add(&s, &m);                   /* s = -(u^2 + u*x + x^2) (mag 3) */
        VERIFY_CHECK(!secp256k1_fe_normalizes_to_zero_var(&s));

        secp256k1_fe_sqr(&g, &u);                   /* g = u^2 (mag 1) */
        secp256k1_fe_mul(&g, &g, &u);               /* g = u^3 (mag 1) */
        secp256k1_fe_add_int(&g, SECP256K1_B);      /* g = u^3 + B (mag 2) */
        secp256k1_fe_mul(&m, &s, &g);               /* m = -(u^3 + B)*(u^2 + u*x + x^2) */
        if (!secp256k1_fe_is_square_var(&m)) {
            return 0;
        }

        secp256k1_fe_inv_var(&s, &s);
        secp256k1_fe_mul(&s, &s, &g);               /* s = -(u^3 + B)/(u^2 + u*x + x^2) */
        v = x;
    } else {
        /* c in {2, 3, 6, 7}: inverse under x3. */
        secp256k1_fe_negate(&m, &u, 1);             /* m = -u (mag 2) */
        s = m;
        secp256k1_fe_add(&s, &x);                   /* s = x - u (mag 3) */
        if (!secp256k1_fe_is_square_var(&s)) {
            return 0;
        }

        /* r = sqrt(-s*(4*(u^3 + B) + 3*u^2*s)) */
        secp256k1_fe_sqr(&g, &u);                   /* g = u^2 (mag 1) */
        secp256k1_fe_mul(&q, &s, &g);               /* q = s*u^2 (mag 1) */
        secp256k1_fe_mul_int(&q, 3);                /* q = 3*s*u^2 (mag 3) */
        secp256k1_fe_mul(&g, &g, &u);               /* g = u^3 (mag 1) */
        secp256k1_fe_add_int(&g, SECP256K1_B);      /* g = u^3 + B (mag 2) */
        secp256k1_fe_normalize_weak(&g);            /* g (mag 1) */
        secp256k1_fe_mul_int(&g, 4);                /* g = 4*(u^3 + B) (mag 4) */
        secp256k1_fe_add(&q, &g);                   /* q = 4*(u^3 + B) + 3*s*u^2 (mag 7) */
        secp256k1_fe_mul(&q, &q, &s);               /* q = s*(...) (mag 1) */
        secp256k1_fe_negate(&q, &q, 1);             /* q = -s*(...) (mag 2) */
        if (!secp256k1_fe_is_square_var(&q)) {
            return 0;
        }
        ret = secp256k1_fe_sqrt(&r, &q);
#ifdef VERIFY
        VERIFY_CHECK(ret);
#else
        (void)ret;
#endif
        if (EXPECT((c & 1) && secp256k1_fe_normalizes_to_zero_var(&r), 0)) {
            return 0;
        }
        if (EXPECT(secp256k1_fe_normalizes_to_zero_var(&s), 0)) {
            return 0;
        }

        secp256k1_fe_inv_var(&v, &s);
        secp256k1_fe_mul(&v, &v, &r);               /* v = r/s (mag 1) */
        secp256k1_fe_add(&v, &m);                   /* v = r/s - u (mag 3) */
        secp256k1_fe_half(&v);                      /* v = (r/s - u)/2 (mag 2) */
    }

    ret = secp256k1_fe_sqrt(&m, &s);                /* m = w = sqrt(s) (mag 1) */
#ifdef VERIFY
    VERIFY_CHECK(ret);
#else
    (void)ret;
#endif

    if ((c & 5) == 0 || (c & 5) == 5) {
        secp256k1_fe_negate(&m, &m, 1);             /* m = -w (mag 2) */
    }
    secp256k1_fe_mul(&g, &u, &secp256k1_const_beta);/* g = beta*u (mag 1) */
    if (c & 1) {
        secp256k1_fe_add(&g, &u);                   /* g = (beta + 1)*u (mag 2) */
        secp256k1_fe_add(&g, &v);                   /* g = c4*u + v (mag <= 4) */
    } else {
        secp256k1_fe_negate(&g, &g, 1);             /* g = -beta*u (mag 2) */
        secp256k1_fe_add(&g, &v);                   /* g = c3*u + v (mag <= 4) */
    }
    secp256k1_fe_mul(t, &m, &g);
    return 1;
}

/** Use SHA256 as a PRNG, returning SHA256(hasher || le32(cnt)).
 *  Requires hasher->bytes % 64 == 0 so writing 4 bytes plus 52 bytes of
 *  padding and an 8-byte bit-length (64 bytes total, exactly one block)
 *  triggers one SHA-256 compression and overwrites hasher->buf completely
 *  before reading. */
static void bk_ellswift_prng_block(const secp256k1_hash_ctx *hash_ctx, unsigned char *out32, const secp256k1_sha256 *hasher, uint32_t cnt) {
    secp256k1_sha256 hash = *hasher;
    unsigned char buf4[4];
#ifdef VERIFY
    uint64_t blocks = hash.bytes >> 6;
    VERIFY_CHECK((hash.bytes & 63) == 0);
#endif
    buf4[0] = (unsigned char)cnt;
    buf4[1] = (unsigned char)(cnt >> 8);
    buf4[2] = (unsigned char)(cnt >> 16);
    buf4[3] = (unsigned char)(cnt >> 24);
    secp256k1_sha256_write(hash_ctx, &hash, buf4, 4);
    secp256k1_sha256_finalize(hash_ctx, &hash, out32);

#ifdef VERIFY
    VERIFY_CHECK((hash.bytes >> 6) == (blocks + 1));
#endif
    secp256k1_sha256_clear(&hash);
}

/** Add the field prime p to a big-endian BK_L-byte representation of t < p,
 *  yielding t + p in [p, 2*p - 1] < 2^(8*BK_L) without changing (t mod p). */
static void bk_ellswift_add_p_bytes(unsigned char *t_bytes) {
    unsigned int carry = 0;
    size_t i = BK_L;
    while (i > 0) {
        unsigned int sum;
        i--;
        sum = (unsigned int)t_bytes[i] + (unsigned int)bk_ellswift_p_bytes[i] + carry;
        t_bytes[i] = (unsigned char)sum;
        carry = sum >> 8;
    }
    VERIFY_CHECK(carry == 0);
}

/** Find an ElligatorSwift encoding (u_bytes, t) for X coordinate x.
 *  Writes BK_L uniform bytes to u_bytes, sets *t, and sets *lift_t to a
 *  uniform bit in {0, 1} indicating whether to add p when serializing t. */
static void bk_ellswift_xelligatorswift_var(const BK_CONTEXT *ctx, unsigned char *u_bytes, secp256k1_fe *t, int *lift_t, const secp256k1_fe *x, const secp256k1_sha256 *hasher) {
    const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(ctx);
    unsigned char branch_hash[32];
    unsigned char tmp[32];
    int branches_left = 0;
    uint32_t cnt = 0;

    STATIC_ASSERT(BK_L > 32 && BK_L <= 64);

    while (1) {
        int nibble, branch;
        secp256k1_fe u;
        if (branches_left == 0) {
            bk_ellswift_prng_block(hash_ctx, branch_hash, hasher, cnt++);
            branches_left = 64;
        }
        --branches_left;
        nibble = (branch_hash[branches_left >> 1] >> ((branches_left & 1) << 2)) & 0xf;
        branch = nibble & 7;
        *lift_t = (nibble >> 3) & 1;

        /* Generate BK_L uniform bytes for u_bytes across two PRNG blocks. */
        bk_ellswift_prng_block(hash_ctx, u_bytes, hasher, cnt++);
        bk_ellswift_prng_block(hash_ctx, tmp, hasher, cnt++);
        memcpy(u_bytes + 32, tmp, BK_L - 32);

        secp256k1_fe_set_bytes_mod(&u, u_bytes);
        /* Reject u == 0 (u_bytes in {0, p, 2p}, probability < 2^-381). */
        if (EXPECT(secp256k1_fe_normalizes_to_zero_var(&u), 0)) {
            continue;
        }
        if (EXPECT(bk_ellswift_xswiftec_inv_var(t, x, &u, branch), 0)) {
            secp256k1_fe_clear(&u);
            break;
        }
    }
    secp256k1_memclear_explicit(branch_hash, sizeof(branch_hash));
    secp256k1_memclear_explicit(tmp, sizeof(tmp));
}

/** Find a 2*BK_L-byte ElligatorSwift encoding of point P with uniform top bits. */
static void bk_ellswift_elligatorswift_var(const BK_CONTEXT *ctx, unsigned char *ell, const secp256k1_ge *p, const secp256k1_sha256 *hasher) {
    secp256k1_fe t;
    int lift_t = 0;

    bk_ellswift_xelligatorswift_var(ctx, ell, &t, &lift_t, &p->x, hasher);
    secp256k1_fe_normalize_var(&t);
    if (secp256k1_fe_is_odd(&t) != secp256k1_fe_is_odd(&p->y)) {
        secp256k1_fe_negate(&t, &t, 1);
        secp256k1_fe_normalize_var(&t);
    }
    secp256k1_fe_get_bytes(ell + BK_L, &t);
    secp256k1_fe_clear(&t);
    if (lift_t) {
        bk_ellswift_add_p_bytes(ell + BK_L);
    }
}

int BK_FN(ellswift_encode)(const BK_CONTEXT *ctx, unsigned char *ell, const BK_PUBKEY *pubkey, const unsigned char *rnd32) {
    secp256k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ell != NULL);
    ARG_CHECK(pubkey != NULL);
    ARG_CHECK(rnd32 != NULL);

    if (secp256k1_pubkey_load(ctx, &p, pubkey)) {
        const secp256k1_hash_ctx *hash_ctx = secp256k1_get_hash_context(ctx);
        unsigned char pad[128];
        secp256k1_sha256 hash;

        /* Align hasher to 64-byte boundary: 64 (tagged) + 128 = 192 bytes. */
        memset(pad, 0, sizeof(pad));
        secp256k1_eckey_pubkey_serialize_compressed(&p, pad);
        memcpy(pad + BK_L, rnd32, 32);
        secp256k1_sha256_initialize_tagged(hash_ctx, &hash, bk_ellswift_encode_tag, sizeof(bk_ellswift_encode_tag) - 1);
        secp256k1_sha256_write(hash_ctx, &hash, pad, sizeof(pad));

        bk_ellswift_elligatorswift_var(ctx, ell, &p, &hash);
        secp256k1_sha256_clear(&hash);
        secp256k1_memclear_explicit(pad, sizeof(pad));
        return 1;
    }
    memset(ell, 0, 2 * BK_L);
    return 0;
}

int BK_FN(ellswift_create)(const BK_CONTEXT *ctx, unsigned char *ell, const unsigned char *seckey, const unsigned char *auxrnd32) {
    const secp256k1_hash_ctx *hash_ctx;
    secp256k1_ge p;
    secp256k1_sha256 hash;
    secp256k1_scalar seckey_scalar;
    unsigned char block[64];
    int ret;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(ell != NULL);
    memset(ell, 0, 2 * BK_L);
    ARG_CHECK(secp256k1_ecmult_gen_context_is_built(&ctx->ecmult_gen_ctx));
    ARG_CHECK(seckey != NULL);

    hash_ctx = secp256k1_get_hash_context(ctx);

    /* Compute affine public key in constant time, then declassify P (not CT in pubkey). */
    ret = secp256k1_ec_pubkey_create_helper(&ctx->ecmult_gen_ctx, &seckey_scalar, &p, seckey);
    secp256k1_declassify(ctx, &p, sizeof(p));
    secp256k1_fe_normalize_var(&p.x);
    secp256k1_fe_normalize_var(&p.y);

    /* Hash seckey (zero-padded to 64 bytes when BK_L < 64) and optional
     * auxrnd32 (zero-padded to 64 bytes) so both are fully compressed into
     * hash.s on a 64-byte block boundary before declassifying hash.s. */
    secp256k1_sha256_initialize_tagged(hash_ctx, &hash, bk_ellswift_create_tag, sizeof(bk_ellswift_create_tag) - 1);
    memset(block, 0, sizeof(block));
    memcpy(block, seckey, BK_L);
    secp256k1_sha256_write(hash_ctx, &hash, block, sizeof(block));
    if (auxrnd32 != NULL) {
        memset(block, 0, sizeof(block));
        memcpy(block, auxrnd32, 32);
        secp256k1_sha256_write(hash_ctx, &hash, block, sizeof(block));
    }
    secp256k1_memclear_explicit(block, sizeof(block));
    /* Declassify only the compressed SHA-256 state; hash.buf is never read
     * because hash.bytes is an exact multiple of 64. */
    secp256k1_declassify(ctx, &hash.s, sizeof(hash.s));

    bk_ellswift_elligatorswift_var(ctx, ell, &p, &hash);

    secp256k1_memczero(ell, 2 * BK_L, !ret);
    secp256k1_scalar_clear(&seckey_scalar);
    secp256k1_ge_clear(&p);
    secp256k1_sha256_clear(&hash);

    return ret;
}

int BK_FN(ellswift_decode)(const BK_CONTEXT *ctx, BK_PUBKEY *pubkey, const unsigned char *ell) {
    secp256k1_fe u, t;
    secp256k1_ge p;
    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(pubkey != NULL);
    memset(pubkey, 0, sizeof(*pubkey));
    ARG_CHECK(ell != NULL);

    secp256k1_fe_set_bytes_mod(&u, ell);
    secp256k1_fe_set_bytes_mod(&t, ell + BK_L);
    secp256k1_fe_normalize_var(&t);
    bk_ellswift_swiftec_var(&p, &u, &t);
    secp256k1_pubkey_save(pubkey, &p);
    return 1;
}

static int bk_ellswift_xdh_hash_function_prefix_impl(const secp256k1_hash_ctx *hash_ctx, unsigned char *output, const unsigned char *x, const unsigned char *ell_a, const unsigned char *ell_b, void *data) {
    secp256k1_sha256 sha;

    if (data == NULL) {
        return 0;
    }
    secp256k1_sha256_initialize(&sha);
    secp256k1_sha256_write(hash_ctx, &sha, (const unsigned char *)data, 64);
    secp256k1_sha256_write(hash_ctx, &sha, ell_a, 2 * BK_L);
    secp256k1_sha256_write(hash_ctx, &sha, ell_b, 2 * BK_L);
    secp256k1_sha256_write(hash_ctx, &sha, x, BK_L);
    secp256k1_sha256_finalize(hash_ctx, &sha, output);
    secp256k1_sha256_clear(&sha);

    return 1;
}

static int bk_ellswift_xdh_hash_function_prefix(unsigned char *output, const unsigned char *x, const unsigned char *ell_a, const unsigned char *ell_b, void *data) {
    return bk_ellswift_xdh_hash_function_prefix_impl(secp256k1_get_hash_context(BK_FN(context_static)), output, x, ell_a, ell_b, data);
}

static int bk_ellswift_xdh_hash_function_bip324_impl(const secp256k1_hash_ctx *hash_ctx, unsigned char *output, const unsigned char *x, const unsigned char *ell_a, const unsigned char *ell_b, void *data) {
    secp256k1_sha256 sha;

    (void)data;

    secp256k1_sha256_initialize_tagged(hash_ctx, &sha, bk_ellswift_bip324_tag, sizeof(bk_ellswift_bip324_tag) - 1);
    secp256k1_sha256_write(hash_ctx, &sha, ell_a, 2 * BK_L);
    secp256k1_sha256_write(hash_ctx, &sha, ell_b, 2 * BK_L);
    secp256k1_sha256_write(hash_ctx, &sha, x, BK_L);
    secp256k1_sha256_finalize(hash_ctx, &sha, output);
    secp256k1_sha256_clear(&sha);

    return 1;
}

static int bk_ellswift_xdh_hash_function_bip324(unsigned char *output, const unsigned char *x, const unsigned char *ell_a, const unsigned char *ell_b, void *data) {
    return bk_ellswift_xdh_hash_function_bip324_impl(secp256k1_get_hash_context(BK_FN(context_static)), output, x, ell_a, ell_b, data);
}

const BK_ELLSWIFT_XDH_HASH_FUNCTION BK_FN(ellswift_xdh_hash_function_prefix) = bk_ellswift_xdh_hash_function_prefix;
const BK_ELLSWIFT_XDH_HASH_FUNCTION BK_FN(ellswift_xdh_hash_function_bip324) = bk_ellswift_xdh_hash_function_bip324;

int BK_FN(ellswift_xdh)(const BK_CONTEXT *ctx, unsigned char *output, const unsigned char *ell_a, const unsigned char *ell_b, const unsigned char *seckey, int party, BK_ELLSWIFT_XDH_HASH_FUNCTION hashfp, void *data) {
    int ret = 0;
    int valid;
    secp256k1_scalar s;
    secp256k1_fe xn, xd, px, u, t;
    unsigned char sx[BK_L];
    const unsigned char *theirs;

    VERIFY_CHECK(ctx != NULL);
    ARG_CHECK(output != NULL);
    ARG_CHECK(ell_a != NULL);
    ARG_CHECK(ell_b != NULL);
    ARG_CHECK(seckey != NULL);
    ARG_CHECK(hashfp != NULL);

    /* Load remote public key as fraction xn/xd. */
    theirs = party ? ell_a : ell_b;
    secp256k1_fe_set_bytes_mod(&u, theirs);
    secp256k1_fe_set_bytes_mod(&t, theirs + BK_L);
    bk_ellswift_xswiftec_frac_var(&xn, &xd, &u, &t);

    /* Load private key (using one if invalid). */
    valid = secp256k1_scalar_set_bytes_seckey(&s, seckey);
    secp256k1_scalar_cmov(&s, &secp256k1_scalar_one, !valid);

    /* Compute shared X coordinate in constant time. */
    secp256k1_ecmult_const_xonly(&px, &xn, &xd, &s, 1);
    secp256k1_fe_normalize(&px);
    secp256k1_fe_get_bytes(sx, &px);

    /* Invoke hasher (ctx-aware by default). */
    if (hashfp == BK_FN(ellswift_xdh_hash_function_bip324)) {
        ret = bk_ellswift_xdh_hash_function_bip324_impl(secp256k1_get_hash_context(ctx), output, sx, ell_a, ell_b, data);
    } else if (hashfp == BK_FN(ellswift_xdh_hash_function_prefix)) {
        ret = bk_ellswift_xdh_hash_function_prefix_impl(secp256k1_get_hash_context(ctx), output, sx, ell_a, ell_b, data);
    } else {
        ret = hashfp(output, sx, ell_a, ell_b, data);
    }

    secp256k1_memclear_explicit(sx, sizeof(sx));
    secp256k1_fe_clear(&px);
    secp256k1_scalar_clear(&s);

    return (!!ret) & valid;
}

#endif /* BK_MODULE_ELLSWIFT_MAIN_H */
