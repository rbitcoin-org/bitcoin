/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Field micro-benchmark for one implementation. Compiled once per variant:
 *   -DBENCH_UPSTREAM          upstream libsecp256k1 field_5x52 (../../src)
 *   -DBK_CURVE=256|383|511    the generic bk field at that curve's layout
 * and exports bench_fe_<BENCH_TAG>(). */

#include "bench_timer.h"
#ifdef BENCH_UPSTREAM
#include "../../src/int128_impl.h"
#include "../../src/field_impl.h"
#define FE_BYTES 32
#define FE_SET(r, b) secp256k1_fe_set_b32_limit(r, b)
#else
#include "bk_curve.h"
#include "field_impl.h"
#define FE_BYTES BK_FE_BYTES
#define FE_SET(r, b) secp256k1_fe_set_bytes_limit(r, b)
#endif

#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)

void CAT(bench_fe_, BENCH_TAG)(struct fe_bench_result *out, int iters) {
    unsigned char b1[FE_BYTES], b2[FE_BYTES];
    secp256k1_fe x, y, t;
    int i, rep;
    int64_t t0;
    double best;
    for (i = 0; i < FE_BYTES; i++) {
        b1[i] = (unsigned char)(0x3c + 7 * i);
        b2[i] = (unsigned char)(0x51 + 13 * i);
    }
    b1[0] = b2[0] = 0x1f;
    FE_SET(&x, b1);
    FE_SET(&y, b2);

    best = 1e30;
    for (rep = 0; rep < 5; rep++) {
        t0 = bench_now_ns();
        for (i = 0; i < iters; i++) secp256k1_fe_mul(&x, &x, &y);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    out->mul_ns = best;

    best = 1e30;
    for (rep = 0; rep < 5; rep++) {
        t0 = bench_now_ns();
        for (i = 0; i < iters; i++) secp256k1_fe_sqr(&x, &x);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    out->sqr_ns = best;

#if !defined(BENCH_UPSTREAM) && defined(BK_FE_HAS_MUL_LOW)
    out->has_mul_low = 1;
    best = 1e30;
    for (rep = 0; rep < 5; rep++) {
        t0 = bench_now_ns();
        for (i = 0; i < iters; i++) bk_fe_mul_low(&x, &x, &y);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    out->mul_low_ns = best;
#else
    out->has_mul_low = 0;
    out->mul_low_ns = 0.0;
#endif

#if !defined(BENCH_UPSTREAM) && defined(BK_FE_HAS_SQR_LOW)
    out->has_sqr_low = 1;
    best = 1e30;
    for (rep = 0; rep < 5; rep++) {
        t0 = bench_now_ns();
        for (i = 0; i < iters; i++) bk_fe_sqr_low(&x, &x);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    out->sqr_low_ns = best;
#else
    out->has_sqr_low = 0;
    out->sqr_low_ns = 0.0;
#endif

    best = 1e30;
    for (rep = 0; rep < 5; rep++) {
        t0 = bench_now_ns();
        for (i = 0; i < iters / 50; i++) {
            secp256k1_fe_inv_var(&t, &x);
            secp256k1_fe_add(&x, &t);
            secp256k1_fe_normalize_weak(&x);
        }
        best = bench_min(best, (double)(bench_now_ns() - t0) / (iters / 50));
    }
    out->inv_var_ns = best;

    best = 1e30;
    for (rep = 0; rep < 5; rep++) {
        t0 = bench_now_ns();
        for (i = 0; i < iters / 200; i++) {
            secp256k1_fe_sqrt(&t, &x);
            secp256k1_fe_add(&x, &t);
            secp256k1_fe_normalize_weak(&x);
        }
        best = bench_min(best, (double)(bench_now_ns() - t0) / (iters / 200));
    }
    out->sqrt_ns = best;
    /* Keep the result live. */
    secp256k1_fe_normalize(&x);
    out->sink = (int)(x.n[0] & 1);
}
