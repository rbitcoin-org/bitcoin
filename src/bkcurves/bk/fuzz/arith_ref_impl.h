/* Shared implementation for differential int128 vs int64 field and scalar
 * arithmetic fuzzing. Compiled twice into separate translation units:
 *   - arith_ref_int128.c (-DUSE_FORCE_WIDEMUL_INT128)
 *   - arith_ref_int64.c  (-DUSE_FORCE_WIDEMUL_INT64)
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "bk_curve.h"
#include "util.h"
#include "int128_impl.h"
#include "field_impl.h"
#include "scalar_impl.h"

#define BK_ARITH_DIFF_OUT_LEN (8 * BK_FE_BYTES + 8)

void BK_ARITH_REF_FN(const uint8_t *data, size_t size, uint8_t out[BK_ARITH_DIFF_OUT_LEN]) {
    unsigned char buf_a[BK_FE_BYTES], buf_b[BK_FE_BYTES];
    secp256k1_fe fa, fb, fc, ft;
    secp256k1_fe_storage st;
    secp256k1_scalar sa, sb, sc, sr1, sr2;
    int lim_a, lim_b, ov_a, ov_b, sq_a, sqrt_ok, is_hi;
    size_t i, pos;

    memset(buf_a, 0, sizeof(buf_a));
    memset(buf_b, 0, sizeof(buf_b));
    if (size > 0) {
        size_t n1 = size < BK_FE_BYTES ? size : BK_FE_BYTES;
        memcpy(buf_a, data, n1);
    }
    if (size > BK_FE_BYTES) {
        size_t rem = size - BK_FE_BYTES;
        size_t n2 = rem < BK_FE_BYTES ? rem : BK_FE_BYTES;
        memcpy(buf_b, data + BK_FE_BYTES, n2);
    }

    lim_a = secp256k1_fe_set_bytes_limit(&fa, buf_a);
    if (!lim_a) {
        secp256k1_fe_set_bytes_mod(&fa, buf_a);
    }
    lim_b = secp256k1_fe_set_bytes_limit(&fb, buf_b);
    if (!lim_b) {
        secp256k1_fe_set_bytes_mod(&fb, buf_b);
    }
    fc = fa;

    secp256k1_scalar_set_bytes(&sa, buf_a, &ov_a);
    secp256k1_scalar_set_bytes(&sb, buf_b, &ov_b);
    sc = sa;

    /* Run bytecode operations driven by any trailing fuzz bytes. */
    pos = (size > 2 * BK_FE_BYTES) ? (2 * BK_FE_BYTES) : size;
    for (i = pos; i < size && i < pos + 64; i++) {
        uint8_t op = data[i];
        switch (op & 15U) {
        case 0:
            secp256k1_fe_mul(&fc, &fa, &fb);
            fa = fc;
            break;
        case 1:
            secp256k1_fe_sqr(&fc, &fa);
            fa = fc;
            break;
        case 2:
            secp256k1_fe_normalize_weak(&fa);
            secp256k1_fe_normalize_weak(&fb);
            bk_fe_mul_low(&fc, &fa, &fb);
            fa = fc;
            break;
        case 3:
            secp256k1_fe_normalize_weak(&fa);
            bk_fe_sqr_low(&fc, &fa);
            fa = fc;
            break;
        case 4:
            secp256k1_fe_add(&fa, &fb);
            secp256k1_fe_normalize_weak(&fa);
            break;
        case 5:
            secp256k1_fe_normalize_weak(&fb);
            secp256k1_fe_negate(&ft, &fb, 1);
            secp256k1_fe_add(&fa, &ft);
            secp256k1_fe_normalize_weak(&fa);
            break;
        case 6:
            secp256k1_fe_normalize_weak(&fa);
            secp256k1_fe_normalize_weak(&fb);
            secp256k1_fe_sub(&fc, &fa, &fb, 1);
            secp256k1_fe_normalize_weak(&fc);
            fa = fc;
            break;
        case 7:
            secp256k1_fe_normalize_weak(&fa);
            secp256k1_fe_normalize_weak(&fb);
            secp256k1_fe_sub2(&fc, &fa, &fb, 1);
            secp256k1_fe_normalize_weak(&fc);
            fa = fc;
            break;
        case 8:
            secp256k1_fe_normalize_weak(&fa);
            secp256k1_fe_half(&fa);
            secp256k1_fe_normalize_weak(&fa);
            break;
        case 9:
            secp256k1_fe_normalize_weak(&fa);
            secp256k1_fe_mul_3_half(&fa);
            secp256k1_fe_normalize_weak(&fa);
            break;
        case 10:
            secp256k1_fe_normalize(&fa);
            secp256k1_fe_to_storage(&st, &fa);
            secp256k1_fe_from_storage(&fa, &st);
            break;
        case 11:
            secp256k1_scalar_mul(&sc, &sa, &sb);
            sa = sc;
            break;
        case 12:
            secp256k1_scalar_add(&sc, &sa, &sb);
            sa = sc;
            break;
        case 13:
            secp256k1_scalar_negate(&sc, &sa);
            secp256k1_scalar_half(&sa, &sc);
            break;
        case 14:
            ft = fa; fa = fb; fb = ft;
            break;
        default:
            secp256k1_fe_add_int(&fa, (int)((op >> 4) + 1));
            secp256k1_fe_normalize_weak(&fa);
            break;
        }
    }

    /* Final expensive ops: inv, inv_var, is_square_var, sqrt, scalar inv & GLV split. */
    secp256k1_fe_inv(&fc, &fa);
    secp256k1_fe_inv_var(&ft, &fb);
    sq_a = secp256k1_fe_is_square_var(&fa);
    secp256k1_fe_normalize_weak(&fa);
    sqrt_ok = secp256k1_fe_sqrt(&fb, &fa);

    secp256k1_scalar_inverse(&sc, &sa);
    secp256k1_scalar_inverse_var(&sb, &sb);
    secp256k1_scalar_split_lambda(&sr1, &sr2, &sa);
    is_hi = secp256k1_scalar_is_high(&sa);

    /* Serialize canonical outputs. */
    secp256k1_fe_normalize(&fa);
    secp256k1_fe_normalize(&fb);
    secp256k1_fe_normalize(&fc);
    secp256k1_fe_normalize(&ft);

    secp256k1_fe_get_bytes(out + 0 * BK_FE_BYTES, &fa);
    secp256k1_fe_get_bytes(out + 1 * BK_FE_BYTES, &fb);
    secp256k1_fe_get_bytes(out + 2 * BK_FE_BYTES, &fc);
    secp256k1_fe_get_bytes(out + 3 * BK_FE_BYTES, &ft);
    secp256k1_scalar_get_bytes(out + 4 * BK_FE_BYTES, &sc);
    secp256k1_scalar_get_bytes(out + 5 * BK_FE_BYTES, &sb);
    secp256k1_scalar_get_bytes(out + 6 * BK_FE_BYTES, &sr1);
    secp256k1_scalar_get_bytes(out + 7 * BK_FE_BYTES, &sr2);

    out[8 * BK_FE_BYTES + 0] = (uint8_t)lim_a;
    out[8 * BK_FE_BYTES + 1] = (uint8_t)lim_b;
    out[8 * BK_FE_BYTES + 2] = (uint8_t)ov_a;
    out[8 * BK_FE_BYTES + 3] = (uint8_t)ov_b;
    out[8 * BK_FE_BYTES + 4] = (uint8_t)sq_a;
    out[8 * BK_FE_BYTES + 5] = (uint8_t)sqrt_ok;
    out[8 * BK_FE_BYTES + 6] = (uint8_t)is_hi;
    out[8 * BK_FE_BYTES + 7] = (uint8_t)secp256k1_fe_is_odd(&fa);
}
