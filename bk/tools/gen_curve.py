#!/usr/bin/env python3
"""Generate bk/src/curves/<name>.h: every derived constant for one curve.

Each value is computed from the parameters in reference.py (vendored from
rbitcoin-org/bips) and checked here before it is written. Run from anywhere:

    python3 bk/tools/gen_curve.py

The output is deterministic; CI can regenerate and diff it.
"""

from fractions import Fraction
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as ref  # noqa: E402

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "curves")

# Field layouts: radix R bits per limb, N limbs. Chosen so the fold constant
# 2^(R*N) mod p stays small (see check_field_layout for the bounds).
LAYOUTS = {
    "bk383": dict(N=7, R=55),
    "bk511": dict(N=9, R=57),
    # secp256k1 at upstream's 5x52 layout, only to calibrate the generic field
    # code against upstream's hand-written field_5x52.
    "secp256k1": dict(N=5, R=52),
}

# 32-bit fallback field layouts (SECP256K1_WIDEMUL_INT64): 26-bit limbs so
# 2 * MAX_MAG * (2^26 - 1) < 2^32 and products use only 32x32->64 multiplies.
LAYOUTS32 = {
    "bk383": dict(N=15, R=26),
    "bk511": dict(N=20, R=26),
    "secp256k1": dict(N=10, R=26),
}

# The GLV basis from curves-spec.md (libsecp256k1 convention).
GLV = {
    "bk383": dict(
        a1=0x9C896272AF60CE6C299DCEF0EE1EE5C83406C84724E98ED5,
        b1=-0x29B0DBE280AF3546D7118618F95D03F77AA25E1F9D38DB55,
        a2=0x29B0DBE280AF3546D7118618F95D03F77AA25E1F9D38DB55,
        b2=0xC63A3E55301003B300AF5509E77BE9BFAEA92666C2226A2A,
        g1=0x18C747CAA60200766015EAA13CEF7D37F5D524CCD8444D4584AD01439CA6630386889AD30051CE33227931F1AB1B164EF,
        g2=0x5361B7C5015E6A8DAE230C31F2BA07EEF544BC3F3A71B6AAE719AFD72718E70EF2E6B1C9DD5B65CCC5B39635B44DAAA8,
        shift=576,
    ),
    "bk511": dict(
        a1=0xA9E8D3264DE46B39052328925199183C173480FD9079C923B5F34D1102897DC9,
        b1=-0x147A636709E0427E37DDE16B4D0618896B3C4193394FD6D7E6EE08CB623D1398,
        a2=0x147A636709E0427E37DDE16B4D0618896B3C4193394FD6D7E6EE08CB623D1398,
        b2=0xBE63368D57C4ADB73D0109FD9E9F30C58270C290C9C99FFB9CE155DC64C69161,
        g1=0x17CC66D1AAF895B6E7A0213FB3D3E618B04E1852193933FF739C2ABB8C98D22C3BC8781F3E04E79D78460B990BA2B62DF2ACAA219BE6CB9B8A0BD6A51FC4A9A49,
        g2=0x28F4C6CE13C084FC6FBBC2D69A0C3112D6788326729FADAFCDDC1196C47A27302FD045883381CF2E84084F25667B544479771CB9B17AC802C172D10DAFE1AF4C,
        shift=768,
    ),
}

MAX_MAG = 32   # largest magnitude any field element may have
MUL_MAG = 8    # largest magnitude of a fe_mul / fe_sqr input


def words(v, count, bits=64):
    assert 0 <= v < 1 << (bits * count), (v, count, bits)
    return [(v >> (bits * i)) & ((1 << bits) - 1) for i in range(count)]


def c_array(ws, fmt="0x%016xULL"):
    return "{" + ", ".join(fmt % w for w in ws) + "}"


def fe_limbs(lay, v):
    N, R = lay["N"], lay["R"]
    return words(v, N, R)


def check_field_layout(name, p, lay):
    """Asserts the limb bounds the generic field code relies on."""
    N, R = lay["N"], lay["R"]
    K = p.bit_length()
    c = 2**K - p
    TOP = K - R * (N - 1)
    assert 0 < TOP <= R, (name, TOP)
    fold = (2 ** (R * N)) % p
    assert fold == c << (R * N - K)
    # negate: 2*(m+1)*(2^R - c) >= 2*m*(2^R - 1) for limb 0, all m <= MAX_MAG.
    assert c * (MAX_MAG + 1) < 2**R
    # Every limb of a magnitude-MAX_MAG element fits in 64 bits.
    assert 2 * MAX_MAG * (2**R - 1) < 2**64
    # fe_mul / fe_sqr bounds are checked by the model in emit_mulsqr.
    return K, c, TOP, fold


class Bound:
    """Upper bound of a non-negative accumulator, for the field_mul model."""

    def __init__(self, v=0):
        self.v = v

    def add(self, x):
        self.v += x
        assert self.v < 2**128, "accumulator overflow"

    def shr(self, k):
        self.v >>= k

    def low(self, bits):
        return min(self.v, 2**bits - 1)


def emit_mulsqr(lay, K, c, fold, sqr):
    """Straight-line C for fe_mul / fe_sqr, following upstream's 5x52 schedule
    generalized to N limbs (see field_nxr_impl.h), and an upper-bound model of
    every accumulator for inputs of magnitude MUL_MAG."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    assert 0 < SHIFT and R + SHIFT <= 64, "u = (lo << SHIFT) | tx must fit 64 bits"
    assert fold == c << SHIFT and (fold << (64 - R)) < 2**64
    M = 2**R - 1
    lim = [2 * MUL_MAG * (2**R - 1)] * (N - 1) + [2 * MUL_MAG * (2**TOP - 1)]
    out = []
    w = out.append

    def terms(k):
        res = []
        lo = max(0, k - N + 1)
        hi = min(k, N - 1)
        if not sqr:
            for i in range(lo, hi + 1):
                res.append(("a%d" % i, "b->n[%d]" % (k - i), lim[i] * lim[k - i]))
        else:
            for i in range(lo, hi + 1):
                j = k - i
                if i < j:
                    res.append(("(a%d * 2)" % i, "a%d" % j, 2 * lim[i] * lim[j]))
                elif i == j:
                    res.append(("a%d" % i, "a%d" % i, lim[i] * lim[i]))
        return res

    def col(acc, bnd, k):
        for x, y, b in terms(k):
            w("    secp256k1_u128_accum_mul(&%s, %s, %s);" % (acc, x, y))
            bnd.add(b)

    for i in range(N):
        w("    uint64_t a%d = a->n[%d];" % (i, i))
    w("    uint64_t tn2, tn1, tx, u;")
    w("    secp256k1_uint128 c, d;")
    d, cc = Bound(), Bound()
    w("    secp256k1_u128_from_u64(&d, 0);")
    col("d", d, N - 2)
    w("    secp256k1_u128_from_u64(&c, 0);")
    col("c", cc, 2 * N - 2)
    w("    secp256k1_u128_accum_mul(&d, secp256k1_u128_to_u64(&c), 0x%xULL);" % fold)
    d.add(cc.low(64) * fold)
    w("    secp256k1_u128_rshift(&c, 64);")
    cc.shr(64)
    w("    tn2 = secp256k1_u128_to_u64(&d) & 0x%xULL;" % M)
    w("    secp256k1_u128_rshift(&d, %d);" % R)
    d.shr(R)
    col("d", d, N - 1)
    w("    secp256k1_u128_accum_mul(&d, secp256k1_u128_to_u64(&c), 0x%xULL);" % (fold << (64 - R)))
    assert cc.v < 2**64
    d.add(cc.v * (fold << (64 - R)))
    w("    tn1 = secp256k1_u128_to_u64(&d) & 0x%xULL;" % M)
    w("    secp256k1_u128_rshift(&d, %d);" % R)
    d.shr(R)
    w("    tx = tn1 >> %d;" % TOP)
    w("    tn1 &= 0x%xULL;" % (2**TOP - 1))
    cc = Bound()
    w("    secp256k1_u128_from_u64(&c, 0);")
    for j in range(N - 2):
        col("c", cc, j)
        col("d", d, N + j)
        if j == 0:
            w("    u = secp256k1_u128_to_u64(&d) & 0x%xULL;" % M)
            w("    secp256k1_u128_rshift(&d, %d);" % R)
            w("    u = (u << %d) | tx;" % SHIFT)
            w("    secp256k1_u128_accum_mul(&c, u, 0x%xULL);" % c)
            cc.add(((M << SHIFT) | (2**SHIFT - 1)) * c)
            d.shr(R)
        elif j < N - 3:
            w("    secp256k1_u128_accum_mul(&c, secp256k1_u128_to_u64(&d) & 0x%xULL, 0x%xULL);" % (M, fold))
            cc.add(d.low(R) * fold)
            w("    secp256k1_u128_rshift(&d, %d);" % R)
            d.shr(R)
        else:
            w("    secp256k1_u128_accum_mul(&c, secp256k1_u128_to_u64(&d), 0x%xULL);" % fold)
            cc.add(d.low(64) * fold)
            w("    secp256k1_u128_rshift(&d, 64);")
            d.shr(64)
        w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (j, M))
        w("    secp256k1_u128_rshift(&c, %d);" % R)
        cc.shr(R)
    assert d.v < 2**64
    w("    secp256k1_u128_accum_mul(&c, secp256k1_u128_to_u64(&d), 0x%xULL);" % (fold << (64 - R)))
    cc.add(d.v * (fold << (64 - R)))
    w("    secp256k1_u128_accum_u64(&c, tn2);")
    cc.add(M)
    w("    r->n[%d] = secp256k1_u128_to_u64(&c) & 0x%xULL;" % (N - 2, M))
    w("    secp256k1_u128_rshift(&c, %d);" % R)
    cc.shr(R)
    w("    secp256k1_u128_accum_u64(&c, tn1);")
    cc.add(2**TOP - 1)
    assert cc.v < 2**64
    # Output magnitude 1: the top limb is at most 2 * (2^TOP - 1).
    assert cc.v <= 2 * (2**TOP - 1), "top limb exceeds magnitude 1"
    # Tight ops (bk_fe_add_x_t, bk_fe_double_x_t) require top excess <= TOPM // 3.
    topm = 2**TOP - 1
    assert cc.v <= topm + topm // 3, "top limb excess exceeds TOPM // 3"
    w("    r->n[%d] = secp256k1_u128_to_u64(&c);" % (N - 1))
    return "\n".join(out), cc.v - topm


def emit_mul_kara3_9(lay, K, c, fold, pipelined=False):
    """Streaming 3-way Karatsuba (9 = 3 + 3 + 3) for 9-limb fields (bk511).
    Uses 54 product multiplies + 10 fold multiplies = 64 multiplies (vs 90
    schoolbook), while streaming the cross terms so no p[17] array is needed.
    Every intermediate value is non-negative and bounded below 2^128 for
    magnitude-MUL_MAG inputs.
    pipelined=False keeps a single 128-bit accumulator (fewer spills on
    16-register ISAs like x86-64); pipelined=True interleaves c1/c2 to cut
    carry latency on 32-register ISAs like ARM64."""
    N, R = lay["N"], lay["R"]
    assert N == 9
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    # Check bounds for magnitude MUL_MAG inputs.
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    smax = 2 * lim[0]
    assert smax < 2**64, "sum of two limbs overflows u64"
    assert 3 * smax * smax < 2**128, "3x3 column overflows u128"
    # Worst column p[8] has 9 terms, plus h[8]*fold + carry.
    p8_max = sum(lim[i] * lim[8 - i] for i in range(9))
    h8_max = (lim[8] * lim[8] + (9 * lim[0] * lim[0]) // (2**R - 1)) >> R
    assert h8_max < 2**64, "h8 overflows u64"
    q8_max = p8_max + h8_max * fold + (p8_max >> R)
    assert q8_max < 2**128, "q8 overflows u128"
    c_top = q8_max >> R
    u1_max = c_top >> R
    assert ((M << SHIFT) | (2**SHIFT - 1)) * c + M < 2**128
    c0_carry = (((M << SHIFT) | (2**SHIFT - 1)) * c + M) >> R
    assert M + c0_carry + u1_max * fold < 2 * (2**R), "r[2] carry exceeds 1"
    # r[2] <= M + 1 <= 2*M (magnitude 1), r[8] <= TOPM (magnitude 1).
    assert M + 1 <= 2 * M

    o = []
    w = o.append
    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint128_t m0_0, m0_1, m0_2, m0_3, m0_4;")
    w("    uint128_t m1_0, m1_1, m1_2, m1_3, m1_4;")
    w("    uint128_t m2_0, m2_1, m2_2, m2_3, m2_4;")
    if pipelined:
        w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, c1, c2;")
    else:
        w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, c;")
        w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    w("    sa0 = an[0]; sa1 = an[1]; sa2 = an[2]; sb0 = bn[0]; sb1 = bn[1]; sb2 = bn[2];")
    w("    m0_0 = (uint128_t)sa0 * sb0;")
    w("    m0_1 = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0;")
    w("    m0_2 = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    m0_3 = (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    m0_4 = (uint128_t)sa2 * sb2;")
    w("    sa0 = an[3]; sa1 = an[4]; sa2 = an[5]; sb0 = bn[3]; sb1 = bn[4]; sb2 = bn[5];")
    w("    m1_0 = (uint128_t)sa0 * sb0;")
    w("    m1_1 = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0;")
    w("    m1_2 = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    m1_3 = (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    m1_4 = (uint128_t)sa2 * sb2;")
    w("    sa0 = an[0] + an[3]; sa1 = an[1] + an[4]; sa2 = an[2] + an[5];")
    w("    sb0 = bn[0] + bn[3]; sb1 = bn[1] + bn[4]; sb2 = bn[2] + bn[5];")
    w("    p3 = m0_3 + ((uint128_t)sa0 * sb0 - m0_0 - m1_0);")
    w("    p4 = m0_4 + ((uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0 - m0_1 - m1_1);")
    w("    p5 = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0 - m0_2 - m1_2;")
    w("    p6 = ((uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1 - m0_3 - m1_3) + m1_0;")
    w("    p7 = ((uint128_t)sa2 * sb2 - m0_4 - m1_4) + m1_1;")
    w("    sa0 = an[6]; sa1 = an[7]; sa2 = an[8]; sb0 = bn[6]; sb1 = bn[7]; sb2 = bn[8];")
    w("    m2_0 = (uint128_t)sa0 * sb0;")
    w("    m2_1 = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0;")
    w("    m2_2 = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    m2_3 = (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    m2_4 = (uint128_t)sa2 * sb2;")
    w("    sa0 = an[0] + an[6]; sa1 = an[1] + an[7]; sa2 = an[2] + an[8];")
    w("    sb0 = bn[0] + bn[6]; sb1 = bn[1] + bn[7]; sb2 = bn[2] + bn[8];")
    w("    p6 += (uint128_t)sa0 * sb0 - m0_0 - m2_0;")
    w("    p7 += (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0 - m0_1 - m2_1;")
    w("    p8 = m1_2 + ((uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0 - m0_2 - m2_2);")
    w("    p9 = m1_3 + ((uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1 - m0_3 - m2_3);")
    w("    p10 = m1_4 + ((uint128_t)sa2 * sb2 - m0_4 - m2_4);")
    w("    sa0 = an[3] + an[6]; sa1 = an[4] + an[7]; sa2 = an[5] + an[8];")
    w("    sb0 = bn[3] + bn[6]; sb1 = bn[4] + bn[7]; sb2 = bn[5] + bn[8];")
    if pipelined:
        w("    c1 = p9 + ((uint128_t)sa0 * sb0 - m1_0 - m2_0);")
        w("    c2 = m0_0 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t0 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c1 += p10 + ((uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0 - m1_1 - m2_1);")
        w("    c2 += m0_1 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t1 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c1 += (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0 - m1_2 - m2_2;")
        w("    c2 += m0_2 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t2 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c1 += m2_0 + ((uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1 - m1_3 - m2_3);")
        w("    c2 += p3 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t3 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c1 += m2_1 + ((uint128_t)sa2 * sb2 - m1_4 - m2_4);")
        w("    c2 += p4 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t4 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c1 += m2_2; c2 += p5 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t5 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c1 += m2_3; c2 += p6 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t6 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c1 += m2_4; c2 += p7 + (uint128_t)((uint64_t)c1 & 0x%xULL) * 0x%xULL; c1 >>= %d; t7 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, fold, R, M, R))
        w("    c2 += p8 + (uint128_t)(uint64_t)c1 * 0x%xULL; t8 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (fold, M, R))
        w("    tx = t8 >> %d; t8 &= 0x%xULL;" % (TOP, TOPM))
        w("    u0 = (uint64_t)c2 & 0x%xULL; u1 = (uint64_t)(c2 >> %d);" % (M, R))
        w("    c2 = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL;" % (SHIFT, c))
        w("    r->n[0] = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, R))
        w("    c2 += t1 + u1 * 0x%xULL;" % fold)
        w("    r->n[1] = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, R))
        w("    r->n[2] = t2 + (uint64_t)c2;")
    else:
        w("    c = p9 + ((uint128_t)sa0 * sb0 - m1_0 - m2_0);")
        w("    h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += p10 + ((uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0 - m1_1 - m2_1);")
        w("    h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0 - m1_2 - m2_2;")
        w("    h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += m2_0 + ((uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1 - m1_3 - m2_3);")
        w("    h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += m2_1 + ((uint128_t)sa2 * sb2 - m1_4 - m2_4);")
        w("    h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += m2_2; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += m2_3; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += m2_4; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
        w("    c = m0_0 + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += m0_1 + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += m0_2 + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += p3 + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += p4 + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += p5 + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += p6 + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += p7 + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
        w("    tx = t8 >> %d; t8 &= 0x%xULL;" % (TOP, TOPM))
        w("    u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (M, R))
        w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL;" % (SHIFT, c))
        w("    r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    c += t1 + u1 * 0x%xULL;" % fold)
        w("    r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
        w("    r->n[2] = t2 + (uint64_t)c;")
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)


def emit_mul_kara3_9_struct(lay, K, c, fold):
    """Streaming 3-way Karatsuba (9 = 3 + 3 + 3) using secp256k1_uint128 for
    SECP256K1_INT128_STRUCT (64-bit MSVC): 54 product muls + 11 fold muls = 65
    muls (vs 90 schoolbook). Same proven non-negative bounds as emit_mul_kara3_9."""
    N, R = lay["N"], lay["R"]
    assert N == 9
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    smax = 2 * lim[0]
    assert smax < 2**64
    assert 3 * smax * smax < 2**128
    p8_max = sum(lim[i] * lim[8 - i] for i in range(9))
    h8_max = (lim[8] * lim[8] + (9 * lim[0] * lim[0]) // (2**R - 1)) >> R
    assert h8_max < 2**64
    q8_max = p8_max + h8_max * fold + (p8_max >> R)
    assert q8_max < 2**128
    c_top = q8_max >> R
    u1_max = c_top >> R
    assert ((M << SHIFT) | (2**SHIFT - 1)) * c + M < 2**128
    c0_carry = (((M << SHIFT) | (2**SHIFT - 1)) * c + M) >> R
    assert M + c0_carry + u1_max * fold < 2 * (2**R)

    o = []
    w = o.append
    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    secp256k1_uint128 m0_0, m0_1, m0_2, m0_3, m0_4;")
    w("    secp256k1_uint128 m1_0, m1_1, m1_2, m1_3, m1_4;")
    w("    secp256k1_uint128 m2_0, m2_1, m2_2, m2_3, m2_4;")
    w("    secp256k1_uint128 p3, p4, p5, p6, p7, p8, p9, p10, c, tmp;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")

    def emit_3x3(dst_prefix, a0, a1, a2, b0, b1, b2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; sb0 = %s; sb1 = %s; sb2 = %s;" % (a0, a1, a2, b0, b1, b2))
        w("    secp256k1_u128_mul(&%s0, sa0, sb0);" % dst_prefix)
        w("    secp256k1_u128_mul(&%s1, sa0, sb1); secp256k1_u128_accum_mul(&%s1, sa1, sb0);" % (dst_prefix, dst_prefix))
        w("    secp256k1_u128_mul(&%s2, sa0, sb2); secp256k1_u128_accum_mul(&%s2, sa1, sb1); secp256k1_u128_accum_mul(&%s2, sa2, sb0);" % (dst_prefix, dst_prefix, dst_prefix))
        w("    secp256k1_u128_mul(&%s3, sa1, sb2); secp256k1_u128_accum_mul(&%s3, sa2, sb1);" % (dst_prefix, dst_prefix))
        w("    secp256k1_u128_mul(&%s4, sa2, sb2);" % dst_prefix)

    emit_3x3("m0_", "an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    emit_3x3("m1_", "an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")

    w("    sa0 = an[0] + an[3]; sa1 = an[1] + an[4]; sa2 = an[2] + an[5];")
    w("    sb0 = bn[0] + bn[3]; sb1 = bn[1] + bn[4]; sb2 = bn[2] + bn[5];")
    w("    secp256k1_u128_mul(&p3, sa0, sb0); bk_u128_sub(&p3, &m0_0); bk_u128_sub(&p3, &m1_0); bk_u128_add(&p3, &m0_3);")
    w("    secp256k1_u128_mul(&p4, sa0, sb1); secp256k1_u128_accum_mul(&p4, sa1, sb0); bk_u128_sub(&p4, &m0_1); bk_u128_sub(&p4, &m1_1); bk_u128_add(&p4, &m0_4);")
    w("    secp256k1_u128_mul(&p5, sa0, sb2); secp256k1_u128_accum_mul(&p5, sa1, sb1); secp256k1_u128_accum_mul(&p5, sa2, sb0); bk_u128_sub(&p5, &m0_2); bk_u128_sub(&p5, &m1_2);")
    w("    secp256k1_u128_mul(&p6, sa1, sb2); secp256k1_u128_accum_mul(&p6, sa2, sb1); bk_u128_sub(&p6, &m0_3); bk_u128_sub(&p6, &m1_3); bk_u128_add(&p6, &m1_0);")
    w("    secp256k1_u128_mul(&p7, sa2, sb2); bk_u128_sub(&p7, &m0_4); bk_u128_sub(&p7, &m1_4); bk_u128_add(&p7, &m1_1);")

    emit_3x3("m2_", "an[6]", "an[7]", "an[8]", "bn[6]", "bn[7]", "bn[8]")

    w("    sa0 = an[0] + an[6]; sa1 = an[1] + an[7]; sa2 = an[2] + an[8];")
    w("    sb0 = bn[0] + bn[6]; sb1 = bn[1] + bn[7]; sb2 = bn[2] + bn[8];")
    w("    secp256k1_u128_mul(&tmp, sa0, sb0); bk_u128_sub(&tmp, &m0_0); bk_u128_sub(&tmp, &m2_0); bk_u128_add(&p6, &tmp);")
    w("    secp256k1_u128_mul(&tmp, sa0, sb1); secp256k1_u128_accum_mul(&tmp, sa1, sb0); bk_u128_sub(&tmp, &m0_1); bk_u128_sub(&tmp, &m2_1); bk_u128_add(&p7, &tmp);")
    w("    secp256k1_u128_mul(&p8, sa0, sb2); secp256k1_u128_accum_mul(&p8, sa1, sb1); secp256k1_u128_accum_mul(&p8, sa2, sb0); bk_u128_sub(&p8, &m0_2); bk_u128_sub(&p8, &m2_2); bk_u128_add(&p8, &m1_2);")
    w("    secp256k1_u128_mul(&p9, sa1, sb2); secp256k1_u128_accum_mul(&p9, sa2, sb1); bk_u128_sub(&p9, &m0_3); bk_u128_sub(&p9, &m2_3); bk_u128_add(&p9, &m1_3);")
    w("    secp256k1_u128_mul(&p10, sa2, sb2); bk_u128_sub(&p10, &m0_4); bk_u128_sub(&p10, &m2_4); bk_u128_add(&p10, &m1_4);")

    w("    sa0 = an[3] + an[6]; sa1 = an[4] + an[7]; sa2 = an[5] + an[8];")
    w("    sb0 = bn[3] + bn[6]; sb1 = bn[4] + bn[7]; sb2 = bn[5] + bn[8];")
    w("    secp256k1_u128_mul(&c, sa0, sb0); bk_u128_sub(&c, &m1_0); bk_u128_sub(&c, &m2_0); bk_u128_add(&c, &p9);")
    w("    h0 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    secp256k1_u128_mul(&tmp, sa0, sb1); secp256k1_u128_accum_mul(&tmp, sa1, sb0); bk_u128_sub(&tmp, &m1_1); bk_u128_sub(&tmp, &m2_1); bk_u128_add(&tmp, &p10); bk_u128_add(&c, &tmp);")
    w("    h1 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    secp256k1_u128_mul(&tmp, sa0, sb2); secp256k1_u128_accum_mul(&tmp, sa1, sb1); secp256k1_u128_accum_mul(&tmp, sa2, sb0); bk_u128_sub(&tmp, &m1_2); bk_u128_sub(&tmp, &m2_2); bk_u128_add(&c, &tmp);")
    w("    h2 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    secp256k1_u128_mul(&tmp, sa1, sb2); secp256k1_u128_accum_mul(&tmp, sa2, sb1); bk_u128_sub(&tmp, &m1_3); bk_u128_sub(&tmp, &m2_3); bk_u128_add(&tmp, &m2_0); bk_u128_add(&c, &tmp);")
    w("    h3 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    secp256k1_u128_mul(&tmp, sa2, sb2); bk_u128_sub(&tmp, &m1_4); bk_u128_sub(&tmp, &m2_4); bk_u128_add(&tmp, &m2_1); bk_u128_add(&c, &tmp);")
    w("    h4 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    bk_u128_add(&c, &m2_2); h5 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    bk_u128_add(&c, &m2_3); h6 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    bk_u128_add(&c, &m2_4); h7 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d); h8 = secp256k1_u128_to_u64(&c);" % (M, R))

    low_cols = ["m0_0", "m0_1", "m0_2", "p3", "p4", "p5", "p6", "p7", "p8"]
    w("    c = %s; secp256k1_u128_accum_mul(&c, h0, 0x%xULL); t0 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (low_cols[0], fold, M, R))
    for k in range(1, 9):
        w("    bk_u128_add(&c, &%s); secp256k1_u128_accum_mul(&c, h%d, 0x%xULL); t%d = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (low_cols[k], k, fold, k, M, R))

    w("    tx = t8 >> %d; t8 &= 0x%xULL;" % (TOP, TOPM))
    w("    u0 = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d); u1 = secp256k1_u128_to_u64(&c);" % (M, R))
    w("    secp256k1_u128_from_u64(&c, t0); secp256k1_u128_accum_mul(&c, (u0 << %d) | tx, 0x%xULL);" % (SHIFT, c))
    w("    r->n[0] = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    secp256k1_u128_accum_u64(&c, t1); secp256k1_u128_accum_mul(&c, u1, 0x%xULL);" % fold)
    w("    r->n[1] = secp256k1_u128_to_u64(&c) & 0x%xULL; secp256k1_u128_rshift(&c, %d);" % (M, R))
    w("    r->n[2] = t2 + secp256k1_u128_to_u64(&c);")
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)


def emit_mul_kara3x3_9(lay, K, c, fold):
    """2-level 3x3 Karatsuba for 9-limb fields (bk511): 6 outer 3x3 blocks,
    each computed with 6 muls (36 product muls + 10 fold muls = 46 muls total).
    Every intermediate value is non-negative and bounded below 2^128 for
    magnitude-MUL_MAG inputs (4*lim < 2^63 < 2^64)."""
    N, R = lay["N"], lay["R"]
    assert N == 9
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    # Outer sum <= 2*lim, inner sum <= 4*lim.
    assert 4 * lim[0] < 2**64, "inner Karatsuba sum overflows u64"
    assert (4 * lim[0]) ** 2 < 2**128, "inner Karatsuba product overflows u128"
    p8_max = sum(lim[i] * lim[8 - i] for i in range(9))
    h8_max = (lim[8] * lim[8] + (9 * lim[0] * lim[0]) // (2**R - 1)) >> R
    assert h8_max < 2**64
    q8_max = p8_max + h8_max * fold + (p8_max >> R)
    assert q8_max < 2**128
    u1_max = (q8_max >> R) >> R
    c0_carry = (((M << SHIFT) | (2**SHIFT - 1)) * c + M) >> R
    assert M + c0_carry + u1_max * fold < 2 * (2**R)

    o = []
    w = o.append
    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint128_t m0_0, m0_1, m0_2, m0_3, m0_4;")
    w("    uint128_t m1_0, m1_1, m1_2, m1_3, m1_4;")
    w("    uint128_t m2_0, m2_1, m2_2, m2_3, m2_4;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, d0, d1, d2, c;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")

    def emit_3x3(pfx):
        w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
        w("    %s_0 = d0;" % pfx)
        w("    %s_1 = (uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1;" % pfx)
        w("    %s_2 = (uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1;" % pfx)
        w("    %s_3 = (uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2;" % pfx)
        w("    %s_4 = d2;" % pfx)

    w("    sa0 = an[0]; sa1 = an[1]; sa2 = an[2]; sb0 = bn[0]; sb1 = bn[1]; sb2 = bn[2];")
    emit_3x3("m0")
    w("    sa0 = an[3]; sa1 = an[4]; sa2 = an[5]; sb0 = bn[3]; sb1 = bn[4]; sb2 = bn[5];")
    emit_3x3("m1")
    w("    sa0 = an[0] + an[3]; sa1 = an[1] + an[4]; sa2 = an[2] + an[5];")
    w("    sb0 = bn[0] + bn[3]; sb1 = bn[1] + bn[4]; sb2 = bn[2] + bn[5];")
    w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
    w("    p3 = m0_3 + (d0 - m0_0 - m1_0);")
    w("    p4 = m0_4 + (((uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1) - m0_1 - m1_1);")
    w("    p5 = ((uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1) - m0_2 - m1_2;")
    w("    p6 = (((uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2) - m0_3 - m1_3) + m1_0;")
    w("    p7 = (d2 - m0_4 - m1_4) + m1_1;")
    w("    sa0 = an[6]; sa1 = an[7]; sa2 = an[8]; sb0 = bn[6]; sb1 = bn[7]; sb2 = bn[8];")
    emit_3x3("m2")
    w("    sa0 = an[0] + an[6]; sa1 = an[1] + an[7]; sa2 = an[2] + an[8];")
    w("    sb0 = bn[0] + bn[6]; sb1 = bn[1] + bn[7]; sb2 = bn[2] + bn[8];")
    w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
    w("    p6 += d0 - m0_0 - m2_0;")
    w("    p7 += ((uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1) - m0_1 - m2_1;")
    w("    p8 = m1_2 + (((uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1) - m0_2 - m2_2);")
    w("    p9 = m1_3 + (((uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2) - m0_3 - m2_3);")
    w("    p10 = m1_4 + (d2 - m0_4 - m2_4);")
    w("    sa0 = an[3] + an[6]; sa1 = an[4] + an[7]; sa2 = an[5] + an[8];")
    w("    sb0 = bn[3] + bn[6]; sb1 = bn[4] + bn[7]; sb2 = bn[5] + bn[8];")
    w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
    w("    c = p9 + (d0 - m1_0 - m2_0); h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p10 + (((uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1) - m1_1 - m2_1); h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += ((uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1) - m1_2 - m2_2; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m2_0 + (((uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2) - m1_3 - m2_3); h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m2_1 + (d2 - m1_4 - m2_4); h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m2_2; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m2_3; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m2_4; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    c = m0_0 + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += m0_1 + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += m0_2 + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p3 + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p4 + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p5 + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p6 + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p7 + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, c, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (fold, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)


def emit_mul_kara3x3_9reg(lay, K, c, fold):
    """Low-register-pressure 2-level 3x3 Karatsuba (36 + 10 = 46 muls) for N=9
    (bk511): accumulates directly into p3..p13 using exact mod-2^128 uint128_t
    arithmetic (no m0/m1/m2 arrays, killing p11..p16 before creating p3..p4)."""
    N, R = lay["N"], lay["R"]
    assert N == 9
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    assert 4 * lim[0] < 2**64
    assert (4 * lim[0]) ** 2 < 2**128
    p8_max = sum(lim[i] * lim[8 - i] for i in range(9))
    h8_max = (lim[8] * lim[8] + (9 * lim[0] * lim[0]) // (2**R - 1)) >> R
    assert h8_max < 2**64
    q8_max = p8_max + h8_max * fold + (p8_max >> R)
    assert q8_max < 2**128
    u1_max = (q8_max >> R) >> R
    c0_carry = (((M << SHIFT) | (2**SHIFT - 1)) * c + M) >> R
    assert M + c0_carry + u1_max * fold < 2 * (2**R)

    o = []
    w = o.append

    def bk3(a0, a1, a2, b0, b1, b2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; sb0 = %s; sb1 = %s; sb2 = %s;" % (a0, a1, a2, b0, b1, b2))
        w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
        return [
            "d0",
            "(uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1",
            "(uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1",
            "(uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2",
            "d2",
        ]

    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16, d0, d1, d2, c, v;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    e = bk3("an[6]", "an[7]", "an[8]", "bn[6]", "bn[7]", "bn[8]")
    w("    v = %s; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;" % e[0])
    w("    v = %s; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;" % e[1])
    w("    v = %s; p14 = v; p8 = (uint128_t)0 - v; p11 = (uint128_t)0 - v;" % e[2])
    w("    v = %s; p15 = v; p9 -= v; p12 -= v;" % e[3])
    w("    v = %s; p16 = v; p10 -= v; p13 -= v;" % e[4])
    e = bk3("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]", "bn[3]+bn[6]", "bn[4]+bn[7]", "bn[5]+bn[8]")
    w("    p9 += %s; p10 += %s; p11 += %s; p12 += %s; p13 += %s;" % tuple(e))
    e = bk3("an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")
    w("    v = %s; p5 = (uint128_t)0 - v; p8 += v; c = p11 - v; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], M, R))
    w("    v = %s; p6 -= v; p9 += v; c += p12 - v; h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p7 -= v; p10 += v; c += p13 - v; h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += p14; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p15; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p16; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    v = %s; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;" % e[0])
    w("    v = %s; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;" % e[1])
    e = bk3("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]", "bn[0]+bn[6]", "bn[1]+bn[7]", "bn[2]+bn[8]")
    w("    p6 += %s; p7 += %s; p8 += %s; p9 += %s; p10 += %s;" % tuple(e))
    e = bk3("an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    w("    v = %s; p3 += v; p6 -= v; c = p9 - v; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p4 += v; p7 -= v; c += p10 - v; h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += h2; h2 = (uint64_t)c & 0x%xULL; c >>= %d; h3 += (uint64_t)c;" % (M, R))
    w("    v = %s; p3 -= v; p6 -= v; c = v + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], fold, M, R))
    w("    v = %s; p4 -= v; p7 -= v; c += v + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], fold, M, R))
    w("    v = %s; p5 -= v; p8 -= v; c += v + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], fold, M, R))
    e = bk3("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
    w("    c += p3 + (%s) + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], fold, M, R))
    w("    c += p4 + (%s) + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], fold, M, R))
    w("    c += p5 + (%s) + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], fold, M, R))
    w("    c += p6 + (%s) + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], fold, M, R))
    w("    c += p7 + (%s) + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], fold, M, R))
    w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, c, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (fold, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)


def emit_mul_kara3_9reg(lay, K, c, fold):
    """Low-register-pressure 3-way Karatsuba (54 + 10 = 64 muls) for N=9
    (bk511): accumulates directly into p3..p13 using exact mod-2^128 uint128_t
    arithmetic (no m0/m1/m2 arrays, killing p11..p16 before creating p3..p4)."""
    N, R = lay["N"], lay["R"]
    assert N == 9
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    smax = 2 * lim[0]
    assert smax < 2**64
    assert 3 * smax * smax < 2**128
    p8_max = sum(lim[i] * lim[8 - i] for i in range(9))
    h8_max = (lim[8] * lim[8] + (9 * lim[0] * lim[0]) // (2**R - 1)) >> R
    assert h8_max < 2**64
    q8_max = p8_max + h8_max * fold + (p8_max >> R)
    assert q8_max < 2**128
    u1_max = (q8_max >> R) >> R
    c0_carry = (((M << SHIFT) | (2**SHIFT - 1)) * c + M) >> R
    assert M + c0_carry + u1_max * fold < 2 * (2**R)

    o = []
    w = o.append

    def block(a0, a1, a2, b0, b1, b2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; sb0 = %s; sb1 = %s; sb2 = %s;" % (a0, a1, a2, b0, b1, b2))
        return [
            "(uint128_t)sa0 * sb0",
            "(uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0",
            "(uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0",
            "(uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1",
            "(uint128_t)sa2 * sb2",
        ]

    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16, c, v;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    e = block("an[6]", "an[7]", "an[8]", "bn[6]", "bn[7]", "bn[8]")
    w("    v = %s; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;" % e[0])
    w("    v = %s; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;" % e[1])
    w("    v = %s; p14 = v; p8 = (uint128_t)0 - v; p11 = (uint128_t)0 - v;" % e[2])
    w("    v = %s; p15 = v; p9 -= v; p12 -= v;" % e[3])
    w("    v = %s; p16 = v; p10 -= v; p13 -= v;" % e[4])
    e = block("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]", "bn[3]+bn[6]", "bn[4]+bn[7]", "bn[5]+bn[8]")
    w("    p9 += %s; p10 += %s; p11 += %s; p12 += %s; p13 += %s;" % tuple(e))
    e = block("an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")
    w("    v = %s; p5 = (uint128_t)0 - v; p8 += v; c = p11 - v; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], M, R))
    w("    v = %s; p6 -= v; p9 += v; c += p12 - v; h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p7 -= v; p10 += v; c += p13 - v; h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += p14; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p15; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p16; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    v = %s; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;" % e[0])
    w("    v = %s; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;" % e[1])
    e = block("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]", "bn[0]+bn[6]", "bn[1]+bn[7]", "bn[2]+bn[8]")
    w("    p6 += %s; p7 += %s; p8 += %s; p9 += %s; p10 += %s;" % tuple(e))
    e = block("an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    w("    v = %s; p3 += v; p6 -= v; c = p9 - v; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p4 += v; p7 -= v; c += p10 - v; h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += h2; h2 = (uint64_t)c & 0x%xULL; c >>= %d; h3 += (uint64_t)c;" % (M, R))
    w("    v = %s; p3 -= v; p6 -= v; c = v + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], fold, M, R))
    w("    v = %s; p4 -= v; p7 -= v; c += v + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], fold, M, R))
    w("    v = %s; p5 -= v; p8 -= v; c += v + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], fold, M, R))
    e = block("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
    w("    c += p3 + (%s) + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], fold, M, R))
    w("    c += p4 + (%s) + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], fold, M, R))
    w("    c += p5 + (%s) + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], fold, M, R))
    w("    c += p6 + (%s) + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], fold, M, R))
    w("    c += p7 + (%s) + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], fold, M, R))
    w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, c, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (fold, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)


def emit_mul_kara3_compact(lay, K, c, fold):
    """64-mul 3-way Karatsuba for N=9 (bk511) with M2_2..4 deferred to drain
    (zero p14..p16 live across D12/M1, peak 8-9 uint128_t accumulators)."""
    N, R = lay["N"], lay["R"]
    assert N == 9
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    smax = 2 * lim[0]
    assert smax < 2**64
    assert 3 * smax * smax < 2**128
    p8_max = sum(lim[i] * lim[8 - i] for i in range(9))
    h8_max = (lim[8] * lim[8] + (9 * lim[0] * lim[0]) // (2**R - 1)) >> R
    assert h8_max < 2**64
    q8_max = p8_max + h8_max * fold + (p8_max >> R)
    assert q8_max < 2**128
    u1_max = (q8_max >> R) >> R
    c0_carry = (((M << SHIFT) | (2**SHIFT - 1)) * c + M) >> R
    assert M + c0_carry + u1_max * fold < 2 * (2**R)

    o = []
    w = o.append
    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, m22, m23, m24, c, v;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    w("    sa0 = an[6]; sa1 = an[7]; sb0 = bn[6]; sb1 = bn[7];")
    w("    v = (uint128_t)sa0 * sb0; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;")
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;")
    w("    sa0 = an[3]+an[6]; sa1 = an[4]+an[7]; sa2 = an[5]+an[8]; sb0 = bn[3]+bn[6]; sb1 = bn[4]+bn[7]; sb2 = bn[5]+bn[8];")
    w("    p9 += (uint128_t)sa0 * sb0;")
    w("    p10 += (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0;")
    w("    p11 = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    p12 += (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    p13 += (uint128_t)sa2 * sb2;")
    w("    sa0 = an[3]; sa1 = an[4]; sa2 = an[5]; sb0 = bn[3]; sb1 = bn[4]; sb2 = bn[5];")
    w("    v = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    m22 = (uint128_t)an[6] * bn[8] + (uint128_t)an[7] * bn[7] + (uint128_t)an[8] * bn[6];")
    w("    p5 = (uint128_t)0 - v; p8 = v - m22; c = p11 - v - m22; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    v = (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    m23 = (uint128_t)an[7] * bn[8] + (uint128_t)an[8] * bn[7];")
    w("    p6 -= v; p9 += v - m23; c += p12 - v - m23; h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    v = (uint128_t)sa2 * sb2;")
    w("    m24 = (uint128_t)an[8] * bn[8];")
    w("    p7 -= v; p10 += v - m24; c += p13 - v - m24; h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m22; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m23; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m24; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    v = (uint128_t)sa0 * sb0; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;")
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;")
    w("    sa0 = an[0]+an[6]; sa1 = an[1]+an[7]; sa2 = an[2]+an[8]; sb0 = bn[0]+bn[6]; sb1 = bn[1]+bn[7]; sb2 = bn[2]+bn[8];")
    w("    p6 += (uint128_t)sa0 * sb0;")
    w("    p7 += (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0;")
    w("    p8 += (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    p9 += (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    p10 += (uint128_t)sa2 * sb2;")
    w("    sa0 = an[0]; sa1 = an[1]; sa2 = an[2]; sb0 = bn[0]; sb1 = bn[1]; sb2 = bn[2];")
    w("    v = (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1; p3 += v; p6 -= v; c = p9 - v; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    v = (uint128_t)sa2 * sb2; p4 += v; p7 -= v; c += p10 - v; h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += h2; h2 = (uint64_t)c & 0x%xULL; c >>= %d; h3 += (uint64_t)c;" % (M, R))
    w("    v = (uint128_t)sa0 * sb0; p3 -= v; p6 -= v; c = v + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p4 -= v; p7 -= v; c += v + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    v = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0; p5 -= v; p8 -= v; c += v + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    sa0 = an[0]+an[3]; sa1 = an[1]+an[4]; sa2 = an[2]+an[5]; sb0 = bn[0]+bn[3]; sb1 = bn[1]+bn[4]; sb2 = bn[2]+bn[5];")
    w("    c += p3 + (uint128_t)sa0 * sb0 + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p4 + (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0 + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p5 + (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0 + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p6 + (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1 + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p7 + (uint128_t)sa2 * sb2 + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (fold, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, c, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (fold, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)


def emit_mul_kara3_lowpar(lay, K, c, fold, serial_s=False, use_3x3=False, leaf_split=0, kill_m2=False, top_excess=256):
    """Carry-free 2-way split 3-way Karatsuba (64 muls, or 46 muls with
    use_3x3=True) for bk511 (N=9) covering two regimes:
      (1) a[0..7] <= M+256, a[8] <= 2*TOPM; b[0..7] <= 15*M+256, b[8] <= 15*TOPM+256
      (2) a[0..7] <= 5*M/2+256, a[8] <= 5*TOPM/2+256; b[0..7] <= 5*M+768, b[8] <= 5*TOPM+3*top_excess
    Defers M2_2..4 to drain (no p14..p16) and writes r->n[3..7] immediately.
    leaf_split=1..3 splits live-range scheduling to reduce LLVM 18 spills."""
    N, R = lay["N"], lay["R"]
    assert N == 9
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    regimes = [
        ([M + 256] * (N - 1) + [2 * TOPM], [15 * M + 256] * (N - 1) + [15 * TOPM + 256]),
        ([(5 * M) // 2 + 256] * (N - 1) + [(5 * TOPM) // 2 + 256], [5 * M + 768] * (N - 1) + [5 * TOPM + 3 * top_excess]),
    ]
    for la, lb in regimes:
        if use_3x3:
            assert 4 * lb[0] < 2**64
            assert (4 * la[0]) * (4 * lb[0]) < 2**128
        else:
            assert 2 * lb[0] < 2**64
            assert 3 * (2 * la[0]) * (2 * lb[0]) < 2**128
        max_p = [0] * (2 * N - 1)
        for i in range(N):
            for j in range(N):
                max_p[i + j] += la[i] * lb[j]
        assert all(v < 2**128 for v in max_p)
        # Verify p13 after D12 < 2^127 for leaf_split >= 3.
        m21_max = la[6] * lb[7] + la[7] * lb[6]
        d124_max = (la[5] + la[8]) * (lb[5] + lb[8])
        assert m21_max + d124_max < 2**127
        max_h = [0] * N
        max_h[0] = min(max_p[N], M)
        for k in range(1, N - 1):
            max_h[k] = min(max_p[N + k], M) + (max_p[N + k - 1] >> R)
        max_h[N - 1] = max_p[2 * N - 2] >> R
        assert all(v < 2**64 for v in max_h)
        assert max_h[N - 1] < 2**63
        max_q = [max_p[k] + max_h[k] * fold for k in range(N)]
        assert all(v < 2**128 for v in max_q)
        if serial_s:
            q8_max = max_q[8] + (max_q[7] >> R)
            assert q8_max < 2**128
            u1_max = (q8_max >> R) >> R
            c0_carry = (((M << SHIFT) | (2**SHIFT - 1)) * c + M) >> R
            assert M + c0_carry + u1_max * fold < 2 * (2**R)
        else:
            max_s = [min(max_q[0], M)] + [min(max_q[k], M) + (max_q[k - 1] >> R) for k in range(1, N)]
            assert all(v < 2**64 for v in max_s)
            max_top = max_q[N - 1] >> R
            assert max_top < 2**64
            assert (max_q[2] >> R) < 2**63
            max_f = max_s[0] + max_top * fold + (max_s[N - 1] >> TOP) * c
            assert max_f < 2**128
            max_f1 = (max_f >> R) + M
            assert (max_f1 >> R) + (max_s[1] >> R) <= 256
            for k in range(2, N - 1):
                assert (max_s[k] >> R) <= 256
            assert TOPM + (max_s[N - 2] >> R) <= 2 * TOPM

    o = []
    w = o.append

    def bk(a0, a1, a2, b0, b1, b2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; sb0 = %s; sb1 = %s; sb2 = %s;" % (a0, a1, a2, b0, b1, b2))
        if use_3x3:
            w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
            return [
                "d0",
                "(uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1",
                "(uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1",
                "(uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2",
                "d2",
            ]
        return [
            "(uint128_t)sa0 * sb0",
            "(uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0",
            "(uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0",
            "(uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1",
            "(uint128_t)sa2 * sb2",
        ]

    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    if kill_m2:
        w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, q, f, v;")
    else:
        w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, m22, m23, m24, q, f, v;")
    if use_3x3:
        w("    uint128_t d0, d1, d2;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    if serial_s:
        w("    uint64_t s0, s1, s2_lo, s8, top;")
    else:
        w("    uint64_t s0, s1, s2_lo, s, prev_hi, sc, s8, top;")
    w("    sa0 = an[6]; sa1 = an[7]; sb0 = bn[6]; sb1 = bn[7];")
    w("    v = (uint128_t)sa0 * sb0; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;")
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;")
    e = bk("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]", "bn[3]+bn[6]", "bn[4]+bn[7]", "bn[5]+bn[8]")
    w("    p9 += %s;" % e[0])
    w("    p10 += %s;" % e[1])
    w("    p11 = %s;" % e[2])
    w("    p12 += %s;" % e[3])
    w("    p13 += %s;" % e[4])
    if leaf_split >= 3:
        # Constant-time compiler scheduling barrier preventing LLVM hoisting M1 into D12.
        w('    __asm__ __volatile__("" : : : "memory");')
    e = bk("an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")
    if kill_m2:
        w("    v = %s;" % e[2])
        w("    q = (uint128_t)an[6] * bn[8] + (uint128_t)an[7] * bn[7] + (uint128_t)an[8] * bn[6];")
        w("    h5 = (uint64_t)q & 0x%xULL; h6 = (uint64_t)(q >> %d);" % (M, R))
        w("    p5 = (uint128_t)0 - v; p8 = v - q; q = p11 - v - q; h2 = (uint64_t)q & 0x%xULL; h3 = (uint64_t)(q >> %d);" % (M, R))
        w("    v = %s;" % e[3])
        w("    q = (uint128_t)an[7] * bn[8] + (uint128_t)an[8] * bn[7];")
        w("    h6 += (uint64_t)q & 0x%xULL; h7 = (uint64_t)(q >> %d);" % (M, R))
        w("    p6 -= v; p9 += v - q; q = p12 - v - q; h3 += (uint64_t)q & 0x%xULL; h4 = (uint64_t)(q >> %d);" % (M, R))
        w("    v = %s;" % e[4])
        w("    q = (uint128_t)an[8] * bn[8];")
        w("    h7 += (uint64_t)q & 0x%xULL; h8 = (uint64_t)(q >> %d);" % (M, R))
        w("    p7 -= v; p10 += v - q; q = p13 - v - q; h4 += (uint64_t)q & 0x%xULL; h5 += (uint64_t)(q >> %d);" % (M, R))
    else:
        w("    v = %s;" % e[2])
        w("    m22 = (uint128_t)an[6] * bn[8] + (uint128_t)an[7] * bn[7] + (uint128_t)an[8] * bn[6];")
        w("    p5 = (uint128_t)0 - v; p8 = v - m22; q = p11 - v - m22; h2 = (uint64_t)q & 0x%xULL; h3 = (uint64_t)(q >> %d);" % (M, R))
        w("    v = %s;" % e[3])
        w("    m23 = (uint128_t)an[7] * bn[8] + (uint128_t)an[8] * bn[7];")
        w("    p6 -= v; p9 += v - m23; q = p12 - v - m23; h3 += (uint64_t)q & 0x%xULL; h4 = (uint64_t)(q >> %d);" % (M, R))
        w("    v = %s;" % e[4])
        w("    m24 = (uint128_t)an[8] * bn[8];")
        w("    p7 -= v; p10 += v - m24; q = p13 - v - m24; h4 += (uint64_t)q & 0x%xULL; h5 = (uint64_t)(q >> %d);" % (M, R))
        w("    h5 += (uint64_t)m22 & 0x%xULL; h6 = (uint64_t)(m22 >> %d);" % (M, R))
        w("    h6 += (uint64_t)m23 & 0x%xULL; h7 = (uint64_t)(m23 >> %d);" % (M, R))
        w("    h7 += (uint64_t)m24 & 0x%xULL; h8 = (uint64_t)(m24 >> %d);" % (M, R))
    w("    v = %s; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;" % e[0])
    w("    v = %s; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;" % e[1])
    if leaf_split >= 1:
        # Constant-time compiler scheduling barrier to limit live ranges.
        w('    __asm__ __volatile__("" : : : "memory");')
    e = bk("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]", "bn[0]+bn[6]", "bn[1]+bn[7]", "bn[2]+bn[8]")
    w("    p6 += %s;" % e[0])
    w("    p7 += %s;" % e[1])
    w("    p8 += %s;" % e[2])
    w("    p9 += %s;" % e[3])
    w("    p10 += %s;" % e[4])
    e = bk("an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    w("    v = %s; p3 += v; p6 -= v; q = p9 - v; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (e[3], M, R))
    w("    v = %s; p4 += v; p7 -= v; q = p10 - v; h1 += (uint64_t)q & 0x%xULL; h2 += (uint64_t)(q >> %d);" % (e[4], M, R))
    if serial_s:
        w("    v = %s; p3 -= v; p6 -= v; q = v + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[0], fold, M, R))
        w("    v = %s; p4 -= v; p7 -= v; q += v + (uint128_t)h1 * 0x%xULL; s1 = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[1], fold, M, R))
        w("    v = %s; p5 -= v; p8 -= v; q += v + (uint128_t)h2 * 0x%xULL; s2_lo = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[2], fold, M, R))
        e = bk("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
        for k in range(5):
            w("    q += p%d + (%s) + (uint128_t)h%d * 0x%xULL; r->n[%d] = (uint64_t)q & 0x%xULL; q >>= %d;" % (3 + k, e[k], 3 + k, fold, 3 + k, M, R))
        w("    q += p8 + (uint128_t)h8 * 0x%xULL; s8 = (uint64_t)q & 0x%xULL; q >>= %d;" % (fold, M, R))
        w("    top = s8 >> %d; r->n[8] = s8 & 0x%xULL; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (TOP, TOPM, M, R))
        w("    f = (uint128_t)s0 + (uint128_t)((h0 << %d) | top) * 0x%xULL; r->n[0] = (uint64_t)f & 0x%xULL; f >>= %d;" % (SHIFT, c, M, R))
        w("    f += s1 + h1 * 0x%xULL; r->n[1] = (uint64_t)f & 0x%xULL; r->n[2] = s2_lo + (uint64_t)(f >> %d);" % (fold, M, R))
    else:
        w("    v = %s; p3 -= v; p6 -= v; q = v + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (e[0], fold, M, R))
        w("    v = %s; p4 -= v; p7 -= v; q = v + (uint128_t)h1 * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (e[1], fold, M, R))
        w("    v = %s; p5 -= v; p8 -= v; q = v + (uint128_t)h2 * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (e[2], fold, M, R, M, R))
        if leaf_split >= 2:
            w('    __asm__ __volatile__("" : : : "memory");')
        e = bk("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
        for k in range(5):
            w("    q = p%d + (%s) + (uint128_t)h%d * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (3 + k, e[k], 3 + k, fold, M, R, 3 + k, M, R))
        w("    q = p8 + (uint128_t)h8 * 0x%xULL; s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (fold, M, R))
        w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (fold, TOP, c, TOPM))
        w("    r->n[8] = s8 + prev_hi;")
        w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
        w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
    return "\n".join(o)


def emit_sqr_low(lay, K, c, fold, flat=False, leaf_split=False, early_store=False):
    """Standalone carry-free low-spill squaring for bk383 (N=7) or bk511 (N=9)
    when every limb satisfies a[0..N-2] <= 3*M+256, a[N-1] <= 4*TOPM (covers
    all mag=1 values, fe_mul_3_half of a mag=1 value, and tight-subtracted r->y)."""
    N, R = lay["N"], lay["R"]
    assert N in (7, 9)
    TOP = K - R * (N - 1)
    M = 2**R - 1
    TOPM = 2**TOP - 1
    lim = [3 * M + 256] * (N - 1) + [4 * TOPM]
    assert all(2 * x < 2**64 for x in lim)
    max_p = [0] * (2 * N - 1)
    for i in range(N):
        for j in range(i, N):
            max_p[i + j] += (2 if i < j else 1) * lim[i] * lim[j]
    assert all(v < 2**128 for v in max_p)
    max_h = [0] * N
    max_h[0] = min(max_p[N], M)
    for k in range(1, N - 1):
        max_h[k] = min(max_p[N + k], M) + (max_p[N + k - 1] >> R)
    max_h[N - 1] = max_p[2 * N - 2] >> R
    assert all(v < 2**64 for v in max_h)
    assert max_h[N - 1] < 2**63
    max_q = [max_p[k] + max_h[k] * fold for k in range(N)]
    assert all(v < 2**128 for v in max_q)
    max_s = [min(max_q[0], M)] + [min(max_q[k], M) + (max_q[k - 1] >> R) for k in range(1, N)]
    assert all(v < 2**64 for v in max_s)
    max_top = max_q[N - 1] >> R
    assert max_top < 2**64
    max_f = max_s[0] + max_top * fold + (max_s[N - 1] >> TOP) * c
    assert max_f < 2**128
    max_f1 = (max_f >> R) + M
    # Output satisfies mag 1 (<= 2*M, 2*TOPM), which is also <= sqr_low's
    # input bound (3*M+256, 4*TOPM), so chained sqr_low(x, x) is always valid.
    assert M + (max_f1 >> R) + (max_s[1] >> R) <= 2 * M
    for k in range(3, N - 1):
        assert M + (max_s[k - 1] >> R) <= 2 * M
    assert TOPM + (max_s[N - 2] >> R) <= 2 * TOPM

    def sum_tree(terms):
        if len(terms) == 1:
            return terms[0]
        mid = len(terms) // 2
        return "(%s + %s)" % (sum_tree(terms[:mid]), sum_tree(terms[mid:]))

    def col_expr(k):
        ts = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                ts.append("(uint128_t)(a%d * 2) * a%d" % (i, j))
            elif i == j:
                ts.append("(uint128_t)a%d * a%d" % (i, i))
        return " + ".join(ts) if flat else sum_tree(ts)

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    w("    uint64_t " + ", ".join("h%d" % i for i in range(N)) + ";")
    if early_store:
        w("    uint64_t s0, s1, s2_lo, s, sc, prev_hi, s_top, top;")
    else:
        w("    uint64_t " + ", ".join("s%d" % i for i in range(N)) + ", top;")
    w("    uint128_t q, f;")
    w("    q = %s; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (col_expr(N), M, R))
    for k in range(1, N - 2):
        w("    q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(N + k), k, M, k + 1, R))
    w("    q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(2 * N - 2), N - 2, M, N - 1, R))
    if leaf_split:
        w('    __asm__ __volatile__("" : : : "memory");')
    if early_store:
        w("    q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (col_expr(0), fold, M, R))
        w("    q = %s + (uint128_t)h1 * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (col_expr(1), fold, M, R))
        w("    q = %s + (uint128_t)h2 * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (col_expr(2), fold, M, R, M, R))
        for k in range(3, N - 1):
            w("    q = %s + (uint128_t)h%d * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (col_expr(k), k, fold, M, R, k, M, R))
        w("    q = %s + (uint128_t)h%d * 0x%xULL; s_top = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (col_expr(N - 1), N - 1, fold, M, R))
        w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s_top >> %d) * 0x%xULL; s_top &= 0x%xULL;" % (fold, TOP, c, TOPM))
        w("    r->n[%d] = s_top + prev_hi;" % (N - 1))
        w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
        w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
    else:
        w("    q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr(0), fold, M, R))
        for k in range(1, N - 1):
            w("    q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr(k), k, fold, k, M, k + 1, R))
        w("    q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr(N - 1), N - 1, fold, N - 1, M, R))
        w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s%d >> %d) * 0x%xULL; s%d &= 0x%xULL;" % (fold, N - 1, TOP, c, N - 1, TOPM))
        w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
        w("    r->n[2] = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
        for k in range(3, N - 1):
            w("    r->n[%d] = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
        w("    r->n[%d] = s%d + (s%d >> %d);" % (N - 1, N - 1, N - 2, R))
    return "\n".join(o)


def emit_sqr_n_lowspill(lay, K, c, fold, use_d=False, flat=False, leaf_split=False):
    """Low-spill carry-free parallel squaring loop for bk_fe_sqr_n_inner (N=7 or N=9).
    First iteration uses bk_fe_sqr_body (handles arbitrary mag <= MUL_MAG);
    subsequent iterations keep limbs in locals with mag=1 bounds and compute
    each column into a single reused uint128_t q to avoid register spills."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    M = 2**R - 1
    TOPM = 2**TOP - 1
    # Verify mag=1 invariant: inputs a[0..N-2] <= M + 64, a[N-1] <= 2*TOPM (iter 1) or TOPM + 64 (iter >= 2).
    lim = [M + 64] * (N - 1) + [2 * TOPM]
    max_p = [0] * (2 * N - 1)
    for i in range(N):
        for j in range(i, N):
            max_p[i + j] += (2 if i < j else 1) * lim[i] * lim[j]
    assert all(v < 2**128 for v in max_p)
    assert all((v >> R) < 2**63 for v in max_p)
    max_h = [0] * N
    max_h[0] = min(max_p[N], M)
    for k in range(1, N - 1):
        max_h[k] = min(max_p[N + k], M) + (max_p[N + k - 1] >> R)
    max_h[N - 1] = max_p[2 * N - 2] >> R
    assert all(v < 2**64 for v in max_h)
    max_q = [max_p[k] + max_h[k] * fold for k in range(N)]
    assert all(v < 2**128 for v in max_q)
    assert all((v >> R) < 2**63 for v in max_q)
    max_s = [min(max_q[0], M)] + [min(max_q[k], M) + (max_q[k - 1] >> R) for k in range(1, N)]
    assert all(v < 2**64 for v in max_s)
    max_top = max_q[N - 1] >> R
    max_f = max_s[0] + max_top * fold + (max_s[N - 1] >> TOP) * c
    assert max_f < 2**128
    max_f1 = (max_f >> R) + M
    assert (max_f1 >> R) + (max_s[1] >> R) <= 64
    for k in range(2, N - 1):
        assert (max_s[k] >> R) <= 64

    def sum_tree(terms):
        if len(terms) == 1:
            return terms[0]
        mid = len(terms) // 2
        return "(%s + %s)" % (sum_tree(terms[:mid]), sum_tree(terms[mid:]))

    def col_expr(k):
        ts = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                ts.append("(uint128_t)d%d * a%d" % (i, j) if use_d else "(uint128_t)(a%d * 2) * a%d" % (i, j))
            elif i == j:
                ts.append("(uint128_t)a%d * a%d" % (i, i))
        return " + ".join(ts) if flat else sum_tree(ts)

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d" % i for i in range(N)) + ";")
    w("    int iter;")
    w("    if (n <= 0) return;")
    w("    bk_fe_sqr_body(r, r);")
    w("    if (n == 1) return;")
    w("    " + " ".join("a%d = r->n[%d];" % (i, i) for i in range(N)))
    w("    for (iter = 1; iter < n; iter++) {")
    if use_d:
        w("        uint64_t " + ", ".join("d%d = a%d * 2" % (i, i) for i in range(N - 1)) + ";")
    w("        uint64_t " + ", ".join("h%d" % i for i in range(N)) + ";")
    w("        uint64_t " + ", ".join("s%d" % i for i in range(N)) + ", top;")
    w("        uint128_t q, f;")
    w("        q = %s; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (col_expr(N), M, R))
    for k in range(1, N - 2):
        w("        q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(N + k), k, M, k + 1, R))
    w("        q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(2 * N - 2), N - 2, M, N - 1, R))
    if leaf_split:
        w('        __asm__ __volatile__("" : : : "memory");')
    w("        q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr(0), fold, M, R))
    for k in range(1, N - 1):
        w("        q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr(k), k, fold, k, M, k + 1, R))
    w("        q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr(N - 1), N - 1, fold, N - 1, M, R))
    w("        f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s%d >> %d) * 0x%xULL; s%d &= 0x%xULL;" % (fold, N - 1, TOP, c, N - 1, TOPM))
    w("        a0 = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); a1 = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("        a2 = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, N - 1):
        w("        a%d = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("        a%d = s%d + (s%d >> %d);" % (N - 1, N - 1, N - 2, R))
    w("    }")
    w("    " + " ".join("r->n[%d] = a%d;" % (i, i) for i in range(N)))
    return "\n".join(o)


def emit_sqr_n_inter(lay, K, c, fold):
    """Interleaved carry-free squaring loop for bk_fe_sqr_n_inner (N=7 or N=9):
    eliminates h0..h8 (9 regs -> 1 reg hc), cutting Clang 18 loop spills ~42%."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    M = 2**R - 1
    TOPM = 2**TOP - 1
    lim = [M + 64] * (N - 1) + [2 * TOPM]
    max_p = [0] * (2 * N - 1)
    for i in range(N):
        for j in range(i, N):
            max_p[i + j] += (2 if i < j else 1) * lim[i] * lim[j]
    assert all(v < 2**128 for v in max_p)
    max_h = [0] * N
    max_h[0] = min(max_p[N], M)
    for k in range(1, N - 1):
        max_h[k] = min(max_p[N + k], M) + (max_p[N + k - 1] >> R)
    max_h[N - 1] = max_p[2 * N - 2] >> R
    assert all(v < 2**64 for v in max_h)
    max_q = [max_p[k] + max_h[k] * fold for k in range(N)]
    assert all(v < 2**128 for v in max_q)
    max_s = [min(max_q[0], M)] + [min(max_q[k], M) + (max_q[k - 1] >> R) for k in range(1, N)]
    assert all(v < 2**64 for v in max_s)
    max_top = max_q[N - 1] >> R
    max_f = max_s[0] + max_top * fold + (max_s[N - 1] >> TOP) * c
    assert max_f < 2**128
    max_f1 = (max_f >> R) + M
    assert (max_f1 >> R) + (max_s[1] >> R) <= 64
    for k in range(2, N - 1):
        assert (max_s[k] >> R) <= 64

    def sum_tree(terms):
        if len(terms) == 1:
            return terms[0]
        mid = len(terms) // 2
        return "(%s + %s)" % (sum_tree(terms[:mid]), sum_tree(terms[mid:]))

    def col_expr(k):
        ts = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                ts.append("(uint128_t)(a%d * 2) * a%d" % (i, j))
            elif i == j:
                ts.append("(uint128_t)a%d * a%d" % (i, i))
        return sum_tree(ts)

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d" % i for i in range(N)) + ";")
    w("    int iter;")
    w("    if (n <= 0) return;")
    w("    bk_fe_sqr_body(r, r);")
    w("    if (n == 1) return;")
    w("    " + " ".join("a%d = r->n[%d];" % (i, i) for i in range(N)))
    w("    for (iter = 1; iter < n; iter++) {")
    w("        uint64_t h, hc, " + ", ".join("s%d" % i for i in range(N)) + ", top;")
    w("        uint128_t q, f;")
    w("        q = %s; h = (uint64_t)q & 0x%xULL; hc = (uint64_t)(q >> %d);" % (col_expr(N), M, R))
    w("        q = %s + (uint128_t)h * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr(0), fold, M, R))
    for k in range(1, N - 1):
        w("        q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(N + k), M, R))
        w("        q = %s + (uint128_t)h * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr(k), fold, k, M, k + 1, R))
    w("        q = %s + (uint128_t)hc * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr(N - 1), fold, N - 1, M, R))
    w("        f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s%d >> %d) * 0x%xULL; s%d &= 0x%xULL;" % (fold, N - 1, TOP, c, N - 1, TOPM))
    w("        a0 = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); a1 = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("        a2 = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, N - 1):
        w("        a%d = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("        a%d = s%d + (s%d >> %d);" % (N - 1, N - 1, N - 2, R))
    w("    }")
    w("    " + " ".join("r->n[%d] = a%d;" % (i, i) for i in range(N)))
    return "\n".join(o)


def check_field_layout_32(name, p, lay):
    """Asserts the limb bounds the 32-bit generic field code relies on."""
    N, R = lay["N"], lay["R"]
    K = p.bit_length()
    c = 2**K - p
    TOP = K - R * (N - 1)
    assert 0 < TOP <= R, (name, TOP)
    fold = (2 ** (R * N)) % p
    assert fold == c << (R * N - K)
    # Every limb of a magnitude-MAX_MAG element fits in 32 bits.
    assert 2 * MAX_MAG * (2**R - 1) < 2**32
    P = fe_limbs(lay, p)
    M, TOPM = 2**R - 1, 2**TOP - 1
    direct_ok = all(
        P[i] * 2 * (m + 1) >= 2 * m * (TOPM if i == N - 1 else M)
        for m in range(MAX_MAG) for i in range(N)
    )
    if direct_ok:
        neg_borrow = 0
    else:
        # Borrow (k - 1) from limb 1 to limb 0 in negate/sub/sub2 (needed when
        # p[0] is small relative to 2^R, as for bk511 at R=26).
        for m in range(MAX_MAG):
            k = 2 * (m + 1)
            b0 = P[0] * k + (k - 1) * (1 << R)
            b1 = P[1] * k - (k - 1)
            assert 2 * m * M <= b0 <= k * M < 2**32, (name, m, b0)
            assert 2 * m * M <= b1 <= k * M < 2**32, (name, m, b1)
            for i in range(2, N):
                lim_i = TOPM if i == N - 1 else M
                assert P[i] * k >= 2 * m * lim_i
        neg_borrow = 1
    return K, c, TOP, fold, neg_borrow


class Acc32:
    """Upper-bound tracker for a uint64_t accumulator plus optional carry
    uint64_t <name>_hi (weighted 2^R), used by emit_mulsqr_32."""

    def __init__(self, name, R, w):
        self.name = name
        self.hi_name = name + "_hi"
        self.R = R
        self.M = (1 << R) - 1
        self.w = w
        self.v = 0
        self.hi = 0
        self.hi_used = False

    def reset(self):
        self.w("    %s = 0;" % self.name)
        if self.hi > 0:
            self.w("    %s = 0;" % self.hi_name)
        self.v = 0
        self.hi = 0

    def maybe_flush(self, add_b):
        if self.v + add_b >= 2**64:
            assert add_b < 2**64 - self.M, "single term too large"
            self.hi_used = True
            if self.hi == 0:
                self.w("    %s = %s >> %d; %s &= 0x%xULL;" % (self.hi_name, self.name, self.R, self.name, self.M))
            else:
                self.w("    %s += %s >> %d; %s &= 0x%xULL;" % (self.hi_name, self.name, self.R, self.name, self.M))
            self.hi += self.v >> self.R
            assert self.hi < 2**64
            self.v = min(self.v, self.M)

    def add_expr(self, expr, b):
        self.maybe_flush(b)
        self.w("    %s += %s;" % (self.name, expr))
        self.v += b
        assert self.v < 2**64

    def extract_rshift(self):
        if self.hi > 0:
            self.w("    %s = (%s >> %d) + %s;" % (self.name, self.name, self.R, self.hi_name))
            self.v = (self.v >> self.R) + self.hi
            self.hi = 0
            assert self.v < 2**64
        else:
            self.w("    %s >>= %d;" % (self.name, self.R))
            self.v >>= self.R


def emit_mulsqr_32(lay, K, c_const, fold, sqr):
    """Straight-line C for 32-bit fe_mul / fe_sqr using only 32x32->64
    multiplies, with an upper-bound model verifying no uint64_t overflow for
    inputs of magnitude MUL_MAG."""
    N, R = lay["N"], lay["R"]
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    assert 0 < SHIFT and R + SHIFT <= 64
    assert fold == c_const << SHIFT
    lim = [2 * MUL_MAG * M] * (N - 1) + [2 * MUL_MAG * TOPM]
    assert all(2 * x < 2**32 for x in lim)

    body = []
    w = body.append

    def col(acc, k):
        lo = max(0, k - N + 1)
        hi = min(k, N - 1)
        if not sqr:
            for i in range(lo, hi + 1):
                acc.add_expr("(uint64_t)a%d * b->n[%d]" % (i, k - i), lim[i] * lim[k - i])
        else:
            for i in range(lo, hi + 1):
                j = k - i
                if i < j:
                    acc.add_expr("(uint64_t)(a%d * 2) * a%d" % (i, j), 2 * lim[i] * lim[j])
                elif i == j:
                    acc.add_expr("(uint64_t)a%d * a%d" % (i, i), lim[i] * lim[i])

    def fold_expr(var_expr):
        if fold >= 2**32 and c_const < 2**32:
            return "(((uint64_t)((uint32_t)%s & 0x%xUL) * 0x%xUL) << %d)" % (var_expr, M, c_const, SHIFT)
        return "(%s & 0x%xULL) * 0x%xULL" % (var_expr, M, fold)

    def fold_rem_expr(var_expr):
        if fold >= 2**32 and c_const < 2**32:
            return "(((uint64_t)(uint32_t)%s * 0x%xUL) << %d)" % (var_expr, c_const, SHIFT)
        return "%s * 0x%xULL" % (var_expr, fold)

    d = Acc32("d", R, w)
    cc = Acc32("c", R, w)
    d.reset()
    col(d, N - 2)
    cc.reset()
    col(cc, 2 * N - 2)
    d.add_expr(fold_expr("c"), min(cc.v, M) * fold)
    cc.extract_rshift()
    w("    tn2 = (uint32_t)d & 0x%xUL;" % M)
    d.extract_rshift()
    col(d, N - 1)
    assert cc.v * fold < 2**64
    if fold >= 2**32 and c_const < 2**32:
        assert cc.v < 2**32
    d.add_expr(fold_rem_expr("c"), cc.v * fold)
    w("    tn1 = (uint32_t)d & 0x%xUL;" % M)
    d.extract_rshift()
    w("    tx = tn1 >> %d;" % TOP)
    w("    tn1 &= 0x%xUL;" % TOPM)
    cc.reset()
    for j in range(N - 2):
        col(cc, j)
        col(d, N + j)
        if j == 0:
            w("    u = ((d & 0x%xULL) << %d) | tx;" % (M, SHIFT))
            d.extract_rshift()
            u_max = (M << SHIFT) | (2**SHIFT - 1)
            assert u_max * c_const < 2**64
            cc.add_expr("u * 0x%xULL" % c_const, u_max * c_const)
        else:
            cc.add_expr(fold_expr("d"), min(d.v, M) * fold)
            d.extract_rshift()
        w("    r->n[%d] = (uint32_t)c & 0x%xUL;" % (j, M))
        cc.extract_rshift()
    cc.add_expr(fold_expr("d"), min(d.v, M) * fold)
    d.extract_rshift()
    cc.add_expr("tn2", M)
    w("    r->n[%d] = (uint32_t)c & 0x%xUL;" % (N - 2, M))
    cc.extract_rshift()
    if d.v > 0:
        assert d.v * fold < 2**64
        if fold >= 2**32 and c_const < 2**32:
            assert d.v < 2**32
        cc.add_expr(fold_rem_expr("d"), d.v * fold)
    cc.add_expr("tn1", TOPM)
    if cc.v <= 2 * TOPM:
        out_top_excess = max(0, cc.v - TOPM)
        assert out_top_excess <= TOPM // 3, "32-bit top limb excess exceeds TOPM // 3"
        w("    r->n[%d] = (uint32_t)c;" % (N - 1))
    else:
        out_top_excess = 0
        tx_max = cc.v >> TOP
        assert tx_max < 2**32
        f0_max = M + tx_max * c_const
        assert f0_max < 2**64
        f1_max = M + (f0_max >> R)
        assert f1_max < 2**64
        assert M + (f1_max >> R) <= 2 * M, "top-fold carry exceeds magnitude 1"
        w("    tx = (uint32_t)(c >> %d);" % TOP)
        w("    r->n[%d] = (uint32_t)c & 0x%xUL;" % (N - 1, TOPM))
        w("    c = (uint64_t)r->n[0] + (uint64_t)tx * 0x%xULL;" % c_const)
        w("    r->n[0] = (uint32_t)c & 0x%xUL;" % M)
        w("    c = (c >> %d) + r->n[1];" % R)
        w("    r->n[1] = (uint32_t)c & 0x%xUL;" % M)
        w("    r->n[2] += (uint32_t)(c >> %d);" % R)

    decls = []
    for i in range(N):
        decls.append("    uint32_t a%d = a->n[%d];" % (i, i))
    decls.append("    uint32_t tn2, tn1, tx;")
    u64s = ["c", "d", "u"]
    if cc.hi_used:
        u64s.append("c_hi")
    if d.hi_used:
        u64s.append("d_hi")
    decls.append("    uint64_t " + ", ".join(u64s) + ";")
    return "\n".join(decls + body), out_top_excess


def _mul_col_32(a_arr, b_arr, n, k, is_sqr=False):
    terms = []
    for i in range(n):
        j = k - i
        if 0 <= j < n:
            if is_sqr:
                if i < j:
                    terms.append("(uint64_t)(%s[%d] * 2) * %s[%d]" % (a_arr, i, a_arr, j))
                elif i == j:
                    terms.append("(uint64_t)%s[%d] * %s[%d]" % (a_arr, i, a_arr, i))
            else:
                terms.append("(uint64_t)%s[%d] * %s[%d]" % (a_arr, i, b_arr, j))
    return " + ".join(terms)


def _mul5_arr_32(pa, pb_arr, pb_off, k):
    return " + ".join(
        "(uint64_t)%s%d * %s[%d]" % (pa, i, pb_arr, pb_off + k - i)
        for i in range(5) if 0 <= k - i < 5
    )


def emit_mul_low_32_20(lay, K, c_const, fold, top_excess=256):
    """Streaming 2x2 Karatsuba low-magnitude multiplication for 20x26 bk511:
    225 product muls + 20 32x32->64 fold muls (vs 421 schoolbook), using
    two parallel carry accumulators (c, d), no mid[19] array, and write-once
    lo[19] / hi[19] blocks with 5-limb inner register scopes.
    Asserts both low-mag regimes:
      (1) a <= M+256, a_top <= 2*TOPM; b <= 15*M+256, b_top <= 15*TOPM+256
      (2) a <= 5*M/2+256, a_top <= 5*TOPM/2+256; b <= 5*M+768, b_top <= 5*TOPM+3*top_excess"""
    N, R = lay["N"], lay["R"]
    assert N == 20 and R == 26
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    assert c_const < 2**32 and fold == (c_const << SHIFT)
    for la, lb, lat, lbt in (
        (M + 256, 15 * M + 256, 2 * TOPM, 15 * TOPM + 256),
        ((5 * M) // 2 + 256, 5 * M + 768, (5 * TOPM) // 2 + 256, 5 * TOPM + 3 * top_excess),
    ):
        assert 4 * la < 2**32 and 4 * lb < 2**32
        assert 5 * (4 * la) * (4 * lb) < 2**64
        p_max = 20 * la * lb
        d_max = p_max + (p_max >> R) + 1
        assert d_max < 2**64
        c_max = p_max + (M * fold) + (p_max >> R) + (M * fold >> R) + 1
        assert c_max < 2**64
        d_end = (lat * lbt + (d_max >> R)) >> R
        assert d_end < 2**32 and d_end * fold < 2**64
        c19 = p_max + d_end * fold + (c_max >> R)
        assert c19 < 2**64
        u1 = (c19 >> TOP) >> R
        assert u1 < 2**32
        f0 = M + M * c_const
        f1 = (f0 >> R) + M + u1 * c_const
        assert f0 < 2**64 and f1 < 2**64
        assert M + ((M + (f1 >> R)) >> R) <= M + 2

    o = []
    w = o.append

    def emit_mul10_clean(dst, a_arr, b_arr, off):
        w("    {")
        w("        uint64_t l5, l6, l7, l8, h0, h1, h2, h3;")
        w("        {")
        w("            uint32_t " + ", ".join("x%d = %s[%d]" % (i, a_arr, off + i) for i in range(5)) + ";")
        for k in range(5):
            w("            %s[%d] = %s;" % (dst, k, _mul5_arr_32("x", b_arr, off, k)))
        for k in range(5, 9):
            w("            l%d = %s;" % (k, _mul5_arr_32("x", b_arr, off, k)))
        w("        }")
        w("        {")
        w("            uint32_t " + ", ".join("x%d = %s[%d]" % (i, a_arr, off + 5 + i) for i in range(5)) + ";")
        for k in range(4):
            w("            h%d = %s;" % (k, _mul5_arr_32("x", b_arr, off + 5, k)))
        for k in range(4, 9):
            w("            %s[%d] = %s;" % (dst, 10 + k, _mul5_arr_32("x", b_arr, off + 5, k)))
        w("        }")
        w("        {")
        w("            uint32_t " + ", ".join("s%d = %s[%d] + %s[%d]" % (i, a_arr, off + i, a_arr, off + 5 + i) for i in range(5)) + ";")
        w("            uint32_t t[5];")
        for i in range(5):
            w("            t[%d] = %s[%d] + %s[%d];" % (i, b_arr, off + i, b_arr, off + 5 + i))
        for k in range(4):
            w("            %s[%d] = l%d + ((%s) - %s[%d] - h%d);" % (dst, 5 + k, 5 + k, _mul5_arr_32("s", "t", 0, k), dst, k, k))
        w("            %s[9] = (%s) - %s[4] - %s[14];" % (dst, _mul5_arr_32("s", "t", 0, 4), dst, dst))
        for k in range(4):
            w("            %s[%d] = h%d + ((%s) - l%d - %s[%d]);" % (dst, 10 + k, k, _mul5_arr_32("s", "t", 0, 5 + k), 5 + k, dst, 15 + k))
        w("        }")
        w("    }")

    w("    uint64_t lo[19], hi[19], ml[9], mh[9], c = 0, d = 0;")
    w("    uint32_t t0, t1, t2, u0, u1;")
    emit_mul10_clean("lo", "a->n", "b->n", 0)
    emit_mul10_clean("hi", "a->n", "b->n", 10)
    w("    {")
    w("        uint32_t sa[10], sb[10];")
    for i in range(10):
        w("        sa[%d] = a->n[%d] + a->n[%d]; sb[%d] = b->n[%d] + b->n[%d];" % (i, i, 10 + i, i, i, 10 + i))
    w("        {")
    w("            uint32_t x0 = sa[0], x1 = sa[1], x2 = sa[2], x3 = sa[3], x4 = sa[4];")
    for k in range(9):
        w("            ml[%d] = %s;" % (k, _mul5_arr_32("x", "sb", 0, k)))
    w("        }")
    w("        {")
    w("            uint32_t x0 = sa[5], x1 = sa[6], x2 = sa[7], x3 = sa[8], x4 = sa[9];")
    for k in range(9):
        w("            mh[%d] = %s;" % (k, _mul5_arr_32("x", "sb", 5, k)))
    w("        }")
    w("        {")
    w("            uint32_t wa0 = sa[0] + sa[5], wa1 = sa[1] + sa[6], wa2 = sa[2] + sa[7], wa3 = sa[3] + sa[8], wa4 = sa[4] + sa[9];")
    w("            uint32_t wb[5];")
    for i in range(5):
        w("            wb[%d] = sb[%d] + sb[%d];" % (i, i, i + 5))

    def mmid_expr(k):
        if k < 5:
            return "ml[%d]" % k
        if k < 9:
            return "(ml[%d] + ((%s) - ml[%d] - mh[%d]))" % (k, _mul5_arr_32("wa", "wb", 0, k - 5), k - 5, k - 5)
        if k == 9:
            return "((%s) - ml[4] - mh[4])" % _mul5_arr_32("wa", "wb", 0, 4)
        if k < 14:
            return "(mh[%d] + ((%s) - ml[%d] - mh[%d]))" % (k - 10, _mul5_arr_32("wa", "wb", 0, k - 5), k - 5, k - 5)
        return "mh[%d]" % (k - 10)

    for j in range(19):
        ph = ("hi[%d] + (%s - lo[%d] - hi[%d])" % (j, mmid_expr(10 + j), 10 + j, 10 + j)) if j < 9 else ("hi[%d]" % j)
        pl = ("lo[%d]" % j) if j < 10 else ("lo[%d] + (%s - lo[%d] - hi[%d])" % (j, mmid_expr(j - 10), j - 10, j - 10))
        w("            d += %s;" % ph)
        w("            c += %s + (((uint64_t)((uint32_t)d & 0x%xUL) * 0x%xUL) << %d);" % (pl, M, c_const, SHIFT))
        w("            d >>= %d;" % R)
        if j < 3:
            w("            t%d = (uint32_t)c & 0x%xUL; c >>= %d;" % (j, M, R))
        else:
            w("            r->n[%d] = (uint32_t)c & 0x%xUL; c >>= %d;" % (j, M, R))
    w("            c += (%s - lo[9] - hi[9]) + (((uint64_t)(uint32_t)d * 0x%xUL) << %d);" % (mmid_expr(9), c_const, SHIFT))
    w("        }")
    w("    }")
    w("    r->n[19] = (uint32_t)c & 0x%xUL; c >>= %d;" % (TOPM, TOP))
    w("    u0 = (uint32_t)c & 0x%xUL; u1 = (uint32_t)(c >> %d);" % (M, R))
    w("    c = (uint64_t)t0 + (uint64_t)u0 * 0x%xUL; r->n[0] = (uint32_t)c & 0x%xUL;" % (c_const, M))
    w("    c = (c >> %d) + t1 + (uint64_t)u1 * 0x%xUL; r->n[1] = (uint32_t)c & 0x%xUL;" % (R, c_const, M))
    w("    c = (c >> %d) + t2; r->n[2] = (uint32_t)c & 0x%xUL; r->n[3] += (uint32_t)(c >> %d);" % (R, M, R))
    return "\n".join(o)


def _sqr10_5reg_32(p, arr, off, k):
    terms = []
    for i in range(10):
        j = k - i
        if 0 <= j < 10:
            ai = "%s%d" % (p, i) if i < 5 else "%s[%d]" % (arr, off + i)
            aj = "%s%d" % (p, j) if j < 5 else "%s[%d]" % (arr, off + j)
            if i < j:
                terms.append("(uint64_t)(%s * 2) * %s" % (ai, aj))
            elif i == j:
                terms.append("(uint64_t)%s * %s" % (ai, ai))
    return " + ".join(terms)


def emit_sqr_low_32_20(lay, K, c_const, fold):
    """Streaming 2-way Karatsuba low-magnitude squaring for 20x26 bk511
    (165 product muls + 20 32x32->64 fold muls, vs 231 schoolbook). Keeps only
    5 limbs in register locals per half (avoiding x0..x9 / 2*x0..2*x8 register
    spills) and streams mid directly into the (c, d) reducer (no mid[19] or
    p[39] array). Asserts a <= 3*M+256, a_top <= 4*TOPM."""
    N, R = lay["N"], lay["R"]
    assert N == 20 and R == 26
    TOP = K - R * (N - 1)
    SHIFT = R * N - K
    M = 2**R - 1
    TOPM = 2**TOP - 1
    assert c_const < 2**32 and fold == (c_const << SHIFT)
    la, lat = 3 * M + 256, 4 * TOPM
    assert 4 * la < 2**32  # 2 * (a_lo + a_hi) fits in uint32_t
    assert 10 * (2 * la) * (2 * la) < 2**64
    p_max = 20 * la * la
    assert p_max + M * fold + (p_max >> R) + (M * fold >> R) + 1 < 2**64
    d_end = (lat * lat + (p_max >> R)) >> R
    assert d_end < 2**32 and d_end * fold < 2**64

    o = []
    w = o.append
    w("    uint64_t lo[19], hi[19], c = 0, d = 0;")
    w("    uint32_t s[10], t0, t1, t2, u0, u1;")
    w("    {")
    w("        uint32_t " + ", ".join("x%d = a->n[%d]" % (i, i) for i in range(5)) + ";")
    for k in range(19):
        w("        lo[%d] = %s;" % (k, _sqr10_5reg_32("x", "a->n", 0, k)))
    w("    }")
    w("    {")
    w("        uint32_t " + ", ".join("x%d = a->n[%d]" % (i, 10 + i) for i in range(5)) + ";")
    for k in range(19):
        w("        hi[%d] = %s;" % (k, _sqr10_5reg_32("x", "a->n", 10, k)))
    w("    }")
    for i in range(5, 10):
        w("    s[%d] = a->n[%d] + a->n[%d];" % (i, i, 10 + i))
    w("    {")
    w("        uint32_t " + ", ".join("s%d = a->n[%d] + a->n[%d]" % (i, i, 10 + i) for i in range(5)) + ";")
    for j in range(19):
        if j < 9:
            w("        d += hi[%d] + ((%s) - lo[%d] - hi[%d]);" % (j, _sqr10_5reg_32("s", "s", 0, 10 + j), 10 + j, 10 + j))
        else:
            w("        d += hi[%d];" % j)
        if j < 10:
            w("        c += lo[%d] + (((uint64_t)((uint32_t)d & 0x%xUL) * 0x%xUL) << %d);" % (j, M, c_const, SHIFT))
        else:
            w("        c += lo[%d] + ((%s) - lo[%d] - hi[%d]) + (((uint64_t)((uint32_t)d & 0x%xUL) * 0x%xUL) << %d);" % (
                j, _sqr10_5reg_32("s", "s", 0, j - 10), j - 10, j - 10, M, c_const, SHIFT))
        w("        d >>= %d;" % R)
        if j < 3:
            w("        t%d = (uint32_t)c & 0x%xUL; c >>= %d;" % (j, M, R))
        else:
            w("        r->n[%d] = (uint32_t)c & 0x%xUL; c >>= %d;" % (j, M, R))
    w("        c += ((%s) - lo[9] - hi[9]) + (((uint64_t)(uint32_t)d * 0x%xUL) << %d);" % (_sqr10_5reg_32("s", "s", 0, 9), c_const, SHIFT))
    w("    }")
    w("    r->n[19] = (uint32_t)c & 0x%xUL; c >>= %d;" % (TOPM, TOP))
    w("    u0 = (uint32_t)c & 0x%xUL; u1 = (uint32_t)(c >> %d);" % (M, R))
    w("    c = (uint64_t)t0 + (uint64_t)u0 * 0x%xUL; r->n[0] = (uint32_t)c & 0x%xUL;" % (c_const, M))
    w("    c = (c >> %d) + t1 + (uint64_t)u1 * 0x%xUL; r->n[1] = (uint32_t)c & 0x%xUL;" % (R, c_const, M))
    w("    c = (c >> %d) + t2; r->n[2] = (uint32_t)c & 0x%xUL; r->n[3] += (uint32_t)(c >> %d);" % (R, M, R))
    return "\n".join(o)


def emit_mul_low_32_15(lay, K, c_const, fold, top_excess=256):
    """3-way Karatsuba low-magnitude multiplication for 15x26 bk383 (15 = 5+5+5,
    150 product muls + 15 32x32->64 fold muls, vs 241 schoolbook)."""
    N, R = lay["N"], lay["R"]
    assert N == 15 and R == 26
    TOP = K - R * (N - 1)
    M = 2**R - 1
    TOPM = 2**TOP - 1
    assert fold < 2**32 and c_const < 2**32
    for la, lb, lat, lbt in (
        (M + 256, 15 * M + 256, 2 * TOPM, 15 * TOPM + 256),
        ((5 * M) // 2 + 256, 5 * M + 768, (5 * TOPM) // 2 + 256, 5 * TOPM + 3 * top_excess),
    ):
        assert 2 * la < 2**32 and 2 * lb < 2**32
        assert 5 * (2 * la) * (2 * lb) < 2**64
        p_max = 15 * la * lb
        assert p_max + M * fold + (p_max >> R) + (M * fold >> R) + 1 < 2**64
        d_end = (lat * lbt + (p_max >> R)) >> R
        assert d_end < 2**32 and d_end * fold < 2**64

    o = []
    w = o.append
    w("    const uint32_t *a0 = a->n, *a1 = a->n + 5, *a2 = a->n + 10;")
    w("    const uint32_t *b0 = b->n, *b1 = b->n + 5, *b2 = b->n + 10;")
    w("    uint32_t a01[5], a02[5], a12[5], b01[5], b02[5], b12[5], t0, t1, t2, u0, u1;")
    w("    uint64_t p[29], c = 0, d = 0, u0_, u1_, u2_;")
    for i in range(5):
        w("    a01[%d] = a0[%d] + a1[%d]; a02[%d] = a0[%d] + a2[%d]; a12[%d] = a1[%d] + a2[%d];" % (i, i, i, i, i, i, i, i, i))
    for i in range(5):
        w("    b01[%d] = b0[%d] + b1[%d]; b02[%d] = b0[%d] + b2[%d]; b12[%d] = b1[%d] + b2[%d];" % (i, i, i, i, i, i, i, i, i))
    for k in range(5):
        w("    u0_ = %s; p[%d] = u0_;" % (_mul_col_32("a0", "b0", 5, k, False), k))
        w("    u1_ = %s;" % _mul_col_32("a1", "b1", 5, k, False))
        w("    p[%d] = %s - u0_ - u1_;" % (5 + k, _mul_col_32("a01", "b01", 5, k, False)))
        w("    u2_ = %s; p[%d] = u2_;" % (_mul_col_32("a2", "b2", 5, k, False), 20 + k))
        w("    p[%d] = u1_ + (%s - u0_ - u2_);" % (10 + k, _mul_col_32("a02", "b02", 5, k, False)))
        w("    p[%d] = %s - u1_ - u2_;" % (15 + k, _mul_col_32("a12", "b12", 5, k, False)))
    for k in range(5, 9):
        j = k - 5
        w("    u0_ = %s; p[%d] += u0_;" % (_mul_col_32("a0", "b0", 5, k, False), 5 + j))
        w("    u1_ = %s;" % _mul_col_32("a1", "b1", 5, k, False))
        w("    p[%d] += %s - u0_ - u1_;" % (10 + j, _mul_col_32("a01", "b01", 5, k, False)))
        w("    u2_ = %s; p[%d] = u2_;" % (_mul_col_32("a2", "b2", 5, k, False), 25 + j))
        w("    p[%d] += u1_ + (%s - u0_ - u2_);" % (15 + j, _mul_col_32("a02", "b02", 5, k, False)))
        w("    p[%d] += %s - u1_ - u2_;" % (20 + j, _mul_col_32("a12", "b12", 5, k, False)))
    for j in range(14):
        w("    d += p[%d];" % (15 + j))
        w("    c += p[%d] + (uint64_t)((uint32_t)d & 0x%xUL) * 0x%xUL;" % (j, M, fold))
        w("    d >>= %d;" % R)
        if j < 3:
            w("    t%d = (uint32_t)c & 0x%xUL; c >>= %d;" % (j, M, R))
        else:
            w("    r->n[%d] = (uint32_t)c & 0x%xUL; c >>= %d;" % (j, M, R))
    w("    c += p[14] + (uint64_t)(uint32_t)d * 0x%xUL;" % fold)
    w("    r->n[14] = (uint32_t)c & 0x%xUL; c >>= %d;" % (TOPM, TOP))
    w("    u0 = (uint32_t)c & 0x%xUL; u1 = (uint32_t)(c >> %d);" % (M, R))
    w("    c = (uint64_t)t0 + (uint64_t)u0 * 0x%xUL; r->n[0] = (uint32_t)c & 0x%xUL;" % (c_const, M))
    w("    c = (c >> %d) + t1 + (uint64_t)u1 * 0x%xUL; r->n[1] = (uint32_t)c & 0x%xUL;" % (R, c_const, M))
    w("    c = (c >> %d) + t2; r->n[2] = (uint32_t)c & 0x%xUL; r->n[3] += (uint32_t)(c >> %d);" % (R, M, R))
    return "\n".join(o)


def emit_field_mul_header(name, lay, lay32, p):
    K = p.bit_length()
    c = 2**K - p
    fold = (2 ** (lay["R"] * lay["N"])) % p
    fold32 = (2 ** (lay32["R"] * lay32["N"])) % p
    sqr_body, sqr_top_excess = emit_mulsqr(lay, K, c, fold, True)
    mul_school_body, mul_top_excess = emit_mulsqr(lay, K, c, fold, False)
    top_excess64 = max(256, sqr_top_excess, mul_top_excess)
    mul32_body, mul32_top_excess = emit_mulsqr_32(lay32, K, c, fold32, False)
    sqr32_body, sqr32_top_excess = emit_mulsqr_32(lay32, K, c, fold32, True)
    top_excess32 = max(256, mul32_top_excess, sqr32_top_excess)
    sqr_n_loop = "    int i;\n    for (i = 0; i < n; i++) {\n        bk_fe_sqr_body(r, r);\n    }"
    if lay["N"] == 9:
        mul_body = "\n".join([
            "#if defined(SECP256K1_INT128_NATIVE)",
            "#if defined(__APPLE__) && defined(__aarch64__)",
            emit_mul_kara3x3_9reg(lay, K, c, fold),
            "#elif defined(__aarch64__)",
            emit_mul_kara3_9reg(lay, K, c, fold),
            "#else",
            emit_mul_kara3_compact(lay, K, c, fold),
            "#endif",
            "#elif defined(SECP256K1_INT128_STRUCT)",
            emit_mul_kara3_9_struct(lay, K, c, fold),
            "#else",
            "#error \"64-bit bk511 field mul requires SECP256K1_INT128_NATIVE or SECP256K1_INT128_STRUCT\"",
            "#endif",
        ])
        sqr_inner_body = "    bk_fe_sqr_body(r, a);"
        mul_low_block = [
            "#if defined(SECP256K1_INT128_NATIVE)",
            "#define BK_FE_HAS_MUL_LOW 1",
            "static void bk_fe_mul_low_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
            "#if defined(__aarch64__) && defined(__clang__) && !defined(__APPLE__)",
            emit_mul_kara3_lowpar(lay, K, c, fold, serial_s=False, leaf_split=3, kill_m2=True, top_excess=top_excess64),
            "#elif defined(__aarch64__)",
            emit_mul_kara3_lowpar(lay, K, c, fold, serial_s=False, top_excess=top_excess64),
            "#else",
            emit_mul_kara3_lowpar(lay, K, c, fold, serial_s=True, top_excess=top_excess64),
            "#endif",
            "}",
            "#endif",
            "",
        ]
        sqr_low_block = mul_low_block + [
            "#if defined(SECP256K1_INT128_NATIVE) && defined(__aarch64__)",
            "#define BK_FE_HAS_SQR_LOW 1",
            "static void bk_fe_sqr_low_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
            "#if defined(__clang__) && !defined(__APPLE__)",
            emit_sqr_low(lay, K, c, fold, flat=True, early_store=True),
            "#else",
            emit_sqr_low(lay, K, c, fold, flat=False),
            "#endif",
            "}",
            "#endif",
            "",
        ]
    elif lay["N"] == 7:
        mul_body = mul_school_body
        sqr_inner_body = "    bk_fe_sqr_body(r, a);"
        sqr_low_block = [
            "#if defined(SECP256K1_INT128_NATIVE) && defined(__aarch64__)",
            "#define BK_FE_HAS_SQR_LOW 1",
            "static void bk_fe_sqr_low_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
            emit_sqr_low(lay, K, c, fold, flat=False),
            "}",
            "#endif",
            "",
        ]
    else:
        mul_body = mul_school_body
        sqr_inner_body = "    bk_fe_sqr_body(r, a);"
        sqr_low_block = []
    if lay["N"] in (7, 9):
        sqr_n_body = "\n".join([
            "#if defined(SECP256K1_INT128_NATIVE) && !defined(__x86_64__) && !defined(_M_X64)",
            "#if defined(__clang__) && !defined(__APPLE__)",
            emit_sqr_n_inter(lay, K, c, fold),
            "#else",
            emit_sqr_n_lowspill(lay, K, c, fold, use_d=False, flat=False),
            "#endif",
            "#else",
            sqr_n_loop,
            "#endif",
        ])
    else:
        sqr_n_body = sqr_n_loop
    if lay32["N"] == 20:
        low32_block = [
            "#define BK_FE_HAS_MUL_LOW 1",
            "static void bk_fe_mul_low_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
            emit_mul_low_32_20(lay32, K, c, fold32, top_excess=top_excess32),
            "}",
            "",
            "#define BK_FE_HAS_SQR_LOW 1",
            "SECP256K1_FORCE_INLINE static void bk_fe_sqr_low_body(secp256k1_fe *r, const secp256k1_fe *a) {",
            emit_sqr_low_32_20(lay32, K, c, fold32),
            "}",
            "",
            "static void bk_fe_sqr_low_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
            "    bk_fe_sqr_low_body(r, a);",
            "}",
            "",
        ]
        sqr_n32_call = "        bk_fe_sqr_low_body(&t, &t);"
    elif lay32["N"] == 15:
        low32_block = [
            "#define BK_FE_HAS_MUL_LOW 1",
            "static void bk_fe_mul_low_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
            emit_mul_low_32_15(lay32, K, c, fold32, top_excess=top_excess32),
            "}",
            "",
            "SECP256K1_FORCE_INLINE static void bk_fe_sqr_32_body(secp256k1_fe *r, const secp256k1_fe *a) {",
            sqr32_body,
            "}",
            "",
        ]
        sqr_n32_call = "        bk_fe_sqr_32_body(&t, &t);"
    else:
        low32_block = []
        sqr_n32_call = "        bk_fe_sqr_inner(&t, &t);"
    o = ["/* Generated by bk/tools/gen_curve.py. Do not edit. */",
         "/* Straight-line fe_mul / fe_sqr for %s (%dx%d / 32-bit %dx%d). */" % (
             name, lay["N"], lay["R"], lay32["N"], lay32["R"]),
         "#ifndef BK_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "#define BK_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "",
         "#if defined(SECP256K1_WIDEMUL_INT64)",
         "",
         "static void bk_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
         mul32_body,
         "}",
         "",
         "static void bk_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr32_body,
         "}",
         ""] + low32_block + [
         "static void bk_fe_sqr_n_inner(secp256k1_fe *r, int n) {",
         "    secp256k1_fe t = *r;",
         "    int i;",
         "    for (i = 0; i < n; i++) {",
         sqr_n32_call,
         "    }",
         "    *r = t;",
         "}",
         "",
         "#else",
         "",
         "static void bk_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
         mul_body,
         "}",
         "",
         "SECP256K1_FORCE_INLINE static void bk_fe_sqr_body(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr_body,
         "}",
         "",
         "static void bk_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         sqr_inner_body,
         "}",
         ""] + sqr_low_block + [
         "static void bk_fe_sqr_n_inner(secp256k1_fe *r, int n) {",
         sqr_n_body,
         "}",
         "",
         "#endif",
         "",
         "#endif"]
    return "\n".join(o) + "\n"


def pow_schedule(e):
    """Splits e as (2^m - 1) * 2^t + low with low < 2^t and t minimal."""
    bl = e.bit_length()
    t = 0
    for i in range(bl):
        if not (e >> i) & 1:
            t = i + 1
    m = bl - t
    low = e & ((1 << t) - 1)
    assert ((2**m - 1) << t) + low == e and m > 0
    return m, t, low


def signed62(v, limbs):
    out = []
    for _ in range(limbs):
        out.append(v & ((1 << 62) - 1))
        v >>= 62
    assert v == 0
    return out


def signed30(v, limbs):
    out = []
    for _ in range(limbs):
        out.append(v & ((1 << 30) - 1))
        v >>= 30
    assert v == 0
    return out


def glv_checks(C, g):
    n = C.n
    assert (g["a1"] + g["b1"] * C.lam) % n == 0
    assert (g["a2"] + g["b2"] * C.lam) % n == 0
    assert g["a1"] > 0 and g["b1"] < 0 and g["a2"] == -g["b1"] and g["b2"] > 0
    assert g["a1"] * g["a1"] - g["a1"] * g["b1"] + g["b1"] * g["b1"] == n
    det = g["a1"] * g["b2"] - g["a2"] * g["b1"]
    assert abs(det) == n
    shift = g["shift"]
    # Recompute g1, g2 as round(2^shift * b2 / n) and round(2^shift * (-b1) / n).
    assert g["g1"] == (2**shift * g["b2"] + n // 2) // n
    assert g["g2"] == (2**shift * -g["b1"] + n // 2) // n
    eps = Fraction(n, 1 << shift)
    half_plus_eps = Fraction(1, 2) + eps
    b_k1 = math.floor((abs(g["a1"]) + abs(g["a2"])) * half_plus_eps) + 2
    b_k2 = math.floor((abs(g["b1"]) + abs(g["b2"])) * half_plus_eps) + 2
    half_bits = max(b_k1.bit_length(), b_k2.bit_length())
    minus_b1 = -g["b1"] % n
    minus_b2 = -g["b2"] % n
    minus_lam = -C.lam % n
    rng = random.Random(1)
    worst = 0
    for i in range(20000):
        k = rng.randrange(n) if i > 2 else [0, 1, n - 1][i]
        c1 = (k * g["g1"] + (1 << (shift - 1))) >> shift
        c2 = (k * g["g2"] + (1 << (shift - 1))) >> shift
        r2 = (c1 * minus_b1 + c2 * minus_b2) % n
        r1 = (k + r2 * minus_lam) % n
        assert (r1 + r2 * C.lam) % n == k
        for r in (r1, r2):
            mag = r if r < n // 2 else n - r
            worst = max(worst, mag.bit_length())
    assert worst <= half_bits, (worst, half_bits)
    return half_bits, minus_b1, minus_b2, minus_lam


def is_probable_prime(m):
    """20-base deterministic Miller-Rabin check (full ECPP certs live in bip-bk-curves/certs/)."""
    if m <= 3 or (m & 1) == 0:
        return False
    d_mr, s_mr = m - 1, 0
    while (d_mr & 1) == 0:
        d_mr >>= 1
        s_mr += 1
    for base in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71):
        x_mr = pow(base, d_mr, m)
        if x_mr != 1 and x_mr != m - 1:
            for _ in range(s_mr - 1):
                x_mr = (x_mr * x_mr) % m
                if x_mr == m - 1:
                    break
            else:
                return False
    return True


def gen(name, C, lay, lay32, glv):
    p = C.p
    assert is_probable_prime(p), "field modulus p failed Miller-Rabin primality test"
    K, c, TOP, fold = check_field_layout(name, p, lay)
    K32, c32, TOP32, fold32, neg_borrow32 = check_field_layout_32(name, p, lay32)
    assert K == K32 and c == c32
    _, sqr_top_excess = emit_mulsqr(lay, K, c, fold, True)
    _, mul_top_excess = emit_mulsqr(lay, K, c, fold, False)
    top_excess64 = max(256, sqr_top_excess, mul_top_excess)
    _, sqr32_top_excess = emit_mulsqr_32(lay32, K32, c32, fold32, True)
    _, mul32_top_excess = emit_mulsqr_32(lay32, K32, c32, fold32, False)
    top_excess32 = max(256, sqr32_top_excess, mul32_top_excess)
    assert top_excess32 <= (2**TOP32 - 1) // 3, "32-bit BK_FE_FRESH_TOP_EXCESS exceeds TOPM // 3"
    N, R = lay["N"], lay["R"]
    N32, R32 = lay32["N"], lay32["R"]
    fe_bytes = C.size
    fe_words = (K + 63) // 64
    fe_words32 = (K + 31) // 32
    P_limbs = fe_limbs(lay, p)
    P_limbs32 = fe_limbs(lay32, p)
    o = []
    w = o.append
    guard = "BK_CURVE_%s_H" % name.upper()
    w("/* Generated by bk/tools/gen_curve.py. Do not edit. */")
    w("#ifndef %s" % guard)
    w("#define %s" % guard)
    w("")
    w("#define BK_FE_K %d" % K)
    w("#define BK_FE_C 0x%xULL" % c)
    w("#define BK_FE_BYTES %d" % fe_bytes)
    p_bytes = p.to_bytes(fe_bytes, "big")
    w("#define BK_FE_P_BYTES { " + ", ".join("0x%02x" % b for b in p_bytes) + " }")
    w("")
    # Proven upper bound on half-delta divsteps for 0 <= g <= f <= 2^K:
    # floor((45907 * K + 26313) / 19929) from sipa/safegcd-bounds/genproofhd.md
    # (proven by convex-hull analysis). Exact convex-hull thresholds from
    # sipa/safegcd-bounds/half_delta_output.txt:
    #   K=256:  590 (exact threshold 2^256.010, matches upstream libsecp256k1)
    #   K=383:  883 (exact threshold 2^383.190; 15*59 = 885, 30*30 = 900)
    #   K=511: 1178 (exact threshold 2^511.262; 20*59 = 1180, 40*30 = 1200)
    hd_bound = 590 if K == 256 else (45907 * K + 26313) // 19929
    ct_iters32 = (hd_bound + 29) // 30
    ct_iters64 = (hd_bound + 58) // 59
    assert ct_iters32 * 30 >= hd_bound and ct_iters64 * 59 >= hd_bound
    w("#if defined(SECP256K1_WIDEMUL_INT64)")
    w("#define BK_FE_N %d" % N32)
    w("#define BK_FE_R %d" % R32)
    w("#define BK_FE_TOP %d" % TOP32)
    w("#define BK_FE_FRESH_TOP_EXCESS %dUL" % top_excess32)
    w("#define BK_FE_FOLD 0x%xULL /* 2^(R*N) mod p */" % fold32)
    w("#define BK_FE_WORDS %d" % fe_words32)
    w("#define BK_FE_NEG_BORROW %d" % neg_borrow32)
    w("#define BK_FE_P_LIMBS %s" % c_array(P_limbs32, "0x%08xUL"))
    limbs30 = (K + 2 + 29) // 30
    if 30 * (limbs30 - 1) + 29 < K + 2:
        limbs30 += 1
    w("#define BK_MODINV32_LIMBS %d" % limbs30)
    w("#define BK_MODINV32_P %s" % c_array(signed30(p, limbs30), "0x%08xL"))
    w("#define BK_MODINV32_P_INV30 0x%08xUL" % (pow(p, -1, 2**30)))
    w("/* Proven safegcd-bounds half-delta bound: %d divsteps (%d * 30 = %d). */" % (hd_bound, ct_iters32, ct_iters32 * 30))
    w("#define BK_MODINV32_CT_ITERS %d" % ct_iters32)
    w("#define BK_MODINV32_MAX_ITERS %d" % ((3 * K) // 30 + 3))
    w("#else")
    w("#define BK_FE_N %d" % N)
    w("#define BK_FE_R %d" % R)
    w("#define BK_FE_TOP %d" % TOP)
    w("#define BK_FE_FRESH_TOP_EXCESS %dULL" % top_excess64)
    w("#define BK_FE_FOLD 0x%xULL /* 2^(R*N) mod p */" % fold)
    w("#define BK_FE_WORDS %d" % fe_words)
    w("#define BK_FE_P_LIMBS %s" % c_array(P_limbs))
    limbs = (K + 2 + 61) // 62
    if 62 * (limbs - 1) + 61 < K + 2:
        limbs += 1
    w("#define BK_MODINV64_LIMBS %d" % limbs)
    w("#define BK_MODINV64_P %s" % c_array(signed62(p, limbs)))
    w("#define BK_MODINV64_P_INV62 0x%016xULL" % (pow(p, -1, 2**62)))
    w("/* Proven safegcd-bounds half-delta bound: %d divsteps (%d * 59 = %d). */" % (hd_bound, ct_iters64, ct_iters64 * 59))
    w("#define BK_MODINV64_CT_ITERS %d" % ct_iters64)
    w("#define BK_MODINV64_MAX_ITERS %d" % ((3 * K) // 62 + 2))
    w("#endif")
    w("")
    for label, e in (("SQRT", (p + 1) // 4), ("LEGENDRE", (p - 1) // 2)):
        m, t, low = pow_schedule(e)
        w("#define BK_FE_POW_%s_ONES %d" % (label, m))
        w("#define BK_FE_POW_%s_LOWBITS %d" % (label, t))
        w("#define BK_FE_POW_%s_LOW 0x%xULL" % (label, low))
        assert t <= 64
    if glv is not None:
        n = C.n
        Kn = n.bit_length()
        assert Kn == K
        # Verify cofactor == 1 via Hasse's bound: ref.check_curve(C) checks
        # G != O and n*G == O; verifying n is prime (20-base Miller-Rabin here;
        # full ECPP certificates live in bip-bk-curves/certs/) forces ord(G) = n
        # so n | #E(F_p), and 2*n > p + 1 + floor(2*sqrt(p)) forces #E(F_p) = n.
        assert is_probable_prime(n), "n failed Miller-Rabin primality test"
        hasse = math.isqrt(4 * p)
        assert abs(p + 1 - n) <= hasse and 2 * n > p + 1 + hasse
        # Verify -b is not a cube mod p (so x^3 + b == 0 has no roots in F_p,
        # ensuring no 2-torsion / y == 0 points and g != 0 in ecmult_const_xonly).
        assert (p - 1) % 3 == 0 and pow((-C.b) % p, (p - 1) // 3, p) != 1
        # Verify b is not a square mod p (so x == 0 is never on the curve,
        # allowing all-zero pubkeys to serve as an unambiguous invalid sentinel).
        assert pow(C.b, (p - 1) // 2, p) == p - 1
        # Verify n < p < 2*n (for inversion-free ECDSA verification and recovery).
        assert p > n and 2 * n > p
        sw = (Kn + 63) // 64
        nc = 2**Kn - n
        half_bits, mb1, mb2, mlam = glv_checks(C, glv)
        gw = max(glv["g1"].bit_length(), glv["g2"].bit_length())
        gw = (gw + 63) // 64
        split_g = (Kn + 1) // 2
        w("")
        w("#define BK_B %d" % C.b)
        w("#if defined(SECP256K1_WIDEMUL_INT64)")
        w("#define BK_GX_LIMBS %s" % c_array(fe_limbs(lay32, C.gx), "0x%08xUL"))
        w("#define BK_GY_LIMBS %s" % c_array(fe_limbs(lay32, C.gy), "0x%08xUL"))
        w("#define BK_BETA_LIMBS %s" % c_array(fe_limbs(lay32, C.beta), "0x%08xUL"))
        w("#define BK_FE_ORDER_LIMBS %s" % c_array(fe_limbs(lay32, n), "0x%08xUL"))
        w("#define BK_FE_P_MINUS_ORDER_LIMBS %s" % c_array(fe_limbs(lay32, p - n), "0x%08xUL"))
        w("#define BK_MODINV32_N %s" % c_array(signed30(n, limbs30), "0x%08xL"))
        w("#define BK_MODINV32_N_INV30 0x%08xUL" % (pow(n, -1, 2**30)))
        w("#else")
        w("#define BK_GX_LIMBS %s" % c_array(fe_limbs(lay, C.gx)))
        w("#define BK_GY_LIMBS %s" % c_array(fe_limbs(lay, C.gy)))
        w("#define BK_BETA_LIMBS %s" % c_array(fe_limbs(lay, C.beta)))
        w("#define BK_FE_ORDER_LIMBS %s" % c_array(fe_limbs(lay, n)))
        w("#define BK_FE_P_MINUS_ORDER_LIMBS %s" % c_array(fe_limbs(lay, p - n)))
        w("#define BK_MODINV64_N %s" % c_array(signed62(n, limbs)))
        w("#define BK_MODINV64_N_INV62 0x%016xULL" % (pow(n, -1, 2**62)))
        w("#endif")
        w("")
        w("#define BK_SC_BITS %d" % Kn)
        w("#define BK_SC_WORDS %d" % sw)
        w("#define BK_SC_N %s" % c_array(words(n, sw)))
        w("#define BK_SC_NC_WORDS %d" % ((nc.bit_length() + 63) // 64))
        w("#define BK_SC_NC %s /* 2^BITS - n */" % c_array(words(nc, (nc.bit_length() + 63) // 64)))
        w("#define BK_SC_LAMBDA %s" % c_array(words(C.lam, sw)))
        w("#define BK_SC_MINUS_LAMBDA %s" % c_array(words(mlam, sw)))
        w("#define BK_SC_MINUS_B1 %s" % c_array(words(mb1, sw)))
        w("#define BK_SC_MINUS_B2 %s" % c_array(words(mb2, sw)))
        w("#define BK_SC_GWORDS %d" % gw)
        w("#define BK_SC_G1 %s" % c_array(words(glv["g1"], gw)))
        w("#define BK_SC_G2 %s" % c_array(words(glv["g2"], gw)))
        w("#define BK_SC_GLV_SHIFT %d" % glv["shift"])
        hw = (half_bits + 63) // 64
        split_g4 = split_g // 2
        assert split_g4 * 2 == split_g
        w("#define BK_SC_HALF_WORDS %d" % hw)
        w("#define BK_SC_A1 %s" % c_array(words(glv["a1"], hw)))
        w("#define BK_SC_NEG_B1 %s" % c_array(words(-glv["b1"], hw)))
        w("#define BK_SC_B2 %s" % c_array(words(glv["b2"], hw)))
        w("/* After the lambda split both halves are below 2^HALF_BITS in absolute value. */")
        w("#define BK_SC_HALF_BITS %d" % half_bits)
        w("/* The generator scalar is split at this bit (and halved again for 4D GLV). */")
        w("#define BK_SC_SPLIT_G %d" % split_g)
        w("#define BK_SC_SPLIT_G4 %d" % split_g4)
        w("#define BK_WNAF_LEN %d" % (max(half_bits, split_g) + 1))
        w("#define BK_WNAF4_LEN %d" % (split_g4 + 6))
        # Constants for secp256k1_ecmult_const:
        # S_OFFSET = 2^half_bits, K(l) = (2^l - 2^(half_bits+1) - 1) * (1 + lambda) mod n.
        w("/* Constants for constant-time GLV scalar multiplication (ecmult_const). */")
        w("#define BK_ECMULT_CONST_OFFSET %s" % c_array(words(1 << half_bits, sw)))
        const_ls = sorted(set(((half_bits + 1 + gs - 1) // gs) * gs for gs in range(1, 7)))
        rng_ec = random.Random(2)
        inv2 = pow(2, -1, n)
        for l_bits in const_ls:
            k_const = ((1 << l_bits) - (1 << (half_bits + 1)) - 1) * (1 + C.lam) % n
            # Verify the ecmult_const identity on edge and random scalars.
            for idx_ec in range(256):
                q_ec = [0, 1, n - 1][idx_ec] if idx_ec < 3 else rng_ec.randrange(n)
                s_ec = ((q_ec + k_const) * inv2) % n
                c1 = (s_ec * glv["g1"] + (1 << (glv["shift"] - 1))) >> glv["shift"]
                c2 = (s_ec * glv["g2"] + (1 << (glv["shift"] - 1))) >> glv["shift"]
                r2 = (c1 * mb1 + c2 * mb2) % n
                r1 = (s_ec + r2 * mlam) % n
                v1 = (r1 + (1 << half_bits)) % n
                v2 = (r2 + (1 << half_bits)) % n
                assert 0 <= v1 < (1 << (half_bits + 1))
                assert 0 <= v2 < (1 << (half_bits + 1))
                lhs = ((2 * v1 + 1 - (1 << l_bits)) + (2 * v2 + 1 - (1 << l_bits)) * C.lam) % n
                assert lhs == q_ec
            w("#define BK_ECMULT_CONST_K_%d %s" % (l_bits, c_array(words(k_const, sw))))
    w("")
    w("#endif")
    return "\n".join(o) + "\n"


class Secp:
    name = "SECP256K1"
    p = 2**256 - 2**32 - 977
    size = 32


def main():
    os.makedirs(OUT, exist_ok=True)
    targets = [("bk383", ref.BK383), ("bk511", ref.BK511), ("secp256k1", Secp)]
    for name, C in targets:
        if C is not Secp:
            ref.check_curve(C)
        text = gen(name, C, LAYOUTS[name], LAYOUTS32[name], GLV.get(name))
        path = os.path.join(OUT, name + ".h")
        with open(path, "w") as f:
            f.write(text)
        print("wrote", os.path.relpath(path))
        path = os.path.join(OUT, name + "_field_mul.h")
        with open(path, "w") as f:
            f.write(emit_field_mul_header(name, LAYOUTS[name], LAYOUTS32[name], C.p))
        print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    main()
