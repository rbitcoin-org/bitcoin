#!/usr/bin/env python3
"""Generate bk/src/curves/<name>.h: every derived constant for one curve.

Each value is computed from the parameters in reference.py (vendored from
rbitcoin-org/bips) and checked here before it is written. Run from anywhere:

    python3 bk/tools/gen_curve.py

The output is deterministic; CI can regenerate and diff it.
"""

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
    w("    r->n[%d] = secp256k1_u128_to_u64(&c);" % (N - 1))
    return "\n".join(out)


def emit_field_mul_header(name, lay, p):
    K = p.bit_length()
    c = 2**K - p
    fold = (2 ** (lay["R"] * lay["N"])) % p
    o = ["/* Generated by bk/tools/gen_curve.py. Do not edit. */",
         "/* Straight-line fe_mul / fe_sqr for %s (%dx%d); see field_nxr_impl.h. */" % (name, lay["N"], lay["R"]),
         "#ifndef BK_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "#define BK_CURVE_%s_FIELD_MUL_H" % name.upper(),
         "",
         "static void bk_fe_mul_inner(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {",
         emit_mulsqr(lay, K, c, fold, False),
         "}",
         "",
         "static void bk_fe_sqr_inner(secp256k1_fe *r, const secp256k1_fe *a) {",
         emit_mulsqr(lay, K, c, fold, True),
         "}",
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


def glv_checks(C, g):
    n = C.n
    assert (g["a1"] + g["b1"] * C.lam) % n == 0
    assert (g["a2"] + g["b2"] * C.lam) % n == 0
    det = g["a1"] * g["b2"] - g["a2"] * g["b1"]
    assert abs(det) == n
    shift = g["shift"]
    # Recompute g1, g2 as round(2^shift * b2 / n) and round(2^shift * (-b1) / n).
    assert g["g1"] == (2**shift * g["b2"] + n // 2) // n
    assert g["g2"] == (2**shift * -g["b1"] + n // 2) // n
    eps = n / 2**shift
    b_k1 = int((abs(g["a1"]) + abs(g["a2"])) * (0.5 + eps)) + 2
    b_k2 = int((abs(g["b1"]) + abs(g["b2"])) * (0.5 + eps)) + 2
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


def gen(name, C, lay, glv):
    p = C.p
    K, c, TOP, fold = check_field_layout(name, p, lay)
    N, R = lay["N"], lay["R"]
    fe_bytes = C.size
    fe_words = (K + 63) // 64
    P_limbs = fe_limbs(lay, p)
    o = []
    w = o.append
    guard = "BK_CURVE_%s_H" % name.upper()
    w("/* Generated by bk/tools/gen_curve.py. Do not edit. */")
    w("#ifndef %s" % guard)
    w("#define %s" % guard)
    w("")
    w("#define BK_FE_N %d" % N)
    w("#define BK_FE_R %d" % R)
    w("#define BK_FE_TOP %d" % TOP)
    w("#define BK_FE_K %d" % K)
    w("#define BK_FE_C 0x%xULL" % c)
    w("#define BK_FE_FOLD 0x%xULL /* 2^(R*N) mod p */" % fold)
    w("#define BK_FE_BYTES %d" % fe_bytes)
    w("#define BK_FE_WORDS %d" % fe_words)
    w("#define BK_FE_P_LIMBS %s" % c_array(P_limbs))
    w("#define BK_FE_P_WORDS %s /* 64-bit words, for the 8x64 backend */" % c_array(words(p, fe_words)))
    for label, e in (("SQRT", (p + 1) // 4), ("INV", p - 2), ("LEGENDRE", (p - 1) // 2)):
        m, t, low = pow_schedule(e)
        w("#define BK_FE_POW_%s_ONES %d" % (label, m))
        w("#define BK_FE_POW_%s_LOWBITS %d" % (label, t))
        w("#define BK_FE_POW_%s_LOW 0x%xULL" % (label, low))
        assert t <= 64
    limbs = (K + 2 + 61) // 62
    if 62 * (limbs - 1) + 61 < K + 2:
        limbs += 1
    w("#define BK_MODINV64_LIMBS %d" % limbs)
    w("#define BK_MODINV64_P %s" % c_array(signed62(p, limbs)))
    w("#define BK_MODINV64_P_INV62 0x%016xULL" % (pow(p, -1, 2**62)))
    w("#define BK_MODINV64_MAX_ITERS %d" % ((3 * K) // 62 + 2))
    if glv is not None:
        n = C.n
        Kn = n.bit_length()
        sw = (Kn + 63) // 64
        nc = 2**Kn - n
        half_bits, mb1, mb2, mlam = glv_checks(C, glv)
        gw = max(glv["g1"].bit_length(), glv["g2"].bit_length())
        gw = (gw + 63) // 64
        split_g = (Kn + 1) // 2
        w("")
        w("#define BK_B %d" % C.b)
        w("#define BK_GX_LIMBS %s" % c_array(fe_limbs(lay, C.gx)))
        w("#define BK_GY_LIMBS %s" % c_array(fe_limbs(lay, C.gy)))
        w("#define BK_BETA_LIMBS %s" % c_array(fe_limbs(lay, C.beta)))
        w("#define BK_GX_WORDS %s" % c_array(words(C.gx, fe_words)))
        w("#define BK_GY_WORDS %s" % c_array(words(C.gy, fe_words)))
        w("#define BK_BETA_WORDS %s" % c_array(words(C.beta, fe_words)))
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
        w("/* After the lambda split both halves are below 2^HALF_BITS in absolute value. */")
        w("#define BK_SC_HALF_BITS %d" % half_bits)
        w("/* The generator scalar is split at this bit (for the 2^SPLIT_G * G table). */")
        w("#define BK_SC_SPLIT_G %d" % split_g)
        w("#define BK_WNAF_LEN %d" % (max(half_bits, split_g) + 1))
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
        text = gen(name, C, LAYOUTS[name], GLV.get(name))
        path = os.path.join(OUT, name + ".h")
        with open(path, "w") as f:
            f.write(text)
        print("wrote", os.path.relpath(path))
        path = os.path.join(OUT, name + "_field_mul.h")
        with open(path, "w") as f:
            f.write(emit_field_mul_header(name, LAYOUTS[name], C.p))
        print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    main()
