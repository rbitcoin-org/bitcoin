#!/usr/bin/env python3
"""Generate bk/src/testdata/<curve>.h: expected results for the C unit tests.

Everything here is computed with Python integers (and reference.py for the
curve operations), independently of the C code it tests.

    python3 bk/tools/gen_testdata.py
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_curve  # noqa: E402
import reference as ref  # noqa: E402

OUT = os.path.join(HERE, "..", "src", "testdata")


def hexbytes(v, size):
    b = v.to_bytes(size, "big")
    return "{" + ",".join("0x%02x" % x for x in b) + "}"


def emit_array(o, name, rows, size):
    o.append("static const unsigned char %s[%d][%d] = {" % (name, len(rows), size))
    for v in rows:
        o.append("    %s," % hexbytes(v, size))
    o.append("};")


def field_section(o, name, p, size, lay):
    N, R = lay["N"], lay["R"]
    K = p.bit_length()
    TOP = K - R * (N - 1)
    rng = random.Random(0xB0 + K)
    edge = [0, 1, 2, p - 1, p - 2, (p - 1) // 2, (p + 1) // 2, 2 ** (K - 1), 2 ** (K - 1) - 1,
            2**R - 1, 2**R, 2 ** (R * (N - 1)) - 1, p - 2**R]
    vals = edge + [rng.randrange(p) for _ in range(40)]
    others = [rng.randrange(p) for _ in vals]
    others[0] = p - 1
    sq = []
    for a in vals:
        r = pow(a, (p + 1) // 4, p)
        sq.append((r, 1 if r * r % p == a else 0))
    o.append("#define TD_FE_COUNT %d" % len(vals))
    emit_array(o, "td_fe_a", vals, size)
    emit_array(o, "td_fe_b", others, size)
    emit_array(o, "td_fe_mul", [a * b % p for a, b in zip(vals, others)], size)
    emit_array(o, "td_fe_sqr", [a * a % p for a in vals], size)
    emit_array(o, "td_fe_add", [(a + b) % p for a, b in zip(vals, others)], size)
    emit_array(o, "td_fe_neg", [(-a) % p for a in vals], size)
    emit_array(o, "td_fe_half", [a * pow(2, -1, p) % p for a in vals], size)
    emit_array(o, "td_fe_inv", [pow(a, -1, p) if a else 0 for a in vals], size)
    emit_array(o, "td_fe_sqrt", [r for r, _ in sq], size)
    o.append("static const int td_fe_is_square[%d] = {%s};" % (len(vals), ",".join(str(f) for _, f in sq)))

    # Values whose limbs are all at the magnitude-m bound (secp256k1_fe_get_bounds).
    def bound(m):
        if R == 64:  # saturated: get_bounds is every bit set
            return 2 ** (64 * N) - 1
        v = sum((2 * m * (2**R - 1)) << (R * i) for i in range(N - 1))
        return v + ((2 * m * (2**TOP - 1)) << (R * (N - 1)))

    b8, b32, b31 = bound(8), bound(32), bound(31)
    o.append("/* get_bounds(m): every limb at its magnitude-m maximum. */")
    emit_array(o, "td_fe_bounds", [
        b8 * b8 % p,          # 0: bounds(8) squared
        b8 * vals[3] % p,     # 1: bounds(8) * (p-1)
        b32 % p,              # 2: normalize(bounds(32))
        (-b31) % p,           # 3: negate(bounds(31), 31)
        b31 * pow(2, -1, p) % p,  # 4: half(bounds(31))
        b8 % p,               # 5: normalize(bounds(8))
        (b8 + b8) % p,        # 6: bounds(8) + bounds(8)
        (4 * b8) % p,         # 7: bounds(8) * 4
        (b8 + 7) % p,         # 8: bounds(8) + 7
    ], size)
    # Non-canonical encodings that must be rejected by set_bytes_limit.
    bad = [p, p + 1, 2**K - 1, 2 ** (8 * size) - 1, 2**K]
    bad = [v for v in bad if v < 2 ** (8 * size)]
    emit_array(o, "td_fe_reject", bad, size)
    o.append("#define TD_FE_REJECT_COUNT %d" % len(bad))


def scalar_section(o, C, glv):
    n, size = C.n, C.size
    rng = random.Random(0x5C + C.bits)
    shift = glv["shift"]
    minus_b1, minus_b2, minus_lam = -glv["b1"] % n, -glv["b2"] % n, -C.lam % n
    edge = [0, 1, 2, n - 1, n - 2, (n - 1) // 2, (n + 1) // 2, 2**192, 2**256 - 1, C.lam]
    vals = edge + [rng.randrange(n) for _ in range(40)]
    others = [rng.randrange(n) for _ in vals]
    others[3] = n - 1
    o.append("#define TD_SC_COUNT %d" % len(vals))
    emit_array(o, "td_sc_a", vals, size)
    emit_array(o, "td_sc_b", others, size)
    emit_array(o, "td_sc_mul", [a * b % n for a, b in zip(vals, others)], size)
    emit_array(o, "td_sc_add", [(a + b) % n for a, b in zip(vals, others)], size)
    emit_array(o, "td_sc_neg", [(-a) % n for a in vals], size)
    o.append("static const int td_sc_add_over[%d] = {%s};" % (len(vals), ",".join(str(int(a + b >= n)) for a, b in zip(vals, others))))
    o.append("static const int td_sc_is_high[%d] = {%s};" % (len(vals), ",".join(str(int(a > n // 2)) for a in vals)))
    r1s, r2s = [], []
    for k in vals:
        c1 = (k * glv["g1"] + (1 << (shift - 1))) >> shift
        c2 = (k * glv["g2"] + (1 << (shift - 1))) >> shift
        r2 = (c1 * minus_b1 + c2 * minus_b2) % n
        r1 = (k + r2 * minus_lam) % n
        r1s.append(r1)
        r2s.append(r2)
    emit_array(o, "td_sc_split1", r1s, size)
    emit_array(o, "td_sc_split2", r2s, size)
    half = (C.bits + 1) // 2
    emit_array(o, "td_sc_half_lo", [k & ((1 << half) - 1) for k in vals], size)
    emit_array(o, "td_sc_half_hi", [k >> half for k in vals], size)
    # set_bytes: values at and above n, with the reduced value and the overflow flag.
    big = [n, n + 1, 2 * n - 1, 2 * n, 2 ** (8 * size) - 1, n - 1]
    o.append("#define TD_SC_PARSE_COUNT %d" % len(big))
    emit_array(o, "td_sc_parse_in", big, size)
    emit_array(o, "td_sc_parse_out", [v % n for v in big], size)
    o.append("static const int td_sc_parse_over[%d] = {%s};" % (len(big), ",".join(str(int(v >= n)) for v in big)))


def sat_section(o, p):
    """8x64 white-box data: operands whose reduction carries out of the
    first fold and again out of the second (a = 2^512 - 1, b chosen so that
    the folded remainder lands within top * 2C of 2^512)."""
    M, TC = 2**512, 2 * (2**511 - p)
    bs = []
    for q in (0, 5, 1000):
        b = -(-((q + 1) * M) // (TC - 1))
        t = (M - 1) * b
        v = t % M + (t // M) * TC
        assert (v % M) + (v // M) * TC >= M  # the second fold carries
        bs.append(b)
    o.append("#define TD_FE8_FOLD_COUNT %d" % len(bs))
    emit_array(o, "td_fe8_fold_b", bs, 64)
    emit_array(o, "td_fe8_fold_r", [(M - 1) * b % p for b in bs], 64)
    emit_array(o, "td_fe8_zeros", [p, 2 * p], 64)


def main():
    os.makedirs(OUT, exist_ok=True)
    targets = [("bk383", ref.BK383.p, 48), ("bk511", ref.BK511.p, 64),
               ("bk511_8x64", ref.BK511.p, 64), ("secp256k1", gen_curve.Secp.p, 32)]
    for name, p, size in targets:
        o = ["/* Generated by bk/tools/gen_testdata.py. Do not edit. */"]
        lay = {"N": 8, "R": 64} if name == "bk511_8x64" else gen_curve.LAYOUTS[name]
        field_section(o, name, p, size, lay)
        curve = name.split("_")[0]
        if curve in gen_curve.GLV:
            C = ref.BK383 if curve == "bk383" else ref.BK511
            scalar_section(o, C, gen_curve.GLV[curve])
        if name == "bk511_8x64":
            sat_section(o, p)
        path = os.path.join(OUT, name + ".h")
        with open(path, "w") as f:
            f.write("\n".join(o) + "\n")
        print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    main()
