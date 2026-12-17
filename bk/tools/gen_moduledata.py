#!/usr/bin/env python3
"""Generate bk/src/testdata/<curve>_modules.h: independent Python Known-Answer
Tests for ECDSA/RFC6979, MuSig2, ElligatorSwift (+ BIP324/prefix XDH), and
Silent Payments.

Everything here is computed with Python integers, stdlib hashlib/hmac, and
bk/tools/reference.py, completely independently of the C implementation.

    python3 bk/tools/gen_moduledata.py
"""

import hashlib
import hmac
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reference as ref  # noqa: E402

OUT = os.path.join(HERE, "..", "src", "testdata")


def fmt_bytes(b, indent=4):
    pad = " " * indent
    lines = []
    for i in range(0, len(b), 12):
        chunk = ", ".join("0x%02x" % x for x in b[i:i + 12])
        lines.append(pad + chunk + ("," if i + 12 < len(b) else ""))
    return "\n".join(lines)


def emit_arr(o, name, b):
    o.append("static const unsigned char %s[%d] = {" % (name, len(b)))
    o.append(fmt_bytes(b))
    o.append("};")


def emit_arr2d(o, name, rows):
    n = len(rows)
    m = len(rows[0])
    o.append("static const unsigned char %s[%d][%d] = {" % (name, n, m))
    for idx, b in enumerate(rows):
        assert len(b) == m
        o.append("    {")
        o.append(fmt_bytes(b, indent=8))
        o.append("    }" + ("," if idx + 1 < n else ""))
    o.append("};")


def bits2int(C, b):
    v = int.from_bytes(b, "big")
    bl = len(b) * 8
    return v >> (bl - C.bits) if bl > C.bits else v


def rfc6979_nonces(C, x, h1, extra=b"", count=3):
    """Return the first `count` valid RFC 6979 nonces (attempt 0, 1, ...)."""
    L = C.size
    qlen = C.bits
    bx = x.to_bytes(L, "big")
    bh = (bits2int(C, h1) % C.n).to_bytes(L, "big")
    V = b"\x01" * 32
    K = b"\x00" * 32
    K = hmac.new(K, V + b"\x00" + bx + bh + extra, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + bx + bh + extra, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    out = []
    while len(out) < count:
        T = b""
        while len(T) * 8 < qlen:
            V = hmac.new(K, V, hashlib.sha256).digest()
            T += V
        k = bits2int(C, T)
        if 1 <= k < C.n:
            out.append(k)
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()
    return out


def ecdsa_section(o, C):
    L = C.size
    sk = bytes((((i + 1) * 0x11 - 0x10) & 0xff) for i in range(L))
    msg = bytes(((((i * 31 + 5) ^ (i & 1)) & 0xff) | (0x80 if i == 0 else 0)) for i in range(L))
    extra = bytes(((i * 11 + 3) & 0xff) for i in range(32))

    d = int.from_bytes(sk, "big")
    assert 1 <= d < C.n
    pk_comp = ref.pubkey_gen(C, sk)
    k_list = rfc6979_nonces(C, d, msg, b"", count=3)
    k0_extra = rfc6979_nonces(C, d, msg, extra, count=1)[0]
    z = bits2int(C, msg)

    def sign_with_k(k):
        R = ref.point_mul(C, ref.G(C), k)
        r = R[0] % C.n
        s = (pow(k, -1, C.n) * (z + r * d)) % C.n
        if s > C.n // 2:
            s = C.n - s
        return r.to_bytes(L, "big") + s.to_bytes(L, "big")

    o.append("/* ECDSA / RFC 6979 KATs (SEC1 bits2int + HMAC-SHA256 + low-S). */")
    emit_arr(o, "td_ecdsa_sk", sk)
    emit_arr(o, "td_ecdsa_msg", msg)
    emit_arr(o, "td_ecdsa_extra", extra)
    emit_arr(o, "td_ecdsa_pk_comp", pk_comp)
    emit_arr(o, "td_ecdsa_nonce0", k_list[0].to_bytes(L, "big"))
    emit_arr(o, "td_ecdsa_nonce1", k_list[1].to_bytes(L, "big"))
    emit_arr(o, "td_ecdsa_nonce2", k_list[2].to_bytes(L, "big"))
    emit_arr(o, "td_ecdsa_sig0", sign_with_k(k_list[0]))
    emit_arr(o, "td_ecdsa_sig1", sign_with_k(k0_extra))


def musig_section(o, C):
    L = C.size

    def pat(mul, add, n, mask=False):
        b = bytearray(((i * mul + add) & 0xff) for i in range(n))
        if mask:
            b[0] &= 0x3f
        return bytes(b)

    sk0, sk1, tw = pat(19, 3, L, True), pat(23, 11, L, True), pat(7, 5, L, True)
    sr0 = pat(17, 1, L)
    msg, ex0, ex1 = pat(13, 9, 32), pat(29, 2, 32), pat(31, 4, 32)
    d = [int.from_bytes(sk0, "big"), int.from_bytes(sk1, "big")]
    P = [ref.point_mul(C, ref.G(C), x) for x in d]
    ser = [ref.encode_point(C, p) for p in P]

    pks_hash = ref.tagged_hash(C.name + "/KeyAgg list", b"".join(ser))
    second = next((s for s in ser[1:] if s != ser[0]), None)

    def coef(s):
        if s == second:
            return 1
        return ref.hash_to_scalar(C, "KeyAgg coefficient", pks_hash + s)

    a = [coef(s) for s in ser]
    Q = None
    for ai, p in zip(a, P):
        Q = ref.point_add(C, Q, ref.point_mul(C, p, ai))
    t = int.from_bytes(tw, "big")
    assert t < C.n
    Q = ref.point_add(C, Q, ref.point_mul(C, ref.G(C), t))
    qser = ref.encode_point(C, Q)

    def noncegen(secrand, sk, pk, extra):
        mask = ref.hash_wide(C, "MuSig/aux", secrand)
        rand = bytes(x ^ y for x, y in zip(mask, sk))
        out = []
        for idx in (0, 1):
            m = (rand + bytes([L]) + pk + bytes([L]) + qser + b"\x01"
                 + (32).to_bytes(8, "big") + msg
                 + (32).to_bytes(4, "big") + extra + bytes([idx]))
            out.append(ref.hash_to_scalar(C, "MuSig/nonce", m))
        return out

    k = [noncegen(sr0, sk0, ser[0], ex0),
         noncegen((7).to_bytes(8, "big") + bytes(L - 8), sk1, ser[1], ex1)]
    Rp = [[ref.point_mul(C, ref.G(C), kk) for kk in ks] for ks in k]
    agg = [ref.point_add(C, Rp[0][j], Rp[1][j]) for j in (0, 1)]
    an = b"".join(ref.encode_point(C, p) for p in agg)
    b_coef = ref.hash_to_scalar(C, "MuSig/noncecoef", an + qser + msg)
    Rf = ref.point_add(C, agg[0], ref.point_mul(C, agg[1], b_coef))
    rser = ref.encode_point(C, Rf)
    e = ref.challenge(C, rser, qser, msg)
    s = [(k[i][0] + b_coef * k[i][1] + e * a[i] * d[i]) % C.n for i in (0, 1)]
    sig = rser + ((s[0] + s[1] + e * t) % C.n).to_bytes(L, "big")
    assert ref.verify(C, msg, qser, sig)

    o.append("")
    o.append("/* MuSig2 KATs (2-of-2 with plain EC tweak, nonce_gen + nonce_gen_counter). */")
    emit_arr(o, "td_musig_agg_pk", qser)
    emit_arr(o, "td_musig_aggnonce", an)
    emit_arr(o, "td_musig_psig0", s[0].to_bytes(L, "big"))
    emit_arr(o, "td_musig_psig1", s[1].to_bytes(L, "big"))
    emit_arr(o, "td_musig_sig", sig)


def ellswift_decode_ref(C, enc):
    """Exact reference matching bk/doc/ellswift.md and bk/src/modules/ellswift/main_impl.h."""
    p, b, beta = C.p, C.b, C.beta
    L = C.size
    u = int.from_bytes(enc[:L], "big") % p
    t_orig = int.from_bytes(enc[L:], "big") % p
    t = t_orig
    if u == 0:
        u = 1
    if t == 0:
        t = 1
    if (u * u * u + b + t * t) % p == 0:
        t = (2 * t) % p
    # C = 2*beta + 1 mod p (matching bk*_ellswift.h spec).
    c_s3 = (2 * beta + 1) % p
    assert (c_s3 * c_s3) % p == (-3) % p
    g = (u * u * u + b) % p
    inv_2t = pow(2 * t, -1, p)
    X = (g - t * t) * inv_2t % p
    Y = (X + t) * pow(c_s3 * u, -1, p) % p
    inv_2 = pow(2, -1, p)
    inv_Y = pow(Y, -1, p)
    # Candidate order per bk*_ellswift.h: [u + 4*Y^2, (-X/Y - u)/2, (X/Y - u)/2].
    cands = [
        (u + 4 * Y * Y) % p,
        ((-X * inv_Y - u) * inv_2) % p,
        ((X * inv_Y - u) * inv_2) % p,
    ]
    for idx, x in enumerate(cands):
        rhs = (x * x * x + b) % p
        y = pow(rhs, (p + 1) // 4, p)
        if (y * y) % p == rhs:
            if (y & 1) != (t_orig & 1):
                y = p - y
            return (x, y), idx
    raise AssertionError("ellswift decode failed")


def ellswift_section(o, C):
    L = C.size
    p, b = C.p, C.b
    # Deterministically pick 3 inputs hitting candidate branches 0, 1, 2:
    # (u, t) = (H(tag, seed), H(tag, seed+1)) tiled to L bytes.
    def make_pair(seed):
        u_h = hashlib.sha256(("%s-ell-u-%d" % (C.name, seed)).encode()).digest()
        t_h = hashlib.sha256(("%s-ell-t-%d" % (C.name, seed)).encode()).digest()
        u_b = (u_h * ((L + 31) // 32))[:L]
        t_b = (t_h * ((L + 31) // 32))[:L]
        return u_b + t_b

    chosen = {}
    seed = 0
    while len(chosen) < 3:
        enc = make_pair(seed)
        pt, branch = ellswift_decode_ref(C, enc)
        if branch not in chosen:
            chosen[branch] = (enc, ref.encode_point(C, pt))
        seed += 1

    # Case 3: degenerate u^3 + b + t^2 == 0 with lifted u = p + u0, t = p + t0.
    u0 = 1
    while True:
        rhs = (-(u0 * u0 * u0 + b)) % p
        t0 = pow(rhs, (p + 1) // 4, p)
        if (t0 * t0) % p == rhs and t0 != 0 and u0 + p < (1 << (8 * L)) and t0 + p < (1 << (8 * L)):
            break
        u0 += 1
    enc_deg = (u0 + p).to_bytes(L, "big") + (t0 + p).to_bytes(L, "big")
    pt_deg, _ = ellswift_decode_ref(C, enc_deg)

    # Case 4: all zero (u=0 -> 1, t=0 -> 1; y is even because y-parity follows original t mod p == 0).
    enc_zero = bytes(2 * L)
    pt_zero, _ = ellswift_decode_ref(C, enc_zero)

    ell_in = [chosen[0][0], chosen[1][0], chosen[2][0], enc_deg, enc_zero]
    ell_dec = [chosen[0][1], chosen[1][1], chosen[2][1], ref.encode_point(C, pt_deg), ref.encode_point(C, pt_zero)]

    # Independent ElligatorSwift XDH KATs (party 0 = Alice with ell_a, party 1 = Bob with ell_b).
    sk_a_bytes = bytearray(((i * 19 + 5) & 0xff) for i in range(L))
    sk_a_bytes[0] &= 0x3f
    sk_a = int.from_bytes(sk_a_bytes, "big")
    ell_a = ell_in[0]
    ell_b = ell_in[1]
    prefix64 = bytes(((i * 7 + 3) & 0xff) for i in range(64))
    pb, _ = ellswift_decode_ref(C, ell_b)
    shared_pt = ref.point_mul(C, pb, sk_a)
    raw_x = shared_pt[0].to_bytes(L, "big")
    bip324_tag = "bk%d_bip324_ellswift_xonly_ecdh" % C.bits
    xdh_bip324 = ref.tagged_hash(bip324_tag, ell_a + ell_b + raw_x)
    xdh_prefix = hashlib.sha256(prefix64 + ell_a + ell_b + raw_x).digest()

    o.append("")
    o.append("/* ElligatorSwift decode KATs (branches 0/1/2, lifted degenerate, all-zero) and XDH KATs. */")
    emit_arr2d(o, "td_ell_in", ell_in)
    emit_arr2d(o, "td_ell_dec", ell_dec)
    emit_arr(o, "td_ell_xdh_sk_a", bytes(sk_a_bytes))
    emit_arr(o, "td_ell_xdh_ell_a", ell_a)
    emit_arr(o, "td_ell_xdh_ell_b", ell_b)
    emit_arr(o, "td_ell_xdh_prefix64", prefix64)
    emit_arr(o, "td_ell_xdh_raw_x", raw_x)
    emit_arr(o, "td_ell_xdh_bip324", xdh_bip324)
    emit_arr(o, "td_ell_xdh_prefix", xdh_prefix)


def silentpayments_section(o, C):
    L = C.size

    def pat(mul, add, n, mask=False):
        b = bytearray(((i * mul + add) & 0xff) for i in range(n))
        if mask:
            b[0] &= 0x3f
        return bytes(b)

    outpoint36 = pat(11, 3, 36)
    a1_b = pat(13, 5, L, True)
    b_scan_b = pat(19, 11, L, True)
    b_spend_b = pat(23, 13, L, True)

    # Choose a2 deterministically so a2*G has odd y-coordinate (exercises odd-y keypair input);
    # emitted as td_sp_a2 from a2_base = (0x07, 0x18, ...) negated mod n when even-y.
    a2_base = bytearray(((i * 0x11 + 7) & 0xff) for i in range(L))
    a2_base[0] &= 0x3f
    a2 = int.from_bytes(a2_base, "big")
    P_a2 = ref.point_mul(C, ref.G(C), a2)
    if (P_a2[1] & 1) == 0:
        a2 = C.n - a2
        P_a2 = ref.point_mul(C, ref.G(C), a2)
    assert (P_a2[1] & 1) == 1
    a2_b = a2.to_bytes(L, "big")

    a1 = int.from_bytes(a1_b, "big")
    b_scan = int.from_bytes(b_scan_b, "big")
    b_spend = int.from_bytes(b_spend_b, "big")

    a_sum = (a1 + a2) % C.n
    A_sum = ref.point_mul(C, ref.G(C), a_sum)
    ih = ref.hash_to_scalar(C, "SilentPayments/Inputs", outpoint36 + ref.encode_point(C, A_sum))
    B_scan = ref.point_mul(C, ref.G(C), b_scan)
    B_spend = ref.point_mul(C, ref.G(C), b_spend)

    lbl_tw = ref.hash_to_scalar(C, "SilentPayments/Label", b_scan_b + (1).to_bytes(4, "big"))
    lbl_pt = ref.point_mul(C, ref.G(C), lbl_tw)
    B_spend_lbl = ref.point_add(C, B_spend, lbl_pt)

    ss = ref.encode_point(C, ref.point_mul(C, B_scan, (a_sum * ih) % C.n))
    assert ss == ref.encode_point(C, ref.point_mul(C, A_sum, (b_scan * ih) % C.n))

    tw0 = ref.hash_to_scalar(C, "SilentPayments/SharedSecret", ss + (0).to_bytes(4, "big"))
    tw1 = ref.hash_to_scalar(C, "SilentPayments/SharedSecret", ss + (1).to_bytes(4, "big"))
    out0 = ref.encode_point(C, ref.point_add(C, B_spend, ref.point_mul(C, ref.G(C), tw0)))
    out1 = ref.encode_point(C, ref.point_add(C, B_spend_lbl, ref.point_mul(C, ref.G(C), tw1)))

    o.append("")
    o.append("/* Silent Payments KATs (seckey + odd-y keypair input, unlabeled k=0 + labeled m=1 k=1). */")
    emit_arr(o, "td_sp_a2", a2_b)
    emit_arr(o, "td_sp_lbl_tw", lbl_tw.to_bytes(L, "big"))
    emit_arr(o, "td_sp_lbl_ser", ref.encode_point(C, lbl_pt))
    emit_arr(o, "td_sp_out0", out0)
    emit_arr(o, "td_sp_out1", out1)
    emit_arr(o, "td_sp_tw0", tw0.to_bytes(L, "big"))
    emit_arr(o, "td_sp_tw1", ((tw1 + lbl_tw) % C.n).to_bytes(L, "big"))


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, C in (("bk383", ref.BK383), ("bk511", ref.BK511)):
        o = ["/* Generated by bk/tools/gen_moduledata.py. Do not edit. */", ""]
        ecdsa_section(o, C)
        musig_section(o, C)
        ellswift_section(o, C)
        silentpayments_section(o, C)
        path = os.path.join(OUT, name + "_modules.h")
        with open(path, "w") as f:
            f.write("\n".join(o) + "\n")
        print("wrote", os.path.relpath(path))


if __name__ == "__main__":
    main()
