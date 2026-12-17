ElligatorSwift for bk383 and bk511
==================================

The `ellswift` module (`bk/include/bk383_ellswift.h` and
`bk/include/bk511_ellswift.h`) adapts the upstream `secp256k1` ElligatorSwift
construction (see `doc/ellswift.md` and ePrint 2022/759) to `bk383` (`L = 48`,
`p = 2^383 - 1694677`, `b = 14`) and `bk511` (`L = 64`,
`p = 2^511 - 66464101`, `b = 3`).

## Mathematical properties

Both curves satisfy `a = 0`, `p ≡ 7 (mod 12)` (`p ≡ 1 (mod 3)` and
`p ≡ 3 (mod 4)`), prime odd order `n`, and carry a nontrivial cube root of
unity `beta` (`beta^2 + beta + 1 = 0 mod p`). Setting `C = 2*beta + 1` gives
`C^2 = -3 (mod p)`, and the SwiftEC constants reduce directly to:

- `c1 = (C - 1) / 2 = beta`
- `c2 = (-C - 1) / 2 = -(beta + 1)`
- `c3 = (-C + 1) / 2 = -beta`
- `c4 = (C + 1) / 2 = beta + 1`

Specifically, the chosen cube root of unity `beta` and square root of `-3`
`C = 2*beta + 1 mod p` are:

- `bk383`:
  - `beta = 0x2fc3bfac54427934df2d3fc5284614a5649f8bf7e95ab7ef046e45eae2dbdefdaefb72c3d76297df33551abd4cc70fff`
  - `C    = 0x5f877f58a884f269be5a7f8a508c294ac93f17efd2b56fde08dc8bd5c5b7bdfb5df6e587aec52fbe66aa357a998e1fff`
- `bk511`:
  - `beta = 0x392f67a18414fa9c6b3f7e3b2567932ec1e3f5b4d86058db182dcd2c4a984e46d4a261a0b077a6c5806bee54d32c57204cfdf61a9716a2947cc42b41e670c85d`
  - `C    = 0x725ecf430829f538d67efc764acf265d83c7eb69b0c0b1b6305b9a5895309c8da944c34160ef4d8b00d7dca9a658ae4099fbec352e2d4528f9885683cce190bb`

## Uniform `2*L`-byte representation (`96` / `128` bytes)

Unlike `secp256k1` where `p ≈ 2^256`, the primes for `bk383` and `bk511` are
383-bit and 511-bit (`p = 2^(8*L - 1) - c`, where `c = 1694677` or
`66464101`). Always writing canonical residues in `[0, p)` would leave bit 7
of byte `0` and bit 7 of byte `L` permanently zero, making encodings trivially
distinguishable from random bytes.

To preserve full `16*L`-bit uniformity while keeping decoding exact:

- **Encoding** samples `u_bytes` uniformly from all `8*L` bits (`u = u_bytes mod p`),
  computes `t in [0, p)` with `parity(t) == parity(y)`, and flips an
  independent uniform bit `lift_t in {0, 1}` to store either `t` (`lift_t = 0`)
  or `t + p` (`lift_t = 1`, which lies in `[p, 2*p - 1] < 2^(8*L)`).
- **Decoding** reduces both `L`-byte halves modulo `p` (`u = u_bytes mod p`,
  `t = t_bytes mod p`), which recovers the exact field element `t` and its
  exact parity `(t mod p) & 1` regardless of `lift_t`.
- Because `2^(8*L) - 2*p = 2*c`, the additional total-variation distance
  introduced by this byte-packing step is `c / 2^(8*L - 1)`, which is below
  `2^-362` per 48-byte half for `bk383` and below `2^-485` per 64-byte half
  for `bk511`. The overall ElligatorSwift statistical distance from uniform is
  therefore still dominated by the intrinsic `O(p^(-1/2))` variation in
  preimage counts across curve points (~`2^-191` for `bk383`, ~`2^-255` for
  `bk511`).

## XDH hash functions

- `bk*_ellswift_xdh_hash_function_prefix`:
  `SHA256(prefix64 || ell_a || ell_b || x)` where `prefix64` is 64 bytes at `data`.
- `bk*_ellswift_xdh_hash_function_bip324`:
  `TaggedSHA256("bk383_bip324_ellswift_xonly_ecdh", ell_a || ell_b || x)` (or
  `"bk511_bip324_ellswift_xonly_ecdh"` for `bk511`).
- `bk*_ellswift_xdh` rejects secret keys equal to `0` or `>= n` (returning `0`
  in constant time).
