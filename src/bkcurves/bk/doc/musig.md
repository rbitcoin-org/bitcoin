Notes on the bk383 / bk511 musig module API
===========================================

The following sections contain additional notes on the API of the `musig`
module (`bk/include/bk383_musig.h` and `bk/include/bk511_musig.h`).

## Differences from secp256k1 (BIP 327)

Because `bk383` and `bk511` use full `(x, y)` public keys and `bip-bk-schnorr`
signatures (48-byte / 64-byte compressed points carrying y-parity in bit 7 of
byte 0) rather than BIP 340 x-only keys:

- `bk*_musig_pubkey_agg` outputs a full `bk*_pubkey` (no even-y negation).
- Only plain EC tweaking (`bk*_musig_pubkey_ec_tweak_add`) is provided; there
  is no x-only tweaking.
- Neither the aggregate key nor the final nonce `R` is ever negated for y-parity.
- `KeyAgg list` uses tagged SHA-256 with `"BK383/KeyAgg list"` / `"BK511/KeyAgg list"`
  producing a 32-byte `pks_hash` (note: this inherits SHA-256's ~128-bit
  collision-resistance ceiling rather than matching the ~191/255-bit curve
  ECDLP security level).
- All scalar hashes (`KeyAgg coefficient`, `MuSig/nonce`, `MuSig/noncecoef`,
  `challenge`) use paired BIP340 tagged SHA-256 hashes (first `L` bytes of
  `TaggedSHA256(tag "/0", msg) || TaggedSHA256(tag "/1", msg)`), curve-specific
  base tags (`BK383/...` / `BK511/...`), and top-bit masking (`8*L - 1` bits
  reduced modulo `n`), matching `bip-bk-schnorr`.
- `MuSig/aux` uses paired BIP340 tagged SHA-256 hashes (`"BK383/MuSig/aux/0"`,
  `"BK383/MuSig/aux/1"` or `"BK511/MuSig/aux/0"`, `"BK511/MuSig/aux/1"`) to
  produce an `L`-byte mask that is XORed with the secret key (no top-bit
  masking or mod-`n` reduction).
- `bk383_musig_nonce_gen` takes 48 bytes of session randomness
  (`session_secrand48`) and `bk511_musig_nonce_gen` takes 64 bytes
  (`session_secrand64`) so nonce entropy matches the curve width even when no
  `seckey` is supplied.
- In aggregate nonce serialization, the point at infinity is encoded as `L`
  zero bytes (`48` / `64`), which is disjoint from all valid curve points
  because `b` is a non-square modulo `p` (so `x = 0` is never on the curve).

## Byte-level hash inputs

Let `L = 48` (`NAME = "BK383"`) or `L = 64` (`NAME = "BK511"`), let `ser(P)` be
the `L`-byte compressed point encoding (y-parity in bit 7 of byte 0), let
`ser_ext(P)` be `0x00^L` if `P` is infinity and `ser(P)` otherwise, let
`hash_wide(tag, msg)` be the first `L` bytes of
`TaggedSHA256(tag "/0", msg) || TaggedSHA256(tag "/1", msg)`, and let
`hash_to_scalar(tag, msg)` take `hash_wide(tag, msg)`, clear bit 7 of byte 0
(`buf[0] &= 0x7f`), and reduce modulo `n`.

- `pks_hash` (32 bytes): `TaggedSHA256(NAME "/KeyAgg list", ser(P_0) || ... || ser(P_{m-1}))`.
- `second_pk`: the first `P_j` in `P_1, ..., P_{m-1}` with `ser(P_j) != ser(P_0)`,
  or none (infinity) if all keys are equal.
- `KeyAggCoef(pks_hash, P)`: `1` if `P == second_pk`, otherwise
  `hash_to_scalar(NAME "/KeyAgg coefficient", pks_hash || ser(P))`.
- `NonceGen`:
  - For `musig_nonce_gen_counter`, set `session_secrand = be64(nonrepeating_cnt) || 0x00^(L-8)`
    (`L` bytes) and take `seckey` and `pk` from `keypair`.
  - If `seckey` (`L` bytes) is provided:
    `rand = hash_wide(NAME "/MuSig/aux", session_secrand) XOR seckey`
    (`L` bytes). Otherwise `rand = session_secrand` (`L` bytes).
  - Input message `M(i)` for `i in {0, 1}`:
    `rand || len1(ser(pk)) || ser(pk) || len1(aggpk) || aggpk || msg_flag || [be64(32) || msg32 if msg_flag==1] || be32(len(extra)) || extra || byte(i)`
    where `rand` is `L` bytes raw (matching BIP 327), `len1(x)` is the 1-byte
    length of `x` (`L` for `ser(pk)`, `L` or `0` for `aggpk`), `aggpk` is
    `ser(Q)` (`L` bytes) if `keyagg_cache != NULL` else empty, `msg_flag` is
    `1` if `msg32 != NULL` else `0`, and `extra` is `extra_input32` (32 bytes)
    if non-NULL else empty.
  - `k[i] = hash_to_scalar(NAME "/MuSig/nonce", M(i))`.
- `noncecoef` `b`:
  `hash_to_scalar(NAME "/MuSig/noncecoef", ser_ext(R_agg[0]) || ser_ext(R_agg[1]) || ser(Q) || msg32)`.
- `challenge` `e`:
  `hash_to_scalar(NAME "/challenge", ser(R) || ser(Q) || msg32)` (identical to
  `bip-bk-schnorr`, where `R = R_agg[0] + b * R_agg[1]`, falling back to `G`
  if `R` is infinity).

## API misuse

As with BIP 327 MuSig2 on secp256k1, interactive signing introduces failure
modes not present in single-party Schnorr signing. Users must ensure:

1. A unique `session_secrand48` / `session_secrand64` (or unique
   `nonrepeating_cnt` with `musig_nonce_gen_counter`) is used for every signing
   session.
2. The `bk*_musig_secnonce` structure is never copied or serialized.
3. Opaque data structures are never read from or written to directly; use only
   the provided accessor, serialization, and parsing functions.

## Signing flow

1. Generate a keypair with `bk*_keypair_create` and obtain its public key with
   `bk*_keypair_pub`.
2. Call `bk*_musig_pubkey_agg` with the pubkeys of all participants (optionally
   sorted first with `bk*_ec_pubkey_sort`).
3. Optionally apply one or more plain EC tweaks with
   `bk*_musig_pubkey_ec_tweak_add`.
4. Generate `(secnonce, pubnonce)` with `bk*_musig_nonce_gen` or
   `bk*_musig_nonce_gen_counter` and send `pubnonce` to the other signers.
5. Aggregate all public nonces with `bk*_musig_nonce_agg`.
6. Create the signing session with `bk*_musig_nonce_process`.
7. Create a partial signature with `bk*_musig_partial_sign`.
8. Optionally verify individual partial signatures with
   `bk*_musig_partial_sig_verify`.
9. Aggregate partial signatures with `bk*_musig_partial_sig_agg` and verify the
   resulting `bip-bk-schnorr` signature with `bk*_schnorrsig_verify`.
