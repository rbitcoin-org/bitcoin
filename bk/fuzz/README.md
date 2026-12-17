# `bk/fuzz` — Differential libFuzzer Harnesses for bk383 and bk511

Coverage-guided `libFuzzer` / OSS-Fuzz harnesses exercising all public parsers,
protocols, and differential invariants for `bk383` and `bk511`.

## Targets

| Target | Coverage |
|--------|----------|
| `fuzz_ecdsa_der.c` | DER, compact, and recoverable ECDSA parsing, normalization, round-trips, recovery, and verification |
| `fuzz_pubkey.c` | Pubkey parsing (compressed/uncompressed/hybrid), serialization, negation, combination, tweaking, keypair ops, and ECDH symmetry |
| `fuzz_schnorr_diff.c` | Differential Schnorr verification: 4D Eisenstein-Antipa-GLV (`bk_ecmult_verify_4d`) vs 2D (`bk_schnorr_verify_2d`) |
| `fuzz_musig.c` | MuSig2 parsers (`pubnonce`, `aggnonce`, `partial_sig`) and 2–3 signer KeyAgg/Nonce/PartialSign/Agg flows |
| `fuzz_silentpayments.c` | Silent Payments label parsing, tampered `prevouts_summary` non-aborting rejection, and sender/recipient/label flows |
| `fuzz_ellswift.c` | ElligatorSwift arbitrary decode, `create`/`encode` round-trips, and symmetric `ellswift_xdh` |
| `fuzz_arith_diff.c` | Bit-for-bit differential `int128` vs `int64` field and scalar arithmetic bytecode evaluator |

## Building & Running

### Standalone smoke-fuzz (any C compiler, GCC or Clang)

```sh
make -C bk check-fuzz
```

Each harness is linked with `fuzz_standalone_main.c` and executed across
boundary sizes (`0..512` bytes) and deterministic pseudo-random inputs, or
against explicit corpus files passed on the command line.

### Coverage-guided `libFuzzer` + ASan + UBSan (Clang)

```sh
make -C bk fuzz-libfuzzer CC=clang
./bk/build/fuzz/fuzz_schnorr_diff_511 -max_total_time=60
```

Set `FUZZ_CFLAGS` (default `-O2 -g -fsanitize=fuzzer,address,undefined`) to
customize sanitizers or `-DVERIFY`.
