# Benchmarking libbkcurves

This compares Schnorr signature verification on bk383 and bk511 with
BIP 340 verification in libsecp256k1. Both are built from this repository with
the same compiler, flags and timing harness. Results from many machines help
set the sigop weights in the BIP drafts.

## What you need

- A C89 compiler: gcc, clang, or MSVC.
  - On 64-bit gcc/clang, `libbkcurves` uses `__int128` (`7×55` / `9×57` limbs).
  - On 64-bit MSVC (`x64`), it uses upstream's `SECP256K1_INT128_STRUCT` (`_umul128`).
  - On 32-bit targets (or when forced with `-DUSE_FORCE_WIDEMUL_INT64`), it falls
    back to the portable 32-bit path (`15×26` / `20×26` limbs and `modinv32`).
- GNU `make` (`gmake` on the BSDs) and `git` on Unix-like systems. Python is not needed.

It is tested on Linux x86-64, Linux ARM64 (gcc and clang), Apple Silicon macOS,
Linux 32-bit fallback (`INT64`), and Windows MSVC (x64 `INT128_STRUCT` and
32-bit `INT64` fallback) by the `bk bench` GitHub Actions workflow. If it does
not build on your machine, the error output is a useful result too: send it.

## Run it

```sh
git clone https://github.com/rbitcoin-org/libbkcurves.git
cd libbkcurves/bk
./bench.sh
```

The script does four things:

1. It builds everything.
2. It runs every test. If any test fails, it stops and prints no timings.
3. It runs the benchmarks.
4. It writes the results, with your CPU, OS, compiler, flags and commit, to
   `bench-results-<hostname>.txt`.

Send that file back.

A run takes about a minute. Before you start:

- Close busy programs.
- Plug in a laptop.

If you have time, a second run with another compiler or with native tuning
also helps:

```sh
CC=clang ./bench.sh
CFLAGS="-O3 -march=native" ./bench.sh
```

Each run overwrites the results file. Rename the file between runs.

## Reading the output

```
                        key parse     verify parse+verify    ratio   weight
secp256k1 (BIP 340)          3.53      22.67        26.36     1.00       50
bk383                        7.19      49.17        56.73     2.15      108
bk511                       12.68      87.04       100.43     3.81      191
```

- **key parse**: decoding a public key, which includes a square root.
- **verify**: verifying a signature against a key that is already parsed.
- **parse+verify**: what a script interpreter does for each signature
  check. All three columns are in microseconds per signature.
- **ratio**: parse+verify relative to secp256k1.
- **weight**: 50 × ratio. It is the sigops budget the key would charge,
  against 50 for BIP 340.

Both `bk383` (7×55 limbs) and `bk511` (9×57 limbs) are strictly portable C
(no assembly). On x86-64, upstream libsecp256k1 is built with `USE_ASM_X86_64`
(which enables its x86-64 scalar assembly while field arithmetic stays in C
`field_5x52_int128`), as its configure script does by default. Building
with `CFLAGS="-O2 -DUSE_FORCE_WIDEMUL_INT64"` benchmarks the 32-bit fallback
(15×26 / 20×26 limbs) against 32-bit libsecp256k1 (10×26 limbs).

`fe_bench` times single field operations. It first runs the generic code at
secp256k1's size, so you can see that the generic code matches upstream there.

## What is measured

- **Signatures:** 64 signatures per curve. The bk signatures come from the
  Python reference implementation (`tools/gen_sigdata.py`), and the tests
  check those same signatures. The secp256k1 signatures are made at startup.
- **Messages:** all are 32 bytes.
- **Timing:** each figure is the best of 7 rounds.
- **Pinning:** on Linux, `taskset` pins the run to one core.
- **Window size:** both libraries use static precomputed tables for a 15-bit
  generator window (other sizes up to 15 can be selected via
  `ECMULT_WINDOW_SIZE`; larger windows require `make precompute-ecmult`).

## Doing it by hand

```sh
make check                      # tests only
make bench                      # tests, then both benchmarks
make bench CC=clang CFLAGS=-O3  # other settings; run `make clean` first
./build/verify_bench 100 9      # more iterations and rounds
```
