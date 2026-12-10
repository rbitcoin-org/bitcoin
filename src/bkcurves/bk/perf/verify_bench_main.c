/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Schnorr verification: bk383 and bk511 against upstream secp256k1 (BIP 340),
 * same compiler, flags and harness. Usage: verify_bench [iters] [rounds]. */

#include <stdio.h>
#include <stdlib.h>

#include "bench_timer.h"

void bench_verify_secp256k1(struct verify_bench_result *out, int iters, int rounds);
void bench_verify_bk383(struct verify_bench_result *out, int iters, int rounds);
void bench_verify_bk511(struct verify_bench_result *out, int iters, int rounds);
void bench_verify_bk511_8x64c(struct verify_bench_result *out, int iters, int rounds);
#ifdef BENCH_FE8_ASM
void bench_verify_bk511_8x64asm(struct verify_bench_result *out, int iters, int rounds);
#endif

#define ROWS 5

int main(int argc, char **argv) {
    struct verify_bench_result r[ROWS];
    static const char *name[ROWS] = {"secp256k1 (BIP 340)", "bk383", "bk511 9x57 C", "bk511 8x64 C", "bk511 8x64 asm"};
    int iters = argc > 1 ? atoi(argv[1]) : 40;
    int rounds = argc > 2 ? atoi(argv[2]) : 7;
    int i, bad = 0;

    bench_verify_secp256k1(&r[0], iters, rounds);
    bench_verify_bk383(&r[1], iters, rounds);
    bench_verify_bk511(&r[2], iters, rounds);
    bench_verify_bk511_8x64c(&r[3], iters, rounds);
#ifdef BENCH_FE8_ASM
    bench_verify_bk511_8x64asm(&r[4], iters, rounds);
#else
    r[4].ok = -2;
#endif
    for (i = 0; i < ROWS; i++) {
        if (r[i].ok == 0) {
            fprintf(stderr, "SELF-TEST FAILED for %s: timings are not valid\n", name[i]);
            bad = 1;
        }
    }
    if (bad) return 1;

    printf("Schnorr verification, microseconds per signature (best of %d rounds x %d x 64 signatures)\n\n", rounds, iters);
    printf("%-22s %10s %10s %12s %8s %8s\n", "", "key parse", "verify", "parse+verify", "ratio", "weight");
    for (i = 0; i < ROWS; i++) {
        double ratio;
        if (r[i].ok == -1) {
            printf("%-22s skipped: this CPU lacks BMI2/ADX\n", name[i]);
            continue;
        }
        if (r[i].ok == -2) {
            printf("%-22s skipped: no assembly for this architecture\n", name[i]);
            continue;
        }
        ratio = r[i].both_ns / r[0].both_ns;
        printf("%-22s %10.2f %10.2f %12.2f %8.2f %8.0f\n", name[i], r[i].parse_ns / 1e3, r[i].verify_ns / 1e3,
               r[i].both_ns / 1e3, ratio, 50.0 * ratio);
    }
    printf("\nratio = parse+verify relative to secp256k1; weight = 50 * ratio (the\n"
           "sigops budget a key of this kind would charge, vs 50 for BIP 340).\n"
           "bk511 rows are field backends: 9x57 C (portable, the default), 8x64 C\n"
           "(portable reference for the assembly) and 8x64 asm (x86-64 BMI2/ADX or\n"
           "AArch64).\n");
    return 0;
}
