/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Times key decoding and Schnorr verification for one bk curve
 * (-DBK_CURVE=383|511) on the signatures from bk/tools/gen_sigdata.py.
 * Links against the bk383/bk511 object; uses only the public API. */

#include "bench_timer.h"
#include <string.h>

#if BK_CURVE == 383
#include "../include/bk383.h"
#include "../include/bk383_schnorrsig.h"
#include "../src/testdata/bk383_sigs.h"
#define FN(x) bk383_##x
#define PK bk383_pubkey
#define L 48
#define ENTRY bench_verify_bk383
#else
#include "../include/bk511.h"
#include "../include/bk511_schnorrsig.h"
#include "../src/testdata/bk511_sigs.h"
#define FN(x) bk511_##x
#define PK bk511_pubkey
#define L 64
#define ENTRY bench_verify_bk511
#endif

void ENTRY(struct verify_bench_result *out, int iters, int rounds);

void ENTRY(struct verify_bench_result *out, int iters, int rounds) {
    static PK keys[TD_BENCH_COUNT];
    int i, j, k, sink = 0;
    unsigned char bad[2 * L];

    FN(selftest)();
    out->ok = 1;
    for (i = 0; i < TD_BENCH_COUNT; i++) {
        const unsigned char *m = td_bench_msgs + td_bench[i].msgoff;
        if (!FN(ec_pubkey_parse)(FN(context_static), &keys[i], td_bench[i].pk, L) || !FN(schnorrsig_verify)(FN(context_static), td_bench[i].sig, m, 32, &keys[i])) {
            out->ok = 0;
        }
        memcpy(bad, td_bench[i].sig, 2 * L);
        bad[2 * L - 1] ^= 1;
        if (FN(schnorrsig_verify)(FN(context_static), bad, m, 32, &keys[i])) {
            out->ok = 0;
        }
    }
    out->parse_ns = out->verify_ns = out->both_ns = 1e30;
    for (k = 0; k < rounds; k++) {
        int64_t t0, t1, t2, t3;
        PK tmp;
        t0 = bench_now_ns();
        for (j = 0; j < iters; j++) {
            for (i = 0; i < TD_BENCH_COUNT; i++) sink += FN(ec_pubkey_parse)(FN(context_static), &tmp, td_bench[i].pk, L);
        }
        t1 = bench_now_ns();
        for (j = 0; j < iters; j++) {
            for (i = 0; i < TD_BENCH_COUNT; i++) {
                sink += FN(schnorrsig_verify)(FN(context_static), td_bench[i].sig, td_bench_msgs + td_bench[i].msgoff, 32, &keys[i]);
            }
        }
        t2 = bench_now_ns();
        for (j = 0; j < iters; j++) {
            for (i = 0; i < TD_BENCH_COUNT; i++) {
                sink += FN(ec_pubkey_parse)(FN(context_static), &tmp, td_bench[i].pk, L);
                sink += FN(schnorrsig_verify)(FN(context_static), td_bench[i].sig, td_bench_msgs + td_bench[i].msgoff, 32, &tmp);
            }
        }
        t3 = bench_now_ns();
        out->parse_ns = bench_min(out->parse_ns, (double)(t1 - t0) / ((double)iters * TD_BENCH_COUNT));
        out->verify_ns = bench_min(out->verify_ns, (double)(t2 - t1) / ((double)iters * TD_BENCH_COUNT));
        out->both_ns = bench_min(out->both_ns, (double)(t3 - t2) / ((double)iters * TD_BENCH_COUNT));
    }
    if (sink != rounds * iters * TD_BENCH_COUNT * 4) out->ok = 0;
}
