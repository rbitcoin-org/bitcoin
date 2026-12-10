/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

#ifndef BK_BENCH_TIMER_H
#define BK_BENCH_TIMER_H

#include <stdint.h>
#include <time.h>

struct fe_bench_result {
    double mul_ns, sqr_ns, inv_var_ns, sqrt_ns;
    int sink;
};

static int64_t bench_now_ns(void) {
    struct timespec ts;
    timespec_get(&ts, TIME_UTC);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

/* Per-operation times for signature verification, in nanoseconds. */
struct verify_bench_result {
    double parse_ns, verify_ns, both_ns;
    int ok; /* 1: every signature verified and every altered one failed;
             * 0: self-test failed; -1: skipped (CPU lacks needed instructions) */
};

static double bench_min(double a, double b) { return a < b ? a : b; }

#endif
