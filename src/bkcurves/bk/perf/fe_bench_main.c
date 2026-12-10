#include <stdio.h>
#include "bench_timer.h"

void bench_fe_upstream(struct fe_bench_result *out, int iters);
void bench_fe_g256(struct fe_bench_result *out, int iters);
void bench_fe_g383(struct fe_bench_result *out, int iters);
void bench_fe_g511(struct fe_bench_result *out, int iters);
void bench_fe_g511c8(struct fe_bench_result *out, int iters);
#ifdef BENCH_FE8_ASM
void bench_fe_g511a8(struct fe_bench_result *out, int iters);
#endif

static void row(const char *name, void (*f)(struct fe_bench_result *, int)) {
    struct fe_bench_result r;
    f(&r, 2000000);
    if (r.mul_ns < 0) {
        printf("%-34s skipped: this CPU lacks BMI2/ADX\n", name);
        return;
    }
    printf("%-34s %8.2f %8.2f %10.1f %10.1f\n", name, r.mul_ns, r.sqr_ns, r.inv_var_ns, r.sqrt_ns);
}

int main(void) {
    printf("%-34s %8s %8s %10s %10s   (ns)\n", "field", "mul", "sqr", "inv_var", "sqrt");
    row("secp256k1 upstream field_5x52", bench_fe_upstream);
    row("secp256k1 generic 5x52", bench_fe_g256);
    row("bk383 generic 7x55", bench_fe_g383);
    row("bk511 generic 9x57", bench_fe_g511);
    row("bk511 8x64 C", bench_fe_g511c8);
#ifdef BENCH_FE8_ASM
    row("bk511 8x64 asm", bench_fe_g511a8);
#endif
    return 0;
}
