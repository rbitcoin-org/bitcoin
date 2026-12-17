/* libFuzzer target: differential field and scalar arithmetic comparing the
 * 64-bit (int128) backend bit-for-bit against the 32-bit (int64) fallback
 * backend for bk383/bk511. */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if BK_CURVE == 383
#define BK_ARITH_DIFF_OUT_LEN (8 * 48 + 8)
#elif BK_CURVE == 511
#define BK_ARITH_DIFF_OUT_LEN (8 * 64 + 8)
#else
#error "fuzz_arith_diff requires BK_CURVE 383 or 511"
#endif

extern void bk_fuzz_arith_int128(const uint8_t *data, size_t size, uint8_t out[BK_ARITH_DIFF_OUT_LEN]);
extern void bk_fuzz_arith_int64(const uint8_t *data, size_t size, uint8_t out[BK_ARITH_DIFF_OUT_LEN]);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint8_t out128[BK_ARITH_DIFF_OUT_LEN];
    uint8_t out64[BK_ARITH_DIFF_OUT_LEN];

    bk_fuzz_arith_int128(data, size, out128);
    bk_fuzz_arith_int64(data, size, out64);

    if (memcmp(out128, out64, sizeof(out128)) != 0) {
        abort();
    }
    return 0;
}
