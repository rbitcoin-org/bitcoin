/* Standalone deterministic smoke-fuzz driver for bk/fuzz harnesses when
 * libFuzzer (-fsanitize=fuzzer) is not linked. Exercises empty, short,
 * curve-boundary, and pseudo-random inputs, plus any corpus files passed
 * as command-line arguments. */

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static void run_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    if (!fp) {
        fprintf(stderr, "fuzz_standalone: cannot open %s\n", path);
        exit(EXIT_FAILURE);
    }
    if (fseek(fp, 0, SEEK_END) != 0 || (sz = ftell(fp)) < 0 || fseek(fp, 0, SEEK_SET) != 0) {
        fclose(fp);
        fprintf(stderr, "fuzz_standalone: cannot stat %s\n", path);
        exit(EXIT_FAILURE);
    }
    buf = (uint8_t *)malloc((size_t)(sz > 0 ? sz : 1));
    if (!buf) {
        fclose(fp);
        exit(EXIT_FAILURE);
    }
    if (sz > 0 && fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
        free(buf);
        fclose(fp);
        exit(EXIT_FAILURE);
    }
    fclose(fp);
    LLVMFuzzerTestOneInput(buf, (size_t)sz);
    free(buf);
}

int main(int argc, char **argv) {
    static const size_t edge_sizes[] = {
        0, 1, 2, 3, 16, 31, 32, 33, 47, 48, 49, 63, 64, 65, 96, 97, 128, 129, 256, 512
    };
    uint8_t buf[512];
    int i, runs = 400;
    size_t e;

    if (argc > 1) {
        for (i = 1; i < argc; i++) {
            run_file(argv[i]);
        }
        return 0;
    }

    /* Fixed edge sizes with zero, 0xFF, 0x30 (DER), and structured patterns. */
    for (e = 0; e < sizeof(edge_sizes) / sizeof(edge_sizes[0]); e++) {
        size_t sz = edge_sizes[e];
        memset(buf, 0x00, sz);
        LLVMFuzzerTestOneInput(buf, sz);
        memset(buf, 0xff, sz);
        LLVMFuzzerTestOneInput(buf, sz);
        memset(buf, 0x30, sz);
        LLVMFuzzerTestOneInput(buf, sz);
        for (i = 0; i < (int)sz; i++) {
            buf[i] = (uint8_t)(i + 1);
        }
        LLVMFuzzerTestOneInput(buf, sz);
    }

    /* Deterministic pseudo-random inputs across [0, 512] bytes. */
    for (i = 0; i < runs; i++) {
        size_t sz = (size_t)(rng_next() % (sizeof(buf) + 1));
        size_t j;
        for (j = 0; j < sz; j++) {
            buf[j] = (uint8_t)(rng_next() >> 56);
        }
        LLVMFuzzerTestOneInput(buf, sz);
    }

    return 0;
}
