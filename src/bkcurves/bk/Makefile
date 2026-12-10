# libbkcurves: build, test and benchmark with a C compiler and GNU make
# (gmake on the BSDs).
#
#   make            build the bk383/bk511 objects, tests and benchmarks
#   make check      run every test (field, scalar, group, hash, verify)
#   make bench      run the tests, then the benchmarks
#   ./bench.sh      the same, plus machine details, into one file to share
#
# Override CC, CFLAGS or ECMULT_WINDOW_SIZE on the command line, for example
#   make bench CC=clang CFLAGS="-O3 -march=native"
# The same CC and CFLAGS build upstream libsecp256k1 (../src) for comparison.

CC ?= cc
CFLAGS ?= -O2
ECMULT_WINDOW_SIZE ?= 15
B = build

WARN = -std=c89 -pedantic -Wall -Wextra -Wno-long-long -Wno-unused-function
DEFS = -DECMULT_WINDOW_SIZE=$(ECMULT_WINDOW_SIZE)
BKINC = -Isrc -I../src
SECPFLAGS = -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -I../include -I../src

# x86-64 and AArch64: also build the bk511 8x64 assembly backend. On x86-64
# it checks the CPU for BMI2/ADX at run time, and upstream is built with its
# x86-64 assembly, as its own configure does by default. ARCH=portable (or
# any other value) builds no assembly.
ARCH := $(shell uname -m)
ifneq ($(filter x86_64 amd64,$(ARCH)),)
FE8_ASM = 1
SECPFLAGS += -DUSE_ASM_X86_64
endif
ifneq ($(filter aarch64 arm64,$(ARCH)),)
FE8_ASM = 1
endif
ifdef FE8_ASM
BENCHDEFS = -DBENCH_FE8_ASM
endif

FE8 = -DBK_FE_8X64
FE8ASM = -DBK_FE_8X64 -DBK_FE8_ASM

BK_DEPS = src/*.h src/curves/*.h src/testdata/*.h include/*.h
TESTS = $(B)/test_field_383 $(B)/test_field_511 $(B)/test_field_256 \
        $(B)/test_field_383_verify $(B)/test_field_511_verify $(B)/test_field_256_verify \
        $(B)/test_verify_383 $(B)/test_verify_511 \
        $(B)/test_verify_383_verify $(B)/test_verify_511_verify \
        $(B)/test_field_511c8 $(B)/test_field_511c8_verify \
        $(B)/test_verify_511c8 $(B)/test_verify_511c8_verify
ifdef FE8_ASM
TESTS += $(B)/test_field_511a8 $(B)/test_field_511a8_verify \
         $(B)/test_verify_511a8 $(B)/test_verify_511a8_verify \
         $(B)/test_fe8_kernel $(B)/test_dispatch
DISPATCH_PORTABLE = ./$(B)/test_dispatch portable
endif

all: $(TESTS) $(B)/verify_bench $(B)/fe_bench

$(B)/.dir:
	mkdir -p $(B)
	touch $@

# ---- Libraries -------------------------------------------------------------

$(B)/bk383.o: src/bk383.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk383.c -o $@
$(B)/bk511.o: src/bk511.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk511.c -o $@
$(B)/bk511c8.o: src/bk511.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(FE8) -DBK_API_PREFIX=bk511c8_ $(BKINC) -c src/bk511.c -o $@
$(B)/bk511a8.o: src/bk511.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(FE8ASM) -DBK_API_PREFIX=bk511a8_ $(BKINC) -c src/bk511.c -o $@

# The library a consumer links: bk511 with the backend chosen at run time.
$(B)/bk511p.o: src/bk511.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) -DBK_API_PREFIX=bk511p_ $(BKINC) -c src/bk511.c -o $@
$(B)/bk511_dispatch.o: src/bk511_dispatch.c include/bk511.h $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) -c src/bk511_dispatch.c -o $@
BK511_LIB = $(B)/bk511_dispatch.o $(B)/bk511a8.o $(B)/bk511p.o

$(B)/secp256k1.o: $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c ../src/secp256k1.c -o $@
$(B)/precomputed_ecmult.o: $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c ../src/precomputed_ecmult.c -o $@
$(B)/precomputed_ecmult_gen.o: $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(SECPFLAGS) -c ../src/precomputed_ecmult_gen.c -o $@
SECP_OBJS = $(B)/secp256k1.o $(B)/precomputed_ecmult.o $(B)/precomputed_ecmult_gen.o

# ---- Tests -----------------------------------------------------------------

$(B)/test_field_383: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) -DBK_CURVE=383 $(BKINC) src/tests.c -o $@
$(B)/test_field_511: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_256: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) -DBK_CURVE=256 $(BKINC) src/tests.c -o $@
$(B)/test_field_383_verify: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) -DVERIFY -DBK_CURVE=383 $(BKINC) src/tests.c -o $@
$(B)/test_field_511_verify: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) -DVERIFY -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_256_verify: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) -DVERIFY -DBK_CURVE=256 $(BKINC) src/tests.c -o $@

$(B)/test_verify_383: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) -DBK_CURVE=383 $(BKINC) src/test_verify.c -o $@
$(B)/test_verify_511: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) -DBK_CURVE=511 $(BKINC) src/test_verify.c -o $@
$(B)/test_verify_383_verify: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/test_verify.c -o $@
$(B)/test_verify_511_verify: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/test_verify.c -o $@

$(B)/test_field_511c8: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(FE8) -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_511c8_verify: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(FE8) -DVERIFY -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_511a8: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(FE8ASM) -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_511a8_verify: src/tests.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(FE8ASM) -DVERIFY -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_verify_511c8: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(FE8) -DBK_CURVE=511 $(BKINC) src/test_verify.c -o $@
$(B)/test_verify_511c8_verify: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(FE8) -DVERIFY -DBK_CURVE=511 $(BKINC) src/test_verify.c -o $@
$(B)/test_verify_511a8: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(FE8ASM) -DBK_CURVE=511 $(BKINC) src/test_verify.c -o $@
$(B)/test_verify_511a8_verify: src/test_verify.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(FE8ASM) -DVERIFY -DBK_CURVE=511 $(BKINC) src/test_verify.c -o $@

$(B)/test_dispatch: src/test_dispatch.c $(BK511_LIB) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(BKINC) src/test_dispatch.c $(BK511_LIB) -o $@

$(B)/test_fe8_kernel: src/test_fe8_kernel.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(BKINC) src/test_fe8_kernel.c -o $@

check: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done
	@$(DISPATCH_PORTABLE)
	@echo "check: all tests passed"

# ---- Benchmarks --------------------------------------------------------------

$(B)/vb383.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -DBK_CURVE=383 -c perf/verify_bench_one.c -o $@
$(B)/vb511.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -DBK_CURVE=511 -c perf/verify_bench_one.c -o $@
$(B)/vbsecp.o: perf/verify_bench_secp.c perf/bench_timer.h $(B)/.dir
	$(CC) $(CFLAGS) -I../include -c perf/verify_bench_secp.c -o $@
$(B)/vb511c8.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -DBK_CURVE=511 -DBENCH_PREFIX=bk511c8_ -DBENCH_ENTRY=bench_verify_bk511_8x64c -c perf/verify_bench_one.c -o $@
$(B)/vb511a8.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -DBK_CURVE=511 -DBENCH_PREFIX=bk511a8_ -DBENCH_ENTRY=bench_verify_bk511_8x64asm -c perf/verify_bench_one.c -o $@
VB_OBJS = $(B)/vb383.o $(B)/vb511.o $(B)/vb511c8.o $(B)/vbsecp.o $(B)/bk383.o $(B)/bk511.o $(B)/bk511c8.o
ifdef FE8_ASM
VB_OBJS += $(B)/vb511a8.o $(B)/bk511a8.o
endif
$(B)/verify_bench: perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS)
	$(CC) $(CFLAGS) $(BENCHDEFS) perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) -o $@

$(B)/fe_u.o: perf/fe_bench_one.c perf/bench_timer.h $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBENCH_UPSTREAM -DBENCH_TAG=upstream -c perf/fe_bench_one.c -o $@
$(B)/fe_256.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBK_CURVE=256 -DBENCH_TAG=g256 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_383.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBK_CURVE=383 -DBENCH_TAG=g383 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_511.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBK_CURVE=511 -DBENCH_TAG=g511 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_511c8.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function $(FE8) -DBK_CURVE=511 -DBENCH_TAG=g511c8 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_511a8.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function $(FE8ASM) -DBK_CURVE=511 -DBENCH_TAG=g511a8 $(BKINC) -c perf/fe_bench_one.c -o $@
FE_OBJS = $(B)/fe_u.o $(B)/fe_256.o $(B)/fe_383.o $(B)/fe_511.o $(B)/fe_511c8.o
ifdef FE8_ASM
FE_OBJS += $(B)/fe_511a8.o
endif
$(B)/fe_bench: perf/fe_bench_main.c $(FE_OBJS)
	$(CC) $(CFLAGS) $(BENCHDEFS) perf/fe_bench_main.c $(FE_OBJS) -o $@

bench: check $(B)/verify_bench $(B)/fe_bench
	./$(B)/verify_bench
	@echo
	./$(B)/fe_bench

clean:
	rm -rf $(B)

.PHONY: all check bench clean
