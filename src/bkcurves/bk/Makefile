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

# On x86-64, upstream libsecp256k1 is built with its x86-64 assembly, as its
# own configure does by default. ARCH=portable or forced widemul disables it.
ARCH := $(shell uname -m)
ifneq ($(filter x86_64 amd64,$(ARCH)),)
ifeq ($(findstring USE_FORCE_WIDEMUL_,$(CFLAGS)),)
SECPFLAGS += -DUSE_ASM_X86_64
endif
endif

BK_DEPS = src/*.h src/curves/*.h src/testdata/*.h include/*.h
TESTS = $(B)/test_field_383 $(B)/test_field_511 $(B)/test_field_256 \
        $(B)/test_field_383_verify $(B)/test_field_511_verify $(B)/test_field_256_verify \
        $(B)/test_verify_383 $(B)/test_verify_511 \
        $(B)/test_verify_383_verify $(B)/test_verify_511_verify

all: $(TESTS) $(B)/verify_bench $(B)/fe_bench

$(B)/.dir:
	mkdir -p $(B)
	touch $@

# ---- Libraries -------------------------------------------------------------

$(B)/bk383.o: src/bk383.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk383.c -o $@
$(B)/bk511.o: src/bk511.c $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk511.c -o $@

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

check: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done
	@echo "check: all tests passed"

# ---- Benchmarks --------------------------------------------------------------

$(B)/vb383.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -DBK_CURVE=383 -c perf/verify_bench_one.c -o $@
$(B)/vb511.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -DBK_CURVE=511 -c perf/verify_bench_one.c -o $@
$(B)/vbsecp.o: perf/verify_bench_secp.c perf/bench_timer.h $(B)/.dir
	$(CC) $(CFLAGS) -I../include -c perf/verify_bench_secp.c -o $@
VB_OBJS = $(B)/vb383.o $(B)/vb511.o $(B)/vbsecp.o $(B)/bk383.o $(B)/bk511.o
$(B)/verify_bench: perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS)
	$(CC) $(CFLAGS) perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) -o $@

$(B)/fe_u.o: perf/fe_bench_one.c perf/bench_timer.h $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBENCH_UPSTREAM -DBENCH_TAG=upstream -c perf/fe_bench_one.c -o $@
$(B)/fe_256.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBK_CURVE=256 -DBENCH_TAG=g256 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_383.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBK_CURVE=383 -DBENCH_TAG=g383 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_511.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.dir
	$(CC) $(CFLAGS) -Wno-unused-function -DBK_CURVE=511 -DBENCH_TAG=g511 $(BKINC) -c perf/fe_bench_one.c -o $@
FE_OBJS = $(B)/fe_u.o $(B)/fe_256.o $(B)/fe_383.o $(B)/fe_511.o
$(B)/fe_bench: perf/fe_bench_main.c $(FE_OBJS)
	$(CC) $(CFLAGS) perf/fe_bench_main.c $(FE_OBJS) -o $@

bench: check $(B)/verify_bench $(B)/fe_bench
	./$(B)/verify_bench
	@echo
	./$(B)/fe_bench

clean:
	rm -rf $(B)

.PHONY: all check bench clean
