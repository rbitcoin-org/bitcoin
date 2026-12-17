# libbkcurves: build, test and benchmark with a C compiler and GNU make
# (gmake on the BSDs).
#
#   make            build the bk383/bk511 objects, tests and benchmarks
#   make check      run every test (field, scalar, group, hash, verify, exhaustive)
#   make check-ctime  run constant-time tests under Valgrind
#   make bench      run the tests, then the benchmarks
#   ./bench.sh      the same, plus machine details, into one file to share
#
# Override CC, CFLAGS or ECMULT_WINDOW_SIZE on the command line, for example
#   make bench CC=clang CFLAGS="-O3 -march=native"
# The same CC and CFLAGS build upstream libsecp256k1 (../src) for comparison.

CC ?= cc
AR ?= ar
CFLAGS ?= -O2
ECMULT_WINDOW_SIZE ?= 15
B = build

WARN = -std=c89 -pedantic -Wall -Wextra -Wno-long-long -Wno-unused-function
BK_MODULES ?= -DENABLE_MODULE_ECDH -DENABLE_MODULE_RECOVERY -DENABLE_MODULE_EXTRAKEYS -DENABLE_MODULE_SCHNORRSIG -DENABLE_MODULE_MUSIG -DENABLE_MODULE_ELLSWIFT -DENABLE_MODULE_SILENTPAYMENTS
DEFS = -DECMULT_WINDOW_SIZE=$(ECMULT_WINDOW_SIZE) $(BK_MODULES)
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

BK_DEPS = src/*.h src/curves/*.h src/testdata/*.h src/modules/*/*.h include/*.h ../src/*.h
SECP_DEPS = ../include/*.h ../src/*.h ../src/modules/*/*.h
TESTS = $(B)/test_field_383 $(B)/test_field_511 $(B)/test_field_256 \
        $(B)/test_field_383_verify $(B)/test_field_511_verify $(B)/test_field_256_verify \
        $(B)/test_verify_383 $(B)/test_verify_511 \
        $(B)/test_verify_383_verify $(B)/test_verify_511_verify \
        $(B)/test_exhaustive_383 $(B)/test_exhaustive_511 \
        $(B)/test_exhaustive_383_verify $(B)/test_exhaustive_511_verify \
        $(B)/test_exhaustive_order_383 $(B)/test_exhaustive_order_511 \
        $(B)/test_exhaustive_order_383_verify $(B)/test_exhaustive_order_511_verify \
        $(B)/test_link

all: $(B)/libbk383.a $(B)/libbk511.a $(TESTS) $(B)/verify_bench $(B)/fe_bench

$(B)/.dir:
	mkdir -p $(B)
	touch $@

# Track compiler and flag overrides so changing CC/CFLAGS/DEFS rebuilds cleanly.
BUILD_FLAGS := $(strip $(CC) | $(CFLAGS) | $(CPPFLAGS) | $(DEFS) | $(SECPFLAGS))
OLD_FLAGS := $(shell cat $(B)/.flags 2>/dev/null)
ifneq ($(BUILD_FLAGS),$(OLD_FLAGS))
$(B)/.flags: FORCE
endif
SQUOTE := '
$(B)/.flags: $(B)/.dir
	@printf '%s\n' '$(subst $(SQUOTE),$(SQUOTE)\$(SQUOTE)$(SQUOTE),$(BUILD_FLAGS))' > $@

# ---- Libraries -------------------------------------------------------------

$(B)/bk383.o: src/bk383.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk383.c -o $@
$(B)/bk511.o: src/bk511.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/bk511.c -o $@
$(B)/precomputed_ecmult_bk383.o: src/precomputed_ecmult_bk383.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_bk383.c -o $@
$(B)/precomputed_ecmult_bk511.o: src/precomputed_ecmult_bk511.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_bk511.c -o $@
$(B)/precomputed_ecmult_gen_bk383.o: src/precomputed_ecmult_gen_bk383.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_gen_bk383.c -o $@
$(B)/precomputed_ecmult_gen_bk511.o: src/precomputed_ecmult_gen_bk511.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) $(BKINC) -c src/precomputed_ecmult_gen_bk511.c -o $@
BK383_PRE_OBJS = $(B)/precomputed_ecmult_bk383.o $(B)/precomputed_ecmult_gen_bk383.o
BK511_PRE_OBJS = $(B)/precomputed_ecmult_bk511.o $(B)/precomputed_ecmult_gen_bk511.o

$(B)/libbk383.a: $(B)/bk383.o $(BK383_PRE_OBJS)
	rm -f $@
	$(AR) rcs $@ $(B)/bk383.o $(BK383_PRE_OBJS)
$(B)/libbk511.a: $(B)/bk511.o $(BK511_PRE_OBJS)
	rm -f $@
	$(AR) rcs $@ $(B)/bk511.o $(BK511_PRE_OBJS)

$(B)/precompute_ecmult_383: src/precompute_ecmult.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/precompute_ecmult.c -o $@
$(B)/precompute_ecmult_511: src/precompute_ecmult.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/precompute_ecmult.c -o $@
$(B)/precompute_ecmult_gen_383: src/precompute_ecmult_gen.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/precompute_ecmult_gen.c -o $@
$(B)/precompute_ecmult_gen_511: src/precompute_ecmult_gen.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/precompute_ecmult_gen.c -o $@

precompute-ecmult: $(B)/precompute_ecmult_383 $(B)/precompute_ecmult_511
	./$(B)/precompute_ecmult_383
	./$(B)/precompute_ecmult_511

precompute-ecmult-gen: $(B)/precompute_ecmult_gen_383 $(B)/precompute_ecmult_gen_511
	./$(B)/precompute_ecmult_gen_383
	./$(B)/precompute_ecmult_gen_511

$(B)/secp256k1.o: ../src/secp256k1.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c ../src/secp256k1.c -o $@
$(B)/precomputed_ecmult.o: ../src/precomputed_ecmult.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -DECMULT_WINDOW_SIZE=15 -c ../src/precomputed_ecmult.c -o $@
$(B)/precomputed_ecmult_gen.o: ../src/precomputed_ecmult_gen.c $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(SECPFLAGS) -c ../src/precomputed_ecmult_gen.c -o $@
SECP_OBJS = $(B)/secp256k1.o $(B)/precomputed_ecmult.o $(B)/precomputed_ecmult_gen.o

# ---- Tests -----------------------------------------------------------------

$(B)/test_field_383: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=383 $(BKINC) src/tests.c -o $@
$(B)/test_field_511: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_256: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=256 $(BKINC) src/tests.c -o $@
$(B)/test_field_383_verify: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DBK_CURVE=383 $(BKINC) src/tests.c -o $@
$(B)/test_field_511_verify: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DBK_CURVE=511 $(BKINC) src/tests.c -o $@
$(B)/test_field_256_verify: src/tests.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DVERIFY -DBK_CURVE=256 $(BKINC) src/tests.c -o $@

$(B)/test_verify_383: src/test_verify.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=383 $(BKINC) src/test_verify.c $(BK383_PRE_OBJS) -o $@
$(B)/test_verify_511: src/test_verify.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=511 $(BKINC) src/test_verify.c $(BK511_PRE_OBJS) -o $@
$(B)/test_verify_383_verify: src/test_verify.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/test_verify.c $(BK383_PRE_OBJS) -o $@
$(B)/test_verify_511_verify: src/test_verify.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/test_verify.c $(BK511_PRE_OBJS) -o $@

$(B)/test_exhaustive_383: src/tests_exhaustive.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=383 $(BKINC) src/tests_exhaustive.c $(BK383_PRE_OBJS) -o $@
$(B)/test_exhaustive_511: src/tests_exhaustive.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=511 $(BKINC) src/tests_exhaustive.c $(BK511_PRE_OBJS) -o $@
$(B)/test_exhaustive_383_verify: src/tests_exhaustive.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 $(BKINC) src/tests_exhaustive.c $(BK383_PRE_OBJS) -o $@
$(B)/test_exhaustive_511_verify: src/tests_exhaustive.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 $(BKINC) src/tests_exhaustive.c $(BK511_PRE_OBJS) -o $@

$(B)/test_exhaustive_order_383: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=383 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_511: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=511 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_383_verify: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=383 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@
$(B)/test_exhaustive_order_511_verify: src/tests_exhaustive.c $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVERIFY -DBK_CURVE=511 -DEXHAUSTIVE_TEST_ORDER=19 $(BKINC) src/tests_exhaustive.c -o $@

check-exhaustive-orders: $(B)/.flags
	@for spec in 383:7 383:19 383:97 511:7 511:19 511:43; do \
	  c=$${spec%:*}; o=$${spec#*:}; \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=$$c -DEXHAUSTIVE_TEST_ORDER=$$o $(BKINC) src/tests_exhaustive.c -o $(B)/test_ex_ord_$${c}_$${o} || exit 1; \
	  ./$(B)/test_ex_ord_$${c}_$${o} || exit 1; \
	done
	@echo "check-exhaustive-orders: all small-order exhaustive tests passed"

# ---- Differential fuzzing harnesses (standalone smoke & libFuzzer) ---------

FUZZ_PROTO_TARGETS = fuzz_ecdsa_der fuzz_pubkey fuzz_schnorr_diff fuzz_musig fuzz_silentpayments fuzz_ellswift
FUZZ_CFLAGS ?= -O2 -g -fsanitize=fuzzer,address,undefined

check-fuzz: $(BK383_PRE_OBJS) $(BK511_PRE_OBJS) $(B)/.flags
	@mkdir -p $(B)/fuzz
	@for c in 383 511; do \
	  pre="$(B)/precomputed_ecmult_bk$$c.o $(B)/precomputed_ecmult_gen_bk$$c.o"; \
	  for t in $(FUZZ_PROTO_TARGETS); do \
	    echo "check-fuzz: $${t}_$${c}"; \
	    $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DBK_CURVE=$$c $(BKINC) fuzz/$$t.c fuzz/fuzz_standalone_main.c $$pre -o $(B)/fuzz/$${t}_$${c} || exit 1; \
	    ./$(B)/fuzz/$${t}_$${c} || exit 1; \
	  done; \
	  echo "check-fuzz: fuzz_arith_diff_$${c}"; \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=$$c $(BKINC) -c fuzz/arith_ref_int128.c -o $(B)/fuzz/arith_ref_int128_$$c.o || exit 1; \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=$$c $(BKINC) -c fuzz/arith_ref_int64.c -o $(B)/fuzz/arith_ref_int64_$$c.o || exit 1; \
	  $(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) -DBK_CURVE=$$c fuzz/fuzz_arith_diff.c fuzz/fuzz_standalone_main.c $(B)/fuzz/arith_ref_int128_$$c.o $(B)/fuzz/arith_ref_int64_$$c.o -o $(B)/fuzz/fuzz_arith_diff_$$c || exit 1; \
	  ./$(B)/fuzz/fuzz_arith_diff_$$c || exit 1; \
	done
	@echo "check-fuzz: all 14 standalone fuzz targets passed"

fuzz-libfuzzer: $(B)/.dir
	@mkdir -p $(B)/fuzz-lf
	@for c in 383 511; do \
	  for t in $(FUZZ_PROTO_TARGETS); do \
	    $(CC) $(FUZZ_CFLAGS) $(WARN) $(DEFS) -DBK_CURVE=$$c $(BKINC) fuzz/$$t.c src/precomputed_ecmult_bk$$c.c src/precomputed_ecmult_gen_bk$$c.c -o $(B)/fuzz-lf/$${t}_$${c} || exit 1; \
	  done; \
	  $(CC) $(FUZZ_CFLAGS) $(WARN) -DBK_CURVE=$$c $(BKINC) -c fuzz/arith_ref_int128.c -o $(B)/fuzz-lf/arith_ref_int128_$$c.o || exit 1; \
	  $(CC) $(FUZZ_CFLAGS) $(WARN) -DBK_CURVE=$$c $(BKINC) -c fuzz/arith_ref_int64.c -o $(B)/fuzz-lf/arith_ref_int64_$$c.o || exit 1; \
	  $(CC) $(FUZZ_CFLAGS) $(WARN) -DBK_CURVE=$$c fuzz/fuzz_arith_diff.c $(B)/fuzz-lf/arith_ref_int128_$$c.o $(B)/fuzz-lf/arith_ref_int64_$$c.o -o $(B)/fuzz-lf/fuzz_arith_diff_$$c || exit 1; \
	done
	@echo "fuzz-libfuzzer: built 14 libFuzzer targets in $(B)/fuzz-lf/"

$(B)/test_link: src/test_link.c include/*.h ../include/secp256k1.h $(B)/libbk383.a $(B)/libbk511.a $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(BK_MODULES) -DBK383_STATIC -DBK511_STATIC -Iinclude -I../include src/test_link.c $(B)/libbk383.a $(B)/libbk511.a -o $@

check: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done
	@echo "check: all tests passed"

$(B)/ctime_tests_383: src/ctime_tests.c $(BK383_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVALGRIND -DBK_CURVE=383 $(BKINC) src/ctime_tests.c $(BK383_PRE_OBJS) -o $@
$(B)/ctime_tests_511: src/ctime_tests.c $(BK511_PRE_OBJS) $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) $(WARN) $(DEFS) -DVALGRIND -DBK_CURVE=511 $(BKINC) src/ctime_tests.c $(BK511_PRE_OBJS) -o $@

check-ctime: $(B)/ctime_tests_383 $(B)/ctime_tests_511
	valgrind --error-exitcode=42 ./$(B)/ctime_tests_383
	valgrind --error-exitcode=42 ./$(B)/ctime_tests_511
	@echo "check-ctime: all constant-time tests passed"

# ---- Benchmarks --------------------------------------------------------------

$(B)/vb383.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -DBK_CURVE=383 -c perf/verify_bench_one.c -o $@
$(B)/vb511.o: perf/verify_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -DBK_CURVE=511 -c perf/verify_bench_one.c -o $@
$(B)/vbsecp.o: perf/verify_bench_secp.c perf/bench_timer.h $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -I../include -c perf/verify_bench_secp.c -o $@
VB_OBJS = $(B)/vb383.o $(B)/vb511.o $(B)/vbsecp.o $(B)/bk383.o $(B)/bk511.o $(BK383_PRE_OBJS) $(BK511_PRE_OBJS)
$(B)/verify_bench: perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) perf/verify_bench_main.c $(VB_OBJS) $(SECP_OBJS) -o $@

$(B)/fe_u.o: perf/fe_bench_one.c perf/bench_timer.h $(SECP_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBENCH_UPSTREAM -DBENCH_TAG=upstream -c perf/fe_bench_one.c -o $@
$(B)/fe_256.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBK_CURVE=256 -DBENCH_TAG=g256 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_383.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBK_CURVE=383 -DBENCH_TAG=g383 $(BKINC) -c perf/fe_bench_one.c -o $@
$(B)/fe_511.o: perf/fe_bench_one.c perf/bench_timer.h $(BK_DEPS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) -Wno-unused-function -DBK_CURVE=511 -DBENCH_TAG=g511 $(BKINC) -c perf/fe_bench_one.c -o $@
FE_OBJS = $(B)/fe_u.o $(B)/fe_256.o $(B)/fe_383.o $(B)/fe_511.o
$(B)/fe_bench: perf/fe_bench_main.c $(FE_OBJS) $(B)/.flags
	$(CC) $(CFLAGS) $(CPPFLAGS) perf/fe_bench_main.c $(FE_OBJS) -o $@

bench: check $(B)/verify_bench $(B)/fe_bench
	./$(B)/verify_bench
	@echo
	./$(B)/fe_bench

clean:
	rm -rf $(B)

.PHONY: all check check-exhaustive-orders check-fuzz fuzz-libfuzzer check-ctime bench precompute-ecmult precompute-ecmult-gen clean FORCE
