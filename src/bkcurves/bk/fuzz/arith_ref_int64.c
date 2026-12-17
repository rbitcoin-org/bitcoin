/* 32-bit / int64 fallback backend compilation unit for fuzz_arith_diff. */
#define USE_FORCE_WIDEMUL_INT64
#define BK_ARITH_REF_FN bk_fuzz_arith_int64
#include "arith_ref_impl.h"
