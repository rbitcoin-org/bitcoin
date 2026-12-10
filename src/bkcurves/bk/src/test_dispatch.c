/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* The run-time dispatching bk511 through its public API, on each backend:
 * "test_dispatch" lets init choose; "test_dispatch portable" forces 9x57. */

#include <stdio.h>
#include <string.h>

#include "../include/bk511.h"

#define BK_L 64
#include "testdata/bk511_sigs.h"

int bk511_init_backend(int allow_asm);

static int verify(const unsigned char *pk, const unsigned char *sig, size_t siglen, const unsigned char *msg, size_t msglen) {
    bk511_pubkey p;
    return siglen == 2 * BK_L && bk511_pubkey_parse(&p, pk) && bk511_schnorr_verify(sig, msg, msglen, &p);
}

int main(int argc, char **argv) {
    int portable = argc > 1 && strcmp(argv[1], "portable") == 0;
    int backend = bk511_init_backend(!portable), i, failures = 0;
    unsigned char sig[2 * BK_L];
    if (backend == 0 || (portable && backend != 1) || !bk511_init() || bk511_init_backend(portable) != backend) {
        printf("bk511 dispatch: init chose backend %d\n", backend);
        return 1;
    }
    for (i = 0; i < TD_BIP_COUNT; i++) {
        if (verify(td_bip[i].pk, td_bip[i].sig, td_bip[i].siglen, td_bip_msgs + td_bip[i].msgoff, td_bip[i].msglen) != td_bip[i].expect) failures++;
    }
    for (i = 0; i < TD_BENCH_COUNT; i++) {
        const unsigned char *m = td_bench_msgs + td_bench[i].msgoff;
        if (!verify(td_bench[i].pk, td_bench[i].sig, 2 * BK_L, m, 32)) failures++;
        memcpy(sig, td_bench[i].sig, sizeof(sig));
        sig[BK_L + 1 + i % (BK_L - 1)] ^= 1;
        if (verify(td_bench[i].pk, sig, 2 * BK_L, m, 32)) failures++;
    }
    if (failures) {
        printf("bk511 dispatch (%s): %d FAILED\n", backend == 2 ? "assembly" : "portable", failures);
        return 1;
    }
    printf("bk511 dispatch (%s): all tests passed\n", backend == 2 ? "assembly" : "portable");
    return 0;
}
