#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test Pay-to-Merkle-Root outputs (BIP 360, version 0.13.0).

A P2MR output is a witness v2 program of 32 bytes, the root of a script tree.
It is spent like a Taproot script path whose control block has no internal
key. Leaves of version 0xc0 run as BIP 342 tapscript, at every depth of the
tree, including a tree of a single leaf; other leaf versions succeed. The
tapscript keys of bip-bk-tapscript work in P2MR as they do in Taproot.

Spends go in blocks: relay policy does not concern this test.
"""

from test_framework import bk
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import (
    compute_xonly_pubkey,
    generate_privkey,
    sign_schnorr,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    ANNEX_TAG,
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_2,
    OP_2DUP,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_FALSE,
    OP_NUMEQUAL,
    TaprootSignatureHash,
    taproot_tree_helper,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000

ERR_SIG = "Invalid Schnorr signature"
ERR_BK_SIG = "Invalid bk signature"
ERR_MISMATCH = "Witness program hash mismatch"
ERR_CONTROL_SIZE = "Invalid Taproot control block size"
ERR_CONTROL_BIT = "The lowest bit of the first byte of a P2MR control block must be set"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"


class Tree:
    """A P2MR output of the given (name, script[, leaf version]) leaves."""

    def __init__(self, scripts):
        leaves, root = taproot_tree_helper(scripts)
        self.leaves = {name: (version, script, branch) for name, version, script, branch, _ in leaves}
        self.spk = CScript([OP_2, root])

    def control(self, name):
        version, _, branch = self.leaves[name]
        return bytes([version | 1]) + branch


class P2MRTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-testactivationheight=p2mr@1"]]

    def block_submit(self, txs, err, msg):
        """err None: the block must be accepted; else rejected with err in the reason."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=node.getblock(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        res = node.submitblock(block.serialize().hex())
        if err is None:
            assert_equal(res, None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        else:
            assert res is not None and err in res, f"{msg}: expected '{err}', got {res}"
            assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"  {'accepted' if err is None else 'rejected'}: {msg}")

    def fund(self, tree, count):
        """count confirmed outputs to tree's scriptPubKey."""
        node = self.nodes[0]
        utxos = []
        for _ in range(count):
            res = self.wallet.send_to(from_node=node, scriptPubKey=tree.spk, amount=AMOUNT)
            utxos.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, tree.spk)))
        self.generate(node, 1)
        return iter(utxos)

    @staticmethod
    def spend(utxo):
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, CScript([b"\x01" * 20]))]
        return tx, [utxo[1]]

    @staticmethod
    def sighash(tx, spent, tree, name, key_version=0, annex=None):
        version, script, _ = tree.leaves[name]
        return TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=script, leaf_ver=version,
                                    codeseparator_pos=0xffffffff, annex=annex, key_version=key_version)

    def attempt(self, utxos, tree, name, make_stack, err, msg, *, control=None, annex=None):
        tx, spent = self.spend(next(utxos))
        _, script, _ = tree.leaves[name]
        stack = make_stack(tx, spent) + [bytes(script), tree.control(name) if control is None else control]
        if annex is not None:
            stack.append(annex)
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        self.block_submit([tx], err, msg)

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)

        sk = generate_privkey()
        pk = compute_xonly_pubkey(sk)[0]
        bk_sk = (7).to_bytes(bk.BK383.size, "big")
        bk_pk = bk.pubkey_gen(bk.BK383, bk_sk)

        def schnorr(tree, name, annex=None):
            return lambda tx, sp: [sign_schnorr(sk, self.sighash(tx, sp, tree, name, annex=annex), bytes(32))]

        def bk383(tree, name):
            return lambda tx, sp: [bk.sign(bk.BK383, self.sighash(tx, sp, tree, name, key_version=0x01), bk_sk, bytes(32))]

        self.log.info("Script tree of depth 2: secp256k1 and bk383 leaves run as tapscript")
        tree = Tree([("secp", CScript([pk, OP_CHECKSIG])),
                     [("bk383", CScript([bk_pk, OP_CHECKSIG])),
                      ("reuse", CScript([bk_pk] + [OP_2DUP, OP_CHECKSIGVERIFY] * 3 + [OP_CHECKSIG])),
                      ("future", CScript([OP_FALSE]), 0xc2)]])
        utxos = self.fund(tree, 14)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), None, "secp256k1 key, valid signature")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b"\x01" * 64], ERR_SIG, "secp256k1 key, invalid signature")
        self.attempt(utxos, tree, "secp", lambda tx, sp: [b""], ERR_EVAL_FALSE, "secp256k1 key, empty signature leaves false")
        self.attempt(utxos, tree, "bk383", bk383(tree, "bk383"), None, "bk383 key, valid signature")
        self.attempt(utxos, tree, "bk383", lambda tx, sp: [b"\x01" * 96], ERR_BK_SIG, "bk383 key, invalid signature")
        self.attempt(utxos, tree, "reuse", bk383(tree, "reuse"), ERR_WEIGHT, "four bk383 checks exhaust the budget")
        self.attempt(utxos, tree, "future", lambda tx, sp: [], None, "leaf version 0xc2 succeeds unexecuted")
        bad_bit = bytes([tree.control("secp")[0] & 0xfe]) + tree.control("secp")[1:]
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_CONTROL_BIT, "lowest bit of the control byte unset",
                     control=bad_bit)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_CONTROL_SIZE, "control block of 1 + 32m + 1 bytes",
                     control=tree.control("secp") + b"\x00")
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_MISMATCH, "control block with a Taproot internal key",
                     control=tree.control("secp")[:1] + pk + tree.control("secp")[1:])
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_MISMATCH, "Merkle path of another leaf",
                     control=tree.control("bk383"))
        annex = bytes([ANNEX_TAG])
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp"), ERR_SIG, "with an annex the signature does not cover",
                     annex=annex)
        self.attempt(utxos, tree, "secp", schnorr(tree, "secp", annex), None, "with an annex the signature covers",
                     annex=annex)
        self.attempt(utxos, tree, "future", lambda tx, sp: [], None, "leaf version 0xc2 with an annex",
                     annex=bytes([ANNEX_TAG, 1]))

        self.log.info("Script tree of depth 0: its one leaf runs too (BIP 360 0.13.0)")
        nofn = [bk_pk, OP_CHECKSIG, pk, OP_CHECKSIGADD, OP_2, OP_NUMEQUAL]
        single = Tree([("leaf", CScript(nofn))])
        assert_equal(single.control("leaf"), bytes([LEAF_VERSION_TAPSCRIPT | 1]))
        utxos = self.fund(single, 3)

        def both(tx, sp):
            msg_secp = self.sighash(tx, sp, single, "leaf")
            msg_bk = self.sighash(tx, sp, single, "leaf", key_version=0x01)
            return [sign_schnorr(sk, msg_secp, bytes(32)), bk.sign(bk.BK383, msg_bk, bk_sk, bytes(32))]
        self.attempt(utxos, single, "leaf", both, None, "2-of-2 of bk383 and secp256k1 keys")
        self.attempt(utxos, single, "leaf", lambda tx, sp: [b"", b""], ERR_EVAL_FALSE, "empty signatures leave 0")
        self.attempt(utxos, single, "leaf", lambda tx, sp: [b"\x01" * 64, b""], ERR_SIG, "invalid signature")

        self.log.info("Witness stacks too small for a script path")
        utxos = self.fund(tree, 2)
        tx, _ = self.spend(next(utxos))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [tree.control("future")]
        self.block_submit([tx], ERR_MISMATCH, "one element")
        tx, _ = self.spend(next(utxos))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [tree.control("future"), bytes([ANNEX_TAG])]
        self.block_submit([tx], ERR_MISMATCH, "two elements, the last an annex")


if __name__ == '__main__':
    P2MRTest(__file__).main()
