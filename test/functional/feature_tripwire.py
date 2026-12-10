#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test OP_TRIPWIRE (bip-tripwire).

Each key length 32, 48, 49 and 64 has a tripwire output: the P2MR output of the
single leaf <K_L> OP_CHECKSIG (OP_CHECKSHRINCS for 49). On regtest the keys
have known secrets, so this test can spend them. A block that spends one trips
that length for its descendants. In a tapscript that contains OP_TRIPWIRE, the
opcode replaces a key of a tripped length with 0xdead, and every signature
opcode treats a 2-byte key as it treats an empty signature.

Checked here: the trip starts at the next block, persists across a restart,
is undone by a reorganization, and evicts mempool spends whose scripts use
OP_TRIPWIRE; dead keys in each signature opcode; 2-byte keys outside tripwire
scripts; and that dead keys spend no validation weight.

Spends go in blocks, except the mempool checks, which use secp256k1 keys.
"""

import hashlib

from test_framework import bk
from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.crypto import shrincs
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
    CScript,
    OP_0,
    OP_2,
    OP_CHECKSHRINCS,
    OP_CHECKSHRINCSADD,
    OP_CHECKSHRINCSVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_EQUAL,
    OP_NIP,
    OP_NUMEQUAL,
    OP_OVER,
    OP_SWAP,
    OP_TRIPWIRE,
    OP_TRUE,
    TaprootSignatureHash,
    taproot_tree_helper,
)
from test_framework.script_assets import AssetDump, FLAGS_ALL
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000

ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_CHECKSIGVERIFY = "Script failed an OP_CHECKSIGVERIFY operation"
ERR_CHECKSHRINCSVERIFY = "Script failed an OP_CHECKSHRINCSVERIFY operation"
ERR_STACK = "Operation not valid with the current stack size"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_SHRINCS_SIZE = "Invalid SHRINCS public key size"

# Regtest tripwire secrets (bip-tripwire, Tripwire keys and outputs).
TW_SK32 = bytes.fromhex("36d7f79a007372fc10c1bf4eaa4d1fd4bc1c236c51639a42791245f1477a5f46")
TW_SK48 = bytes.fromhex("4abec25a42b8bc7f0bb65083da661e2a3a2c918d0aaae94ddc9ce576a279d63d734b38e791995dc849dcb8bfaf744c55")
TW_SK64 = bytes.fromhex("5495c6d38698c4cf30ad17b292a6a7fa33b809da677b5a6f7d3d4ab5108f387437d625e1d7308f2a0f62badb095348eb52dc7ca94264b8a52b0f52bb848f4675")
TW_SEED49 = bytes.fromhex("c2d6f43aee7bf561c0f04f96c636e1d10afb4800d3a0883519b6568ccbb3168df1aef3238f16f51b649e61222864501f")

DEAD = bytes([0xde, 0xad])
KEY_VERSION = {32: 0x00, 48: 0x01, 49: 0x03, 64: 0x02}
REQUIRES = {32: set(), 48: {"BKCURVES"}, 49: {"CHECKSHRINCS"}, 64: {"BKCURVES"}}


class Leaf:
    """A P2MR output of one tapscript leaf."""

    def __init__(self, script):
        self.script = CScript(script)
        leaves, root = taproot_tree_helper([("leaf", self.script)])
        self.spk = CScript([OP_2, root])

    def control(self):
        return bytes([0xc0 | 1])


class Signer:
    """A key of one length: its pubkey, and a signature over a sighash."""

    def __init__(self, length, secret):
        self.length = length
        if length == 32:
            self.sk = secret
            self.pk = compute_xonly_pubkey(secret)[0]
        elif length in (48, 64):
            self.curve = bk.BK383 if length == 48 else bk.BK511
            self.sk = secret
            self.pk = bk.pubkey_gen(self.curve, secret)
        else:
            self.sk, pk = shrincs.shrincs_keygen(secret, bytes([0, 4]))
            self.pk = b"\x00" + pk
        assert_equal(len(self.pk), length)

    def checksig(self):
        return OP_CHECKSHRINCS if self.length == 49 else OP_CHECKSIG

    def checksigverify(self):
        return OP_CHECKSHRINCSVERIFY if self.length == 49 else OP_CHECKSIGVERIFY

    def checksigadd(self):
        return OP_CHECKSHRINCSADD if self.length == 49 else OP_CHECKSIGADD

    def sign(self, msg):
        if self.length == 32:
            return sign_schnorr(self.sk, msg, bytes(32))
        if self.length in (48, 64):
            return bk.sign(self.curve, msg, self.sk, bytes(32))
        return shrincs.shrincs_sign(msg, b"bitcoin/tapscript", self.sk, None, None)


class TripwireTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--dumpassets", dest="dump_assets", default=None,
                            help="append every spend, as script_assets_test entries, to this JSON file")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def tripped_flags(self):
        return [f"TRIPPED{length}" for length in sorted(self.tripped)]

    def flags(self):
        return ",".join([FLAGS_ALL] + self.tripped_flags())

    def make_block(self, txs):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblock(tip)["time"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def block_submit(self, txs, err, msg):
        """err None: the block must be accepted; else rejected with err in the reason."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = self.make_block(txs)
        res = node.submitblock(block.serialize().hex())
        if err is None:
            assert_equal(res, None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        else:
            assert res is not None and err in res, f"{msg}: expected '{err}', got {res}"
            assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"  {'accepted' if err is None else 'rejected'}: {msg}")
        return block

    def fund(self, leaf, count=1):
        node = self.nodes[0]
        utxos = []
        for _ in range(count):
            res = self.wallet.send_to(from_node=node, scriptPubKey=leaf.spk, amount=AMOUNT)
            utxos.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, leaf.spk)))
        self.generate(node, 1)
        return utxos

    def spend_tx(self, utxo, leaf, make_stack, version=2):
        tx = CTransaction()
        tx.version = version
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        spent = [utxo[1]]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = make_stack(tx, spent) + [bytes(leaf.script), leaf.control()]
        return tx, spent

    @staticmethod
    def sighash(tx, spent, leaf, key_version):
        return TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=0xc0,
                                    codeseparator_pos=0xffffffff, key_version=key_version)

    def sig_by(self, signer, leaf):
        return lambda tx, sp: [signer.sign(self.sighash(tx, sp, leaf, KEY_VERSION[signer.length]))]

    def attempt(self, leaf, make_stack, err, msg, requires):
        utxo = self.fund(leaf)[0]
        tx, spent = self.spend_tx(utxo, leaf, make_stack)
        self.dump.add(tx, spent, 0, self.flags(), f"tripwire/{msg}", err, {"P2MR", "TRIPWIRE"} | requires)
        self.block_submit([tx], err, msg)

    def user_leaf(self, signer, op=None):
        """<pk> OP_TRIPWIRE OP_CHECKSIG (or another signature opcode)."""
        return Leaf([signer.pk, OP_TRIPWIRE, op if op is not None else signer.checksig()])

    def check_users(self, expect_tripped):
        """A user's <pk> OP_TRIPWIRE OP_CHECKSIG spend, for each length."""
        for length, signer in self.users.items():
            tripped = length in expect_tripped
            leaf = self.user_leaf(signer)
            self.attempt(leaf, self.sig_by(signer, leaf), ERR_EVAL_FALSE if tripped else None,
                         f"{length}-byte key, {'tripped: dead' if tripped else 'not tripped: valid signature'}",
                         REQUIRES[length])

    def trip(self, lengths, also=()):
        """Mine a block that spends the tripwire outputs of lengths, with the txs in also."""
        txs = list(also)
        for length in lengths:
            signer, leaf, utxo = self.tripwires[length]
            # Version 5 is non-standard: after a reorganization the spend cannot return to the
            # mempool and trip again in the next block this test mines.
            tx, _ = self.spend_tx(utxo, leaf, self.sig_by(signer, leaf), version=5)
            txs.append(tx)
        return self.block_submit(txs, None, f"spend the tripwire outputs of {sorted(lengths)}")

    def run_test(self):
        node = self.nodes[0]
        self.dump = AssetDump(self.options.dump_assets)
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 101)
        self.tripped = set()

        self.users = {
            32: Signer(32, generate_privkey()),
            48: Signer(48, (7).to_bytes(48, "big")),
            49: Signer(49, hashlib.sha384(b"tripwire user").digest()),
            64: Signer(64, (11).to_bytes(64, "big")),
        }
        self.tripwires = {}
        for length, secret in ((32, TW_SK32), (48, TW_SK48), (49, TW_SEED49), (64, TW_SK64)):
            signer = Signer(length, secret)
            leaf = Leaf([signer.pk, signer.checksig()])
            self.tripwires[length] = (signer, leaf, self.fund(leaf)[0])

        self.log.info("Nothing tripped: keys pass OP_TRIPWIRE unchanged")
        self.check_users(set())
        self.attempt(Leaf([OP_TRIPWIRE, OP_TRUE]), lambda tx, sp: [], ERR_STACK, "empty stack", set())
        self.attempt(Leaf([OP_TRIPWIRE]), lambda tx, sp: [b"\x01" * 31], None,
                     "a 31-byte element is left alone", set())
        self.dead_keys()

        self.log.info("Trip 32 with a mempool spend waiting: it is evicted")
        user32 = self.users[32]
        leaf = self.user_leaf(user32)
        pending = self.fund(leaf, 2)
        tx_pool, _ = self.spend_tx(pending[0], leaf, self.sig_by(user32, leaf))
        node.sendrawtransaction(tx_pool.serialize().hex())
        tx_same, _ = self.spend_tx(pending[1], leaf, self.sig_by(user32, leaf))
        trip_block = self.trip([32], also=[tx_same])
        self.log.info("  the tripping block itself still accepts a 32-byte spend")
        assert tx_pool.txid_hex not in node.getrawmempool()
        self.tripped = {32}
        self.check_users({32})
        # Policy must reject it: the consensus re-check behind it logs a bug if it has to.
        with node.assert_debug_log([], unexpected_msgs=["BUG!"]):
            assert_raises_rpc_error(-26, ERR_EVAL_FALSE, node.sendrawtransaction, tx_pool.serialize().hex())

        self.log.info("The trip survives a restart")
        self.restart_node(0)
        self.attempt(leaf, self.sig_by(user32, leaf), ERR_EVAL_FALSE, "32-byte key, tripped: dead after a restart", set())

        self.log.info("A reorganization that removes the tripping block removes the trip")
        node.invalidateblock(trip_block.hash_hex)
        self.tripped = set()
        node.sendrawtransaction(tx_pool.serialize().hex())
        assert tx_pool.txid_hex in node.getrawmempool()
        self.check_users(set())

        self.log.info("Trip every length; one block can trip several")
        self.trip([32, 48])
        self.tripped = {32, 48}
        self.check_users({32, 48})
        self.trip([49, 64])
        self.tripped = {32, 48, 49, 64}
        self.check_users({32, 48, 49, 64})
        self.tripped_semantics()

        self.dump.write()

    def dead_keys(self):
        """2-byte keys in and out of tripwire scripts. Nothing need be tripped for these."""
        self.log.info("Dead keys: a 2-byte key in a tripwire script acts as an empty signature")
        sig = lambda tx, sp: [b"\x01" * 64]
        self.attempt(Leaf([DEAD, OP_TRIPWIRE, OP_CHECKSIG]), sig, ERR_EVAL_FALSE, "dead key, OP_CHECKSIG pushes empty", set())
        self.attempt(Leaf([DEAD, OP_TRIPWIRE, OP_CHECKSIGVERIFY, OP_TRUE]), sig, ERR_CHECKSIGVERIFY,
                     "dead key, OP_CHECKSIGVERIFY fails", set())
        self.attempt(Leaf([OP_0, DEAD, OP_TRIPWIRE, OP_CHECKSIGADD, OP_0, OP_NUMEQUAL]), sig, None,
                     "dead key, OP_CHECKSIGADD leaves n", set())
        self.attempt(Leaf([DEAD, OP_TRIPWIRE, OP_CHECKSHRINCS]), sig, ERR_EVAL_FALSE,
                     "dead key, OP_CHECKSHRINCS pushes empty", {"CHECKSHRINCS"})
        self.attempt(Leaf([DEAD, OP_TRIPWIRE, OP_CHECKSHRINCSVERIFY, OP_TRUE]), sig, ERR_CHECKSHRINCSVERIFY,
                     "dead key, OP_CHECKSHRINCSVERIFY fails", {"CHECKSHRINCS"})
        self.attempt(Leaf([OP_0, DEAD, OP_TRIPWIRE, OP_CHECKSHRINCSADD, OP_0, OP_NUMEQUAL]), sig, None,
                     "dead key, OP_CHECKSHRINCSADD leaves n", {"CHECKSHRINCS"})
        # OP_TRIPWIRE anywhere in the script makes every 2-byte key dead, not only the one it saw.
        self.attempt(Leaf([OP_TRUE, OP_TRIPWIRE, OP_DROP, DEAD, OP_CHECKSIG]), lambda tx, sp: [b"\x01" * 64],
                     ERR_EVAL_FALSE, "a 2-byte key is dead anywhere in a tripwire script", set())
        user = self.users[32]
        leaf = Leaf([DEAD, OP_TRIPWIRE, OP_CHECKSIG])
        self.attempt(leaf, self.sig_by(user, leaf), ERR_EVAL_FALSE, "dead key, even with a valid signature", set())

        self.log.info("Outside tripwire scripts a 2-byte key keeps its meaning")
        self.attempt(Leaf([DEAD, OP_CHECKSIG]), sig, None, "2-byte key, no OP_TRIPWIRE: unknown key type succeeds", set())
        self.attempt(Leaf([DEAD, OP_CHECKSHRINCS]), sig, ERR_SHRINCS_SIZE,
                     "2-byte key, no OP_TRIPWIRE: OP_CHECKSHRINCS key size fails", {"CHECKSHRINCS"})

        self.log.info("Dead keys spend no validation weight")
        # <sig> 0 { OVER SWAP <dead> CHECKSIGADD } x 40, then 0 NUMEQUAL NIP. Charged at 50 each,
        # 40 checks would far exceed this witness's budget.
        body = [OP_OVER, OP_SWAP, DEAD, OP_CHECKSIGADD] * 40
        tail = [OP_0, OP_NUMEQUAL, OP_NIP]
        self.attempt(Leaf([OP_0, OP_TRIPWIRE] + body + tail), lambda tx, sp: [b"\x01"], None,
                     "40 dead-key checks fit the budget", set())
        self.attempt(Leaf([OP_0] + body + tail), lambda tx, sp: [b"\x01"], ERR_WEIGHT,
                     "the same 40 checks of an unknown key type do not", set())

    def tripped_semantics(self):
        self.log.info("With every length tripped")
        for length, signer in self.users.items():
            leaf = Leaf([signer.pk, OP_TRIPWIRE, signer.checksigverify(), OP_TRUE])
            err = ERR_CHECKSHRINCSVERIFY if length == 49 else ERR_CHECKSIGVERIFY
            self.attempt(leaf, self.sig_by(signer, leaf), err, f"{length}-byte key, tripped: VERIFY fails", REQUIRES[length])
            leaf = Leaf([OP_0, signer.pk, OP_TRIPWIRE, signer.checksigadd(), OP_0, OP_NUMEQUAL])
            self.attempt(leaf, self.sig_by(signer, leaf), None, f"{length}-byte key, tripped: ADD leaves n", REQUIRES[length])
            # Without OP_TRIPWIRE the key is not replaced: tripping only acts through the opcode.
            leaf = Leaf([signer.pk, signer.checksig()])
            self.attempt(leaf, self.sig_by(signer, leaf), None, f"{length}-byte key, tripped, no OP_TRIPWIRE: valid",
                         REQUIRES[length])
        self.attempt(Leaf([OP_TRIPWIRE]), lambda tx, sp: [b"\x01" * 33], None,
                     "tripped: a 33-byte element is left alone", set())
        self.attempt(Leaf([OP_TRIPWIRE, DEAD, OP_EQUAL]), lambda tx, sp: [b"\x01" * 32], None,
                     "tripped: OP_TRIPWIRE replaces any 32-byte element with 0xdead", set())


if __name__ == '__main__':
    TripwireTest(__file__).main()
