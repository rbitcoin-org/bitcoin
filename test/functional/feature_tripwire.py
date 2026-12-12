#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test OP_TRIPSIG and OP_TRIPSHRINCS (bip-tripwire).

There are four tripwires: SIG32, SIG48 and SIG64, the OP_CHECKSIG tripwires of
32-, 48- and 64-byte keys, and SHRINCS, the OP_CHECKSHRINCS tripwire of 48-byte
keys. Each has a key K_T and a script <K_T> OP_CHECKSIG (OP_CHECKSHRINCS for
SHRINCS). On regtest the keys have known secrets, so this test can sign for
them. A block with a tapscript spend of that leaf, in any P2TR or P2MR script
tree, trips the tripwire for its descendants; a key-path spend of the same
output, or another leaf that checks K_T, does not. OP_TRIPSIG replaces a key
whose OP_CHECKSIG tripwire has tripped with 0xdead, and OP_TRIPSHRINCS a key
whose OP_CHECKSHRINCS tripwire has: bk383 and SHRINCS keys are both 48 bytes,
and each opcode reads only its own family's tripwires. In every tapscript, P2TR
or P2MR, a 2-byte key never verifies: with an empty signature a signature
opcode fails the check as usual, and with any other signature the script fails.

Checked here: what trips and what does not; the trip starts at the next block,
persists across a restart, is undone by a reorganization, and evicts mempool
spends whose scripts use OP_TRIPSIG; 2-byte keys in each signature opcode, with
and without a trip opcode; that a 48-byte key is tripped by the opcode of its
family alone; a threshold that keeps working after one of its keys trips; and
all of it in P2TR script paths as in P2MR leaves.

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
    tweak_add_privkey,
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
    OP_1,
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
    OP_NUMEQUAL,
    OP_TRIPSHRINCS,
    OP_TRIPSIG,
    OP_TRUE,
    TaprootSignatureHash,
    taproot_construct,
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
ERR_DEAD_KEY = "Non-empty signature for a 2-byte public key"

# Regtest tripwire secrets (bip-tripwire, Tripwire keys).
TW_SK32 = bytes.fromhex("36d7f79a007372fc10c1bf4eaa4d1fd4bc1c236c51639a42791245f1477a5f46")
TW_SK48 = bytes.fromhex("4abec25a42b8bc7f0bb65083da661e2a3a2c918d0aaae94ddc9ce576a279d63d734b38e791995dc849dcb8bfaf744c55")
TW_SK64 = bytes.fromhex("5495c6d38698c4cf30ad17b292a6a7fa33b809da677b5a6f7d3d4ab5108f387437d625e1d7308f2a0f62badb095348eb52dc7ca94264b8a52b0f52bb848f4675")
TW_SEED_SHRINCS = bytes.fromhex("c2d6f43aee7bf561c0f04f96c636e1d10afb4800d3a0883519b6568ccbb3168df1aef3238f16f51b649e61222864501f")

DEAD = bytes([0xde, 0xad])
TRIPWIRES = ("sig32", "sig48", "sig64", "shrincs")
KEY_VERSION = {"sig32": 0x00, "sig48": 0x01, "sig64": 0x02, "shrincs": 0x03}
REQUIRES = {"sig32": set(), "sig48": {"BKCURVES"}, "sig64": {"BKCURVES"}, "shrincs": {"CHECKSHRINCS"}}


# The internal key of the P2TR outputs. The key path is only used to check that it trips nothing.
P2TR_INTERNAL_SK = (1).to_bytes(32, "big")
P2TR_INTERNAL_KEY = compute_xonly_pubkey(P2TR_INTERNAL_SK)[0]


class Leaf:
    """A tapscript leaf in a P2MR output, or with p2tr in a P2TR output, in a tree with the leaves in others."""

    def __init__(self, script, p2tr=False, others=()):
        self.script = CScript(script)
        self.p2tr = p2tr
        tree = [("leaf", self.script)] + [(f"other{i}", CScript(o)) for i, o in enumerate(others)]
        if p2tr:
            self.info = taproot_construct(P2TR_INTERNAL_KEY, tree)
            self.spk = self.info.scriptPubKey
            self.branch = self.info.leaves["leaf"].merklebranch
        else:
            leaves, root = taproot_tree_helper(tree)
            self.spk = CScript([OP_2, root])
            self.branch = next(l for l in leaves if l[0] == "leaf")[3]

    def control(self):
        if self.p2tr:
            return bytes([0xc0 | self.info.negflag]) + self.info.internal_pubkey + self.branch
        return bytes([0xc0 | 1]) + self.branch


class Signer:
    """A key of one tripwire's kind: its pubkey, its opcodes, and a signature over a sighash."""

    def __init__(self, kind, secret):
        self.kind = kind
        self.shrincs = kind == "shrincs"
        if kind == "sig32":
            self.sk = secret
            self.pk = compute_xonly_pubkey(secret)[0]
        elif kind in ("sig48", "sig64"):
            self.curve = bk.BK383 if kind == "sig48" else bk.BK511
            self.sk = secret
            self.pk = bk.pubkey_gen(self.curve, secret)
        else:
            self.sk, self.pk = shrincs.shrincs_keygen(secret, bytes([0, 4]))
        assert_equal(len(self.pk), {"sig32": 32, "sig48": 48, "sig64": 64, "shrincs": 48}[kind])

    def tripop(self):
        return OP_TRIPSHRINCS if self.shrincs else OP_TRIPSIG

    def checksig(self):
        return OP_CHECKSHRINCS if self.shrincs else OP_CHECKSIG

    def checksigverify(self):
        return OP_CHECKSHRINCSVERIFY if self.shrincs else OP_CHECKSIGVERIFY

    def checksigadd(self):
        return OP_CHECKSHRINCSADD if self.shrincs else OP_CHECKSIGADD

    def sign(self, msg):
        if self.kind == "sig32":
            return sign_schnorr(self.sk, msg, bytes(32))
        if not self.shrincs:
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
        return [f"TRIPPED_{kind.upper()}" for kind in TRIPWIRES if kind in self.tripped]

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
        return lambda tx, sp: [signer.sign(self.sighash(tx, sp, leaf, KEY_VERSION[signer.kind]))]

    def attempt(self, leaf, make_stack, err, msg, requires):
        """requires: the deployments the spend's rules come from, besides P2MR for a P2MR leaf."""
        utxo = self.fund(leaf)[0]
        tx, spent = self.spend_tx(utxo, leaf, make_stack)
        msg = f"{'p2tr' if leaf.p2tr else 'p2mr'}: {msg}"
        self.dump.add(tx, spent, 0, self.flags(), f"tripwire/{msg}", err, (set() if leaf.p2tr else {"P2MR"}) | requires)
        self.block_submit([tx], err, msg)

    def user_leaf(self, signer, p2tr=False):
        """<pk> OP_TRIPSIG OP_CHECKSIG, or <pk> OP_TRIPSHRINCS OP_CHECKSHRINCS."""
        return Leaf([signer.pk, signer.tripop(), signer.checksig()], p2tr)

    def check_users(self, expect_tripped):
        """A user's <pk> <trip op> <check op> spend, for each tripwire, in P2MR and P2TR."""
        for p2tr in (False, True):
            for kind, signer in self.users.items():
                req = {"TRIPWIRE"} | REQUIRES[kind]
                leaf = self.user_leaf(signer, p2tr)
                if kind not in expect_tripped:
                    self.attempt(leaf, self.sig_by(signer, leaf), None,
                                 f"{kind} key, not tripped: valid signature", req)
                    continue
                self.attempt(leaf, self.sig_by(signer, leaf), ERR_DEAD_KEY,
                             f"{kind} key, tripped: a signature fails the script", req)
                self.attempt(leaf, lambda tx, sp: [b""], ERR_EVAL_FALSE,
                             f"{kind} key, tripped: an empty signature fails the check", req)

    def trip(self, kinds, also=()):
        """Mine a block that spends the leaves of the tripwires in kinds, with the txs in also."""
        txs = list(also)
        for kind in kinds:
            signer, leaf, utxo = self.tripwires[kind]
            # Version 5 is non-standard: after a reorganization the spend cannot return to the
            # mempool and trip again in the next block this test mines.
            tx, _ = self.spend_tx(utxo, leaf, self.sig_by(signer, leaf), version=5)
            txs.append(tx)
        where = ", ".join(f"{kind} ({'P2TR' if self.tripwires[kind][1].p2tr else 'P2MR'})" for kind in kinds)
        return self.block_submit(txs, None, f"spend the tripwire leaves of {where}")

    def assert_untripped(self, kind, msg):
        """The next block still takes a valid signature under the user's key behind its trip opcode."""
        signer = self.users[kind]
        leaf = self.user_leaf(signer, True)
        utxo = self.fund(leaf)[0]
        tx, _ = self.spend_tx(utxo, leaf, self.sig_by(signer, leaf))
        self.block_submit([tx], None, f"{msg}: {kind} is not tripped")

    def no_trips(self):
        """Spends that check K_SIG32, or spend an output with its tripwire leaf, without tripping."""
        self.log.info("What does not trip")
        signer = Signer("sig32", TW_SK32)
        tripwire = [signer.pk, OP_CHECKSIG]
        # The key path of a P2TR output whose tree holds the tripwire leaf.
        info = taproot_construct(P2TR_INTERNAL_KEY, [("tw", CScript(tripwire))])
        utxo = self.fund(Leaf(tripwire, True))[0]
        assert_equal(utxo[1].scriptPubKey, info.scriptPubKey)
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]
        msg = TaprootSignatureHash(tx, [utxo[1]], 0, 0)
        tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(tweak_add_privkey(P2TR_INTERNAL_SK, info.tweak), msg, bytes(32))]
        self.block_submit([tx], None, "key-path spend of an output with the tripwire leaf")
        self.assert_untripped("sig32", "after a key-path spend")
        # Another leaf that checks K_32.
        leaf = Leaf([signer.pk, OP_CHECKSIGVERIFY, OP_TRUE], True)
        tx, _ = self.spend_tx(self.fund(leaf)[0], leaf, self.sig_by(signer, leaf))
        self.block_submit([tx], None, "<K_SIG32> OP_CHECKSIGVERIFY OP_TRUE with a valid signature")
        self.assert_untripped("sig32", "after another leaf with K_SIG32")

    def run_test(self):
        node = self.nodes[0]
        self.dump = AssetDump(self.options.dump_assets)
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 101)
        self.tripped = set()

        self.users = {
            "sig32": Signer("sig32", generate_privkey()),
            "sig48": Signer("sig48", (7).to_bytes(48, "big")),
            "sig64": Signer("sig64", (11).to_bytes(64, "big")),
            "shrincs": Signer("shrincs", hashlib.sha384(b"tripwire user").digest()),
        }
        # Each tripwire leaf sits beside another leaf: it trips wherever it is in a tree. SIG32 and
        # SIG48 trip from P2TR outputs, SIG64 and SHRINCS from P2MR outputs.
        self.tripwires = {}
        for kind, secret in (("sig32", TW_SK32), ("sig48", TW_SK48), ("sig64", TW_SK64), ("shrincs", TW_SEED_SHRINCS)):
            signer = Signer(kind, secret)
            leaf = Leaf([signer.pk, signer.checksig()], kind in ("sig32", "sig48"), others=[[OP_1, OP_DROP, OP_TRUE]])
            self.tripwires[kind] = (signer, leaf, self.fund(leaf)[0])

        self.no_trips()

        self.log.info("Nothing tripped: keys pass OP_TRIPSIG and OP_TRIPSHRINCS unchanged")
        self.check_users(set())
        for p2tr in (False, True):
            for op, name in ((OP_TRIPSIG, "OP_TRIPSIG"), (OP_TRIPSHRINCS, "OP_TRIPSHRINCS")):
                self.attempt(Leaf([op, OP_TRUE], p2tr), lambda tx, sp: [], ERR_STACK, f"{name}, empty stack", {"TRIPWIRE"})
                self.attempt(Leaf([op], p2tr), lambda tx, sp: [b"\x01" * 31], None,
                             f"{name}: a 31-byte element is left alone", {"TRIPWIRE"})
            self.dead_keys(p2tr)

        self.log.info("Trip SIG32 with a mempool spend waiting: it is evicted")
        user32 = self.users["sig32"]
        leaf = self.user_leaf(user32)
        pending = self.fund(leaf, 2)
        tx_pool, _ = self.spend_tx(pending[0], leaf, self.sig_by(user32, leaf))
        node.sendrawtransaction(tx_pool.serialize().hex())
        tx_same, _ = self.spend_tx(pending[1], leaf, self.sig_by(user32, leaf))
        trip_block = self.trip(["sig32"], also=[tx_same])
        self.log.info("  the tripping block itself still accepts a 32-byte spend")
        assert tx_pool.txid_hex not in node.getrawmempool()
        self.tripped = {"sig32"}
        self.check_users({"sig32"})
        # Policy must reject it: the consensus re-check behind it logs a bug if it has to.
        with node.assert_debug_log([], unexpected_msgs=["BUG!"]):
            assert_raises_rpc_error(-26, ERR_DEAD_KEY, node.sendrawtransaction, tx_pool.serialize().hex())

        self.log.info("The trip survives a restart")
        self.restart_node(0)
        self.attempt(leaf, self.sig_by(user32, leaf), ERR_DEAD_KEY, "sig32 key, tripped: dead after a restart", {"TRIPWIRE"})

        self.log.info("A reorganization that removes the tripping block removes the trip")
        node.invalidateblock(trip_block.hash_hex)
        # The reorganization disconnects funding transactions too: resync the wallet with the node.
        self.wallet.rescan_utxos()
        self.tripped = set()
        node.sendrawtransaction(tx_pool.serialize().hex())
        assert tx_pool.txid_hex in node.getrawmempool()
        self.check_users(set())

        self.log.info("Trip every tripwire; one block can trip several")
        self.trip(["sig32", "sig48"])
        self.tripped = {"sig32", "sig48"}
        self.check_users({"sig32", "sig48"})
        self.families("sig48")
        self.threshold()
        self.trip(["sig64"])
        self.tripped = {"sig32", "sig48", "sig64"}
        self.check_users({"sig32", "sig48", "sig64"})
        self.trip(["shrincs"])
        self.tripped = set(TRIPWIRES)
        self.check_users(set(TRIPWIRES))
        self.tripped_semantics()

        self.dump.write()

    def dead_keys(self, p2tr):
        """2-byte keys never verify, with or without a trip opcode. Nothing need be tripped."""
        self.log.info(f"2-byte keys in {'P2TR' if p2tr else 'P2MR'}: an empty signature fails the check, any other the script")
        def sig(tx, sp):
            return [b"\x01" * 64]

        def empty(tx, sp):
            return [b""]

        for fam, (op, opv, opadd, errv, tripop, req) in {
            "OP_CHECKSIG": (OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD, ERR_CHECKSIGVERIFY, OP_TRIPSIG, set()),
            "OP_CHECKSHRINCS": (OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY, OP_CHECKSHRINCSADD, ERR_CHECKSHRINCSVERIFY, OP_TRIPSHRINCS, {"CHECKSHRINCS"}),
        }.items():
            for tw, name in (([], ""), ([tripop], " after OP_TRIPSIG" if tripop == OP_TRIPSIG else " after OP_TRIPSHRINCS")):
                key = [DEAD] + tw
                r = req | {"TRIPWIRE"}
                self.attempt(Leaf(key + [op], p2tr), empty, ERR_EVAL_FALSE, f"2-byte key{name}, {fam}, empty signature: pushes empty", r)
                self.attempt(Leaf(key + [op], p2tr), sig, ERR_DEAD_KEY, f"2-byte key{name}, {fam}, signature: fails", r)
                self.attempt(Leaf(key + [opv, OP_TRUE], p2tr), empty, errv, f"2-byte key{name}, {fam}VERIFY, empty signature: fails the check", r)
                self.attempt(Leaf(key + [opv, OP_TRUE], p2tr), sig, ERR_DEAD_KEY, f"2-byte key{name}, {fam}VERIFY, signature: fails", r)
                self.attempt(Leaf([OP_0] + key + [opadd, OP_0, OP_NUMEQUAL], p2tr), empty, None,
                             f"2-byte key{name}, {fam}ADD, empty signature: leaves n", r)
                self.attempt(Leaf([OP_0] + key + [opadd, OP_0, OP_NUMEQUAL], p2tr), sig, ERR_DEAD_KEY,
                             f"2-byte key{name}, {fam}ADD, signature: fails", r)
        # Any 2-byte key, not only 0xdead; and a valid signature by another key changes nothing.
        self.attempt(Leaf([b"\x01\x02", OP_CHECKSIG], p2tr), sig, ERR_DEAD_KEY, "2-byte key 0x0102, signature: fails", {"TRIPWIRE"})
        user = self.users["sig32"]
        leaf = Leaf([DEAD, OP_CHECKSIG], p2tr)
        self.attempt(leaf, self.sig_by(user, leaf), ERR_DEAD_KEY, "2-byte key, a valid signature by another key: fails", {"TRIPWIRE"})

    def families(self, kind):
        """With the OP_CHECKSIG tripwire of 48-byte keys tripped and not the OP_CHECKSHRINCS one, each
        trip opcode reads its own family: a 48-byte key is dead after OP_TRIPSIG and not after
        OP_TRIPSHRINCS."""
        self.log.info(f"Only {kind} tripped: 48-byte keys are tripped through OP_TRIPSIG alone")
        sh = self.users["shrincs"]
        for p2tr in (False, True):
            self.attempt(Leaf([OP_TRIPSIG, DEAD, OP_EQUAL], p2tr), lambda tx, sp: [b"\x01" * 48], None,
                         f"{kind} tripped: OP_TRIPSIG replaces a 48-byte element", {"TRIPWIRE"})
            self.attempt(Leaf([OP_TRIPSHRINCS, DEAD, OP_EQUAL], p2tr), lambda tx, sp: [b"\x01" * 48], ERR_EVAL_FALSE,
                         f"{kind} tripped: OP_TRIPSHRINCS leaves a 48-byte element", {"TRIPWIRE"})
            leaf = Leaf([sh.pk, OP_TRIPSIG, OP_CHECKSHRINCS], p2tr)
            self.attempt(leaf, self.sig_by(sh, leaf), ERR_DEAD_KEY,
                         f"{kind} tripped: a SHRINCS key behind OP_TRIPSIG is dead", {"TRIPWIRE", "CHECKSHRINCS"})

    def threshold(self):
        """1-of-2 with a tripped secp256k1 key and a working SHRINCS key: it still spends."""
        self.log.info("A threshold degrades: the tripped key's slot takes an empty signature")
        k32, ksh = self.users["sig32"], self.users["shrincs"]
        for p2tr in (False, True):
            leaf = Leaf([k32.pk, OP_TRIPSIG, OP_CHECKSIG, ksh.pk, OP_TRIPSHRINCS, OP_CHECKSHRINCSADD, OP_1, OP_NUMEQUAL], p2tr)
            def shrincs_sig(tx, sp, leaf=leaf):
                return [ksh.sign(self.sighash(tx, sp, leaf, KEY_VERSION["shrincs"])), b""]

            self.attempt(leaf, shrincs_sig, None, "1-of-2, secp256k1 tripped: the SHRINCS key spends",
                         {"TRIPWIRE", "CHECKSHRINCS"})

            def both(tx, sp, leaf=leaf):
                return [ksh.sign(self.sighash(tx, sp, leaf, KEY_VERSION["shrincs"])),
                        k32.sign(self.sighash(tx, sp, leaf, KEY_VERSION["sig32"]))]

            self.attempt(leaf, both, ERR_DEAD_KEY, "1-of-2, secp256k1 tripped: its signature fails the script",
                         {"TRIPWIRE", "CHECKSHRINCS"})

    def tripped_semantics(self):
        self.log.info("With every tripwire tripped")
        for p2tr in (False, True):
            for kind, signer in self.users.items():
                req = {"TRIPWIRE"} | REQUIRES[kind]
                leaf = Leaf([signer.pk, signer.tripop(), signer.checksigverify(), OP_TRUE], p2tr)
                err = ERR_CHECKSHRINCSVERIFY if signer.shrincs else ERR_CHECKSIGVERIFY
                self.attempt(leaf, lambda tx, sp: [b""], err, f"{kind} key, tripped: VERIFY, empty signature: fails the check", req)
                self.attempt(leaf, self.sig_by(signer, leaf), ERR_DEAD_KEY, f"{kind} key, tripped: VERIFY, signature: fails", req)
                leaf = Leaf([OP_0, signer.pk, signer.tripop(), signer.checksigadd(), OP_0, OP_NUMEQUAL], p2tr)
                self.attempt(leaf, lambda tx, sp: [b""], None, f"{kind} key, tripped: ADD, empty signature: leaves n", req)
                self.attempt(leaf, self.sig_by(signer, leaf), ERR_DEAD_KEY, f"{kind} key, tripped: ADD, signature: fails", req)
                # Without a trip opcode the key is not replaced: tripping only acts through the opcodes.
                leaf = Leaf([signer.pk, signer.checksig()], p2tr)
                self.attempt(leaf, self.sig_by(signer, leaf), None, f"{kind} key, tripped, no trip opcode: valid",
                             REQUIRES[kind])
            for op, name in ((OP_TRIPSIG, "OP_TRIPSIG"), (OP_TRIPSHRINCS, "OP_TRIPSHRINCS")):
                self.attempt(Leaf([op], p2tr), lambda tx, sp: [b"\x01" * 33], None,
                             f"tripped: {name} leaves a 33-byte element alone", {"TRIPWIRE"})
            self.attempt(Leaf([OP_TRIPSIG, DEAD, OP_EQUAL], p2tr), lambda tx, sp: [b"\x01" * 32], None,
                         "tripped: OP_TRIPSIG replaces any 32-byte element with 0xdead", {"TRIPWIRE"})
            self.attempt(Leaf([OP_TRIPSHRINCS, DEAD, OP_EQUAL], p2tr), lambda tx, sp: [b"\x01" * 48], None,
                         "tripped: OP_TRIPSHRINCS replaces any 48-byte element with 0xdead", {"TRIPWIRE"})
            self.attempt(Leaf([OP_TRIPSHRINCS, OP_EQUAL], p2tr), lambda tx, sp: [b"\x01" * 32] * 2, None,
                         "tripped: OP_TRIPSHRINCS leaves a 32-byte element alone", {"TRIPWIRE"})

if __name__ == '__main__':
    TripwireTest(__file__).main()
