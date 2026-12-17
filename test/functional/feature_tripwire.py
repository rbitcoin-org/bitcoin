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
and each opcode reads only its own family's tripwires. A trip opcode that runs
must be followed at once by a signature opcode of its family, so the key it
leaves reaches only a signature check, and a trip can only make spends fail. In
every tapscript, P2TR or P2MR, a 2-byte key never verifies: with an empty
signature a signature opcode fails the check as usual, and with any other
signature the script fails.

Checked here: what trips and what does not; the trip starts at the next block,
persists across a restart, is undone by a reorganization, evicts mempool
spends whose scripts use OP_TRIPSIG, and when undone keeps the spends that were
valid under it; what may follow a trip opcode; 2-byte keys in each signature opcode, with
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
    ser_string_vector,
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
    OP_ENDIF,
    OP_IF,
    OP_NOP,
    OP_NOT,
    OP_NUMEQUAL,
    OP_SWAP,
    OP_TRIPSHRINCS,
    OP_TRIPSIG,
    OP_TRUE,
    TaprootSignatureHash,
    taproot_construct,
    taproot_tree_helper,
)
from test_framework.script_assets import AssetDump, FLAGS_ALL
from test_framework.script_util import script_to_p2sh_script, script_to_p2wsh_script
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
ERR_TRIP_NOT_CHECKED = "OP_TRIPSIG or OP_TRIPSHRINCS not followed by a signature opcode of its family"
ERR_BAD_OPCODE = "Opcode missing or not understood"
ERR_OP_COUNT = "Operation limit exceeded"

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
        """err None: the block must be accepted; else rejected with exactly the script error err."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = self.make_block(txs)
        res = node.submitblock(block.serialize().hex())
        if err is None:
            assert_equal(res, None)
            assert_equal(node.getbestblockhash(), block.hash_hex)
        else:
            assert res is not None and f"({err})" in res, f"{msg}: expected '({err})', got {res}"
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
            self.followers(p2tr, "not tripped")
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
        self.mempool_across_reorgs()
        self.same_block_trip()
        self.reorg_onto_trip()
        self.annex_trip()
        self.untrippable()
        self.not_tapscript()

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
        self.before_activation()

        self.dump.write()

    def side_branch(self, parent, count):
        """Submit count empty blocks on parent; the last one makes the branch the best chain."""
        node = self.nodes[0]
        height = node.getblock(parent)["height"]
        time = node.getblock(node.getbestblockhash())["time"]
        for i in range(count):
            block = create_block(int(parent, 16), create_coinbase(height + 1 + i), ntime=time + 1 + i)
            block.solve()
            node.submitblock(block.serialize().hex())
            parent = block.hash_hex
        assert_equal(node.getbestblockhash(), parent)

    def mempool_across_reorgs(self):
        """A reorganization that removes a trip keeps the mempool spends that were valid under it: a
        trip only makes spends fail. The spends of the disconnected blocks go back as well."""
        node = self.nodes[0]
        self.log.info("The mempool across reorganizations that remove a trip")
        user = self.users["sig32"]
        # Valid tripped or not: an empty signature fails the check either way.
        either = Leaf([user.pk, OP_TRIPSIG, OP_CHECKSIG, OP_NOT], True)
        signed = self.user_leaf(user, True)
        empty = lambda tx, sp: [b""]
        probes = self.fund(either, 2)
        alive = self.fund(signed, 2)

        self.log.info("  a reorganization to a branch without the trip")
        mined, _ = self.spend_tx(alive[0], signed, self.sig_by(user, signed))
        trip_block = self.trip(["sig32"], also=[mined])
        probe, _ = self.spend_tx(probes[0], either, empty)
        node.sendrawtransaction(probe.serialize().hex())
        self.side_branch(f"{trip_block.hashPrevBlock:064x}", 2)
        pool = node.getrawmempool()
        assert probe.txid_hex in pool, "valid where SIG32 has not tripped too"
        assert mined.txid_hex in pool, "valid where SIG32 has not tripped"
        self.generate(node, 1)

        self.log.info("  invalidateblock of the trip, with no other branch")
        mined, _ = self.spend_tx(alive[1], signed, self.sig_by(user, signed))
        trip_block = self.trip(["sig32"], also=[mined])
        probe, _ = self.spend_tx(probes[1], either, empty)
        node.sendrawtransaction(probe.serialize().hex())
        node.invalidateblock(trip_block.hash_hex)
        pool = node.getrawmempool()
        assert probe.txid_hex in pool, "valid where SIG32 has not tripped too"
        assert mined.txid_hex in pool, "valid where SIG32 has not tripped"
        self.generate(node, 1)
        self.wallet.rescan_utxos()

    def reorg_onto_trip(self):
        """A reorganization onto a branch that trips, while the mempool holds a BIP 68 spend whose
        lock points name a disconnected block: the eviction of tripwire spends leaves the lock
        points to the reorganization's own check, which updates them."""
        node = self.nodes[0]
        self.log.info("A reorganization onto a branch that trips, with a BIP 68 spend in the mempool")
        user = self.users["sig32"]
        signed = self.user_leaf(user, True)
        waiting, _ = self.spend_tx(self.fund(signed)[0], signed, self.sig_by(user, signed))
        node.sendrawtransaction(waiting.serialize().hex())
        fork = node.getbestblockhash()
        parent = self.wallet.send_self_transfer(from_node=node)
        self.generate(node, 1)
        child = self.wallet.create_self_transfer(utxo_to_spend=parent["new_utxo"], sequence=1)["tx"]
        node.sendrawtransaction(child.serialize().hex())
        signer, leaf, utxo = self.tripwires["sig32"]
        tx, _ = self.spend_tx(utxo, leaf, self.sig_by(signer, leaf), version=5)
        height = node.getblock(fork)["height"]
        time = node.getblock(node.getbestblockhash())["time"]
        block = create_block(int(fork, 16), create_coinbase(height + 1), ntime=time + 1, txlist=[tx])
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), "inconclusive")
        self.side_branch(block.hash_hex, 1)
        pool = node.getrawmempool()
        assert parent["txid"] in pool, "back from the disconnected block"
        assert waiting.txid_hex not in pool, "evicted: its key behind OP_TRIPSIG is dead"
        # Its parent is unconfirmed again, so its 1-block relative lock cannot be met in the next block.
        assert child.txid_hex not in pool, "its lock points were checked again"
        self.tripped = {"sig32"}
        tx, _ = self.spend_tx(self.fund(signed)[0], signed, self.sig_by(user, signed))
        self.block_submit([tx], ERR_DEAD_KEY, "on the new branch, sig32 has tripped")
        node.invalidateblock(block.hash_hex)
        self.wallet.rescan_utxos()
        self.tripped = set()
        self.assert_untripped("sig32", "without the tripping branch")

    def annex_trip(self):
        """A spend of a tripwire leaf with an annex trips: the annex is not part of the leaf."""
        node = self.nodes[0]
        self.log.info("A spend of a tripwire leaf with an annex trips")
        signer, _, _ = self.tripwires["sig32"]
        leaf = Leaf([signer.pk, signer.checksig()], True)
        annex = bytes([0x50, 0x01])
        tx, spent = self.spend_tx(self.fund(leaf)[0], leaf, lambda tx, sp: [], version=5)
        msg = TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=leaf.script, leaf_ver=0xc0,
                                   codeseparator_pos=0xffffffff, annex=annex, key_version=KEY_VERSION["sig32"])
        tx.wit.vtxinwit[0].scriptWitness.stack = [signer.sign(msg), bytes(leaf.script), leaf.control(), annex]
        trip_block = self.block_submit([tx], None, "spend the SIG32 tripwire leaf with an annex")
        user = self.users["sig32"]
        signed = self.user_leaf(user, True)
        tx, _ = self.spend_tx(self.fund(signed)[0], signed, self.sig_by(user, signed))
        self.block_submit([tx], ERR_DEAD_KEY, "the next blocks: a sig32 key behind OP_TRIPSIG is dead")
        node.invalidateblock(trip_block.hash_hex)
        self.wallet.rescan_utxos()
        self.assert_untripped("sig32", "without that block")

    def untrippable(self):
        """A tripwire is not tripped by a spend of its leaf in a block where it cannot trip: before
        the tripwire deployment, and for SIG48 before BKCURVES and for SHRINCS before P2MR."""
        node = self.nodes[0]
        signers = {kind: self.tripwires[kind][0] for kind in ("sig32", "sig48", "shrincs")}
        leaves = {kind: Leaf([s.pk, s.checksig()], True) for kind, s in signers.items()}
        utxos = {kind: self.fund(leaf)[0] for kind, leaf in leaves.items()}

        h = node.getblockcount() + 2
        self.log.info(f"A spend of the SIG32 tripwire leaf below -testactivationheight=tripwire@{h} trips nothing")
        self.restart_node(0, extra_args=[f"-testactivationheight=tripwire@{h}"])
        tx, _ = self.spend_tx(utxos["sig32"], leaves["sig32"], self.sig_by(signers["sig32"], leaves["sig32"]), version=5)
        self.block_submit([tx], None, f"height {h - 1}: spend the SIG32 tripwire leaf")
        self.assert_untripped("sig32", "from the deployment's height on")

        h = node.getblockcount() + 2
        self.log.info(f"Spends of the SIG48 and SHRINCS tripwire leaves below bkcurves@{h} and p2mr@{h} trip nothing")
        self.restart_node(0, extra_args=[f"-testactivationheight=bkcurves@{h}", f"-testactivationheight=p2mr@{h}"])
        # Before BKCURVES a 48-byte key is an unknown key type, and before P2MR, OP_CHECKSHRINCS an
        # OP_SUCCESS: neither checks a signature.
        tx48, _ = self.spend_tx(utxos["sig48"], leaves["sig48"], lambda tx, sp: [b"\x01"], version=5)
        txsh, _ = self.spend_tx(utxos["shrincs"], leaves["shrincs"], lambda tx, sp: [], version=5)
        self.block_submit([tx48, txsh], None, f"height {h - 1}: spend the SIG48 and SHRINCS tripwire leaves")
        self.generate(node, 1)
        self.assert_untripped("sig48", "with BKCURVES active")
        self.assert_untripped("shrincs", "with P2MR active")
        self.restart_node(0)
        self.wallet.rescan_utxos()

    def not_tapscript(self):
        """Outside tapscript, 0xd5 and 0xd6 stay invalid opcodes: executed, they fail the script, and
        in a branch that does not run they count toward the 201-opcode limit like any other."""
        self.log.info("OP_TRIPSIG and OP_TRIPSHRINCS in P2SH and P2WSH scripts")
        for op, name in ((OP_TRIPSIG, "OP_TRIPSIG"), (OP_TRIPSHRINCS, "OP_TRIPSHRINCS")):
            for wrap in ("p2sh", "p2wsh"):
                self.legacy_attempt(wrap, [OP_TRUE, op], ERR_BAD_OPCODE, f"{name}, executed: fails")
        for nops, err in ((198, None), (199, ERR_OP_COUNT)):
            script = [OP_0, OP_IF, OP_TRIPSIG, OP_ENDIF] + [OP_NOP] * nops + [OP_TRUE]
            self.legacy_attempt("p2wsh", script, err, f"OP_TRIPSIG not executed, {nops + 3} opcodes")

    def legacy_attempt(self, wrap, script, err, msg):
        node = self.nodes[0]
        script = CScript(script)
        spk = script_to_p2sh_script(script) if wrap == "p2sh" else script_to_p2wsh_script(script)
        res = self.wallet.send_to(from_node=node, scriptPubKey=spk, amount=AMOUNT)
        self.generate(node, 1)
        spent = [CTxOut(AMOUNT, spk)]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(res["txid"], 16), res["sent_vout"]))]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]
        if wrap == "p2sh":
            tx.vin[0].scriptSig = CScript([bytes(script)])
        else:
            tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(script)]
        msg = f"{wrap}: {msg}"
        self.dump.add(tx, spent, 0, self.flags(), f"tripwire/{msg}", err, set())
        self.block_submit([tx], err, msg)

    def same_block_trip(self):
        """A block trips a tripwire when it spends the leaf of an output that an earlier
        transaction of the same block created. As with any trip, it applies from the next block."""
        node = self.nodes[0]
        self.log.info("A block that creates a tripwire output and spends its leaf trips it from the next block")
        signer, _, _ = self.tripwires["sig32"]
        leaf = Leaf([signer.pk, signer.checksig()], True)
        parent = self.wallet.send_to(from_node=node, scriptPubKey=leaf.spk, amount=AMOUNT)
        utxo = (COutPoint(int(parent["txid"], 16), parent["sent_vout"]), CTxOut(AMOUNT, leaf.spk))
        tx, _ = self.spend_tx(utxo, leaf, self.sig_by(signer, leaf), version=5)
        trip_block = self.block_submit([parent["tx"], tx], None, "create and spend a SIG32 tripwire leaf")
        user = self.users["sig32"]
        signed = self.user_leaf(user, True)
        tx, _ = self.spend_tx(self.fund(signed)[0], signed, self.sig_by(user, signed))
        self.block_submit([tx], ERR_DEAD_KEY, "the next blocks: a sig32 key behind OP_TRIPSIG is dead")
        node.invalidateblock(trip_block.hash_hex)
        self.wallet.rescan_utxos()
        self.assert_untripped("sig32", "without that block")

    def before_activation(self):
        """Below the deployment's height, OP_TRIPSIG and OP_TRIPSHRINCS are OP_SUCCESS213 and
        OP_SUCCESS214, whatever has tripped."""
        node = self.nodes[0]
        self.log.info("Below -testactivationheight=tripwire@<height>, the opcodes are OP_SUCCESSx")
        self.restart_node(0, extra_args=[f"-testactivationheight=tripwire@{node.getblockcount() + 1000}"])
        self.wallet.rescan_utxos()
        for op, name in ((OP_TRIPSIG, "OP_TRIPSIG"), (OP_TRIPSHRINCS, "OP_TRIPSHRINCS")):
            leaf = Leaf([op, OP_TRUE], True)
            tx, _ = self.spend_tx(self.fund(leaf)[0], leaf, lambda tx, sp: [])
            self.block_submit([tx], None, f"{name} with an empty stack, before the deployment")

    def followers(self, p2tr, state):
        """A trip opcode that runs must be followed at once by a signature opcode of its family."""
        self.log.info(f"What may follow a trip opcode, {state}, in {'P2TR' if p2tr else 'P2MR'}")
        key = lambda size: (lambda tx, sp: [b"\x01" * 64, b"\x02" * size])
        for op, name, check, req in ((OP_TRIPSIG, "OP_TRIPSIG", OP_CHECKSIG, set()),
                                     (OP_TRIPSHRINCS, "OP_TRIPSHRINCS", OP_CHECKSHRINCS, {"CHECKSHRINCS"})):
            self.attempt(Leaf([op, check], p2tr), lambda tx, sp: [], ERR_STACK, f"{state}: {name}, empty stack",
                         {"TRIPWIRE"} | req)
            self.attempt(Leaf([op, OP_TRUE], p2tr), key(32), ERR_TRIP_NOT_CHECKED,
                         f"{state}: {name} then OP_TRUE fails", {"TRIPWIRE"})
            self.attempt(Leaf([OP_TRUE, OP_SWAP, op], p2tr), key(32), ERR_TRIP_NOT_CHECKED,
                         f"{state}: {name} at the end of the script fails", {"TRIPWIRE"})
            self.attempt(Leaf([op, op, check], p2tr), key(32), ERR_TRIP_NOT_CHECKED,
                         f"{state}: {name} twice fails", {"TRIPWIRE"} | req)
            self.attempt(Leaf([OP_0, OP_IF, op, OP_ENDIF, OP_TRUE], p2tr), lambda tx, sp: [], None,
                         f"{state}: {name} in a branch that does not run is not checked", {"TRIPWIRE"})
            # A key of a size this family does not trip is left alone, tripped or not: here an
            # unknown key type, which takes any non-empty signature.
            self.attempt(Leaf([op, check], p2tr), key(33), None,
                         f"{state}: a 33-byte key behind {name} is left alone", {"TRIPWIRE"} | req)
        # Every signature opcode of the family may follow, VERIFY and ADD too.
        for op, name, checkv, checkadd, req in (
                (OP_TRIPSIG, "OP_TRIPSIG", OP_CHECKSIGVERIFY, OP_CHECKSIGADD, set()),
                (OP_TRIPSHRINCS, "OP_TRIPSHRINCS", OP_CHECKSHRINCSVERIFY, OP_CHECKSHRINCSADD, {"CHECKSHRINCS"})):
            self.attempt(Leaf([op, checkv, OP_TRUE], p2tr), key(33), None,
                         f"{state}: {name} then its VERIFY opcode", {"TRIPWIRE"} | req)
            self.attempt(Leaf([OP_0, OP_SWAP, op, checkadd], p2tr), key(33), None,
                         f"{state}: {name} then its ADD opcode", {"TRIPWIRE"} | req)
        # A push is not a signature opcode, even of a byte that would be one.
        self.attempt(Leaf([OP_TRIPSIG, b"\xac", OP_DROP, OP_CHECKSIG], p2tr), key(32), ERR_TRIP_NOT_CHECKED,
                     f"{state}: OP_TRIPSIG then a push of 0xac fails", {"TRIPWIRE"})
        # Each trip opcode only before its own family's signature opcodes.
        self.attempt(Leaf([OP_TRIPSIG, OP_CHECKSHRINCS], p2tr), key(48), ERR_TRIP_NOT_CHECKED,
                     f"{state}: OP_TRIPSIG then OP_CHECKSHRINCS fails", {"TRIPWIRE", "CHECKSHRINCS"})
        self.attempt(Leaf([OP_TRIPSHRINCS, OP_CHECKSIG], p2tr), key(32), ERR_TRIP_NOT_CHECKED,
                     f"{state}: OP_TRIPSHRINCS then OP_CHECKSIG fails", {"TRIPWIRE"})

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
        # A 2-byte key fails a non-empty signature before the signature costs validation weight:
        # with less than 50 of the budget left, the error is the 2-byte key's.
        unknown = b"\x02" * 33
        for n in range(1, 20):
            leaf = Leaf([unknown, OP_CHECKSIGVERIFY] * n + [DEAD, OP_CHECKSIG], p2tr)
            left = 50 + len(ser_string_vector([b"\x01"] * (n + 1) + [bytes(leaf.script), leaf.control()])) - 50 * n
            if left < 50:
                break
        assert 0 <= left < 50
        self.attempt(leaf, lambda tx, sp: [b"\x01"] * (n + 1), ERR_DEAD_KEY,
                     f"2-byte key, signature, {left} of the budget left: fails as a 2-byte key", {"TRIPWIRE"})
        # Any 2-byte key, not only 0xdead; and a valid signature by another key changes nothing.
        self.attempt(Leaf([b"\x01\x02", OP_CHECKSIG], p2tr), sig, ERR_DEAD_KEY, "2-byte key 0x0102, signature: fails", {"TRIPWIRE"})
        user = self.users["sig32"]
        leaf = Leaf([DEAD, OP_CHECKSIG], p2tr)
        self.attempt(leaf, self.sig_by(user, leaf), ERR_DEAD_KEY, "2-byte key, a valid signature by another key: fails", {"TRIPWIRE"})

    def families(self, kind):
        """With the OP_CHECKSIG tripwire of 48-byte keys tripped and not the OP_CHECKSHRINCS one, each
        trip opcode reads its own family: a SHRINCS key behind OP_TRIPSHRINCS still works."""
        self.log.info(f"Only {kind} tripped: 48-byte keys are tripped through OP_TRIPSIG alone")
        sh = self.users["shrincs"]
        for p2tr in (False, True):
            leaf = self.user_leaf(sh, p2tr)
            self.attempt(leaf, self.sig_by(sh, leaf), None,
                         f"{kind} tripped: a SHRINCS key behind OP_TRIPSHRINCS still works", {"TRIPWIRE", "CHECKSHRINCS"})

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
            self.followers(p2tr, "tripped")

if __name__ == '__main__':
    TripwireTest(__file__).main()
