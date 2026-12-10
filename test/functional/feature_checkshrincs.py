#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test OP_CHECKSHRINCS, OP_CHECKSHRINCSVERIFY and OP_CHECKSHRINCSADD (bip-checkshrincs).

The opcodes verify SHRINCS signatures against 49-byte keys (a version byte,
0x00, then the 48-byte SHRINCS key), with key_version 0x03 in the BIP342
signature message and the context "bitcoin/tapscript". Each non-empty
signature costs 500 validation weight. OP_CHECKSIG* fails on 49-byte keys,
and the opcodes never verify a 2-byte key.

In a tapscript that contains one of the opcodes, witness elements may be
larger than 520 bytes; no opcode may produce such an element (copy or
compute), moves and consumption are allowed, and the final element must not
be one. Spends go in blocks: relay policy does not concern this test.
"""

import hashlib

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
    ser_string_vector,
)
from test_framework.script import (
    CScript,
    CScriptOp,
    OP_0,
    OP_1,
    OP_2,
    OP_2DROP,
    OP_2DUP,
    OP_2OVER,
    OP_2ROT,
    OP_2SWAP,
    OP_3DUP,
    OP_CHECKSHRINCS,
    OP_CHECKSHRINCSADD,
    OP_CHECKSHRINCSVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_IF,
    OP_IFDUP,
    OP_NIP,
    OP_NOT,
    OP_NUMEQUAL,
    OP_OVER,
    OP_PICK,
    OP_ROLL,
    OP_ROT,
    OP_SHA256,
    OP_SIZE,
    OP_SWAP,
    OP_TOALTSTACK,
    OP_TUCK,
    SIGHASH_ALL,
    SIGHASH_SINGLE,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.script_assets import AssetDump, FLAGS_ALL, flags_without
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 10_000
CTX = b"bitcoin/tapscript"
KEY_VERSION = 0x03
LARGE = 600  # a witness element larger than MAX_SCRIPT_ELEMENT_SIZE (520)
DEAD = bytes([0xde, 0xad])  # a 2-byte key, which never verifies

ERR_PUBKEY_SIZE = "Invalid SHRINCS public key size"
ERR_SIG_SIZE = "Invalid SHRINCS signature size"
ERR_HASHTYPE = "Invalid SHRINCS signature hash type"
ERR_SIG = "Invalid SHRINCS signature"
ERR_VERIFY = "Script failed an OP_CHECKSHRINCSVERIFY operation"
ERR_KEY_IN_CHECKSIG = "SHRINCS public key in OP_CHECKSIG"
ERR_LARGE = "Stack element over 520 bytes produced or left as the result"
ERR_PUSH_SIZE = "Push value size limit exceeded"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_DEAD_KEY = "Non-empty signature for a 2-byte public key"


class ShrincsKey:
    """A SHRINCS key with an unbalanced tree of 24 stateful leaves, and its signing state."""

    def __init__(self, seed):
        self.seckey, self.pk48 = shrincs.shrincs_keygen(hashlib.sha384(seed).digest(), bytes([0, 24]))
        self.pk = bytes([0x00]) + self.pk48
        self.counter = 0

    def sign(self, msg, *, stateless=False, counter=None, ctx=CTX):
        if not stateless and counter is None:
            counter = self.counter
            self.counter += 1
        sig = shrincs.shrincs_sign(msg, ctx, self.seckey, None if stateless else counter, None)
        assert isinstance(sig, bytes)
        return sig


class CheckShrincsTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--dumpassets", dest="dump_assets", default=None,
                            help="append every spend, as script_assets_test entries, to this JSON file")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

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

    def fund(self, count):
        node = self.nodes[0]
        utxos = []
        for _ in range(count):
            res = self.wallet.send_to(from_node=node, scriptPubKey=self.tap.scriptPubKey, amount=AMOUNT)
            utxos.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, self.tap.scriptPubKey)))
            if len(utxos) % 20 == 0:
                self.generate(node, 1)
        self.generate(node, 1)
        return iter(utxos)

    def spend(self):
        utxo = next(self.utxos)
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        return tx, [utxo[1]]

    def control(self, leaf):
        info = self.tap.leaves[leaf]
        return bytes([info.version + self.tap.negflag]) + self.tap.internal_pubkey + info.merklebranch

    def sighash(self, tx, spent, leaf, hash_type=0, key_version=KEY_VERSION):
        return TaprootSignatureHash(tx, spent, hash_type, 0, scriptpath=True, leaf_script=self.tap.leaves[leaf].script,
                                    codeseparator_pos=0xffffffff, key_version=key_version)

    def attempt(self, leaf, make_stack, err, msg, *, relay_error=None):
        tx, spent = self.spend()
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = make_stack(tx, spent) + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]
        self.dump.add(tx, spent, 0, self.flags, f"checkshrincs/{leaf}: {msg}", err, ["CHECKSHRINCS"])
        if relay_error is not None:
            res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
            assert not res["allowed"] and relay_error in res["reject-reason"], res
        self.block_submit([tx], err, msg)

    def budget(self, leaf, stack):
        """50 + the serialized witness of a spend of leaf with stack."""
        return 50 + len(ser_string_vector(stack + [bytes(self.tap.leaves[leaf].script), self.control(leaf)]))

    def run_test(self):
        self.dump = AssetDump(self.options.dump_assets)
        self.flags = FLAGS_ALL
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)

        a = ShrincsKey(b"a")
        b = ShrincsKey(b"b")
        sk = generate_privkey()
        xpk = compute_xonly_pubkey(sk)[0]
        unknown = bytes([0x01]) + a.pk48
        big = bytes(range(256)) * 2 + b"\x07" * (LARGE - 512)
        just520 = b"\x05" * 520
        # Scripts with the opcode only in a branch that does not run: the element rules still apply.
        P = [OP_0, OP_IF, a.pk, OP_CHECKSHRINCS, OP_ENDIF]
        leaves = [
            ("single", CScript([a.pk, OP_CHECKSHRINCS])),
            ("verify", CScript([a.pk, OP_CHECKSHRINCSVERIFY, OP_1])),
            ("empty_ok", CScript([a.pk, OP_CHECKSHRINCS, OP_NOT])),
            ("add2", CScript([a.pk, OP_CHECKSHRINCS, b.pk, OP_CHECKSHRINCSADD, OP_2, OP_NUMEQUAL])),
            ("hybrid", CScript([xpk, OP_CHECKSIGVERIFY, a.pk, OP_CHECKSHRINCS])),
            ("unknown", CScript([unknown, OP_CHECKSHRINCS])),
            ("unknown_pad", CScript([b"\x01" * 100, OP_DROP, unknown, OP_CHECKSHRINCS])),
            ("key48", CScript([a.pk48, OP_CHECKSHRINCS, OP_NOT])),
            ("checksig49", CScript([a.pk, OP_CHECKSIG, OP_NOT])),
            ("checksig49_true", CScript([a.pk, OP_CHECKSIG])),
            ("checksigverify49", CScript([a.pk, OP_CHECKSIGVERIFY, OP_1])),
            ("checksigadd49", CScript([OP_0, a.pk, OP_CHECKSIGADD, OP_NOT])),
            ("dead", CScript([DEAD, OP_CHECKSHRINCS, OP_NOT])),
            ("deadverify", CScript([DEAD, OP_CHECKSHRINCSVERIFY, OP_1])),
            ("deadadd", CScript([OP_0, DEAD, OP_CHECKSHRINCSADD, OP_0, OP_NUMEQUAL])),
            # Consumption and moves of large elements.
            ("hash", CScript(P + [OP_SHA256, hashlib.sha256(big).digest(), OP_EQUAL])),
            ("size", CScript(P + [OP_SIZE, LARGE, OP_EQUALVERIFY, OP_DROP, OP_1])),
            ("drop", CScript(P + [OP_DROP, OP_1])),
            ("nip", CScript(P + [OP_NIP])),
            ("swap", CScript(P + [OP_SWAP, OP_DROP])),
            ("alt", CScript(P + [OP_TOALTSTACK, OP_FROMALTSTACK, OP_DROP, OP_1])),
            ("rot", CScript(P + [OP_ROT, OP_DROP, OP_DROP])),
            ("2swap", CScript(P + [OP_2SWAP, OP_DROP, OP_DROP, OP_DROP])),
            ("2rot", CScript(P + [OP_2ROT, OP_DROP, OP_2DROP, OP_2DROP])),
            ("roll", CScript(P + [OP_1, OP_ROLL, OP_DROP])),
            # Copies of large elements.
            ("dup", CScript(P + [OP_DUP, OP_EQUAL])),
            ("2dup", CScript(P + [OP_2DUP, OP_2DROP, OP_DROP])),
            ("3dup", CScript(P + [OP_3DUP, OP_2DROP, OP_2DROP, OP_DROP])),
            ("over", CScript(P + [OP_OVER, OP_2DROP])),
            ("2over", CScript(P + [OP_2OVER, OP_2DROP, OP_2DROP, OP_DROP])),
            ("pick", CScript(P + [OP_1, OP_PICK, OP_2DROP])),
            ("tuck", CScript(P + [OP_TUCK, OP_2DROP])),
            ("ifdup", CScript(P + [OP_IFDUP, OP_2DROP, OP_1])),
            # The final element, and scripts without the opcodes.
            ("final", CScript(P)),
            ("plain_drop", CScript([OP_DROP, OP_1])),
            ("success_wins", CScript(P + [CScriptOp(0xbb)])),
        ]
        self.tap = taproot_construct(compute_xonly_pubkey(generate_privkey())[0], leaves)
        self.utxos = self.fund(76)

        def sig(key, leaf, hash_type=0, **kwargs):
            key_version = kwargs.pop("key_version", KEY_VERSION)
            return lambda tx, sp: [key.sign(self.sighash(tx, sp, leaf, hash_type, key_version), **kwargs) +
                                   (bytes([hash_type]) if hash_type else b"")]

        def alter(make, fn):
            return lambda tx, sp: [fn(make(tx, sp)[0])]

        self.log.info("OP_CHECKSHRINCS")
        self.attempt("single", sig(a, "single"), None, "stateful signature, SIGHASH_DEFAULT")
        self.attempt("single", sig(a, "single", SIGHASH_ALL), None, "explicit SIGHASH_ALL (S + 1 bytes)")
        self.attempt("single", sig(a, "single", SIGHASH_SINGLE), None, "explicit SIGHASH_SINGLE")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x00"), ERR_HASHTYPE, "explicit hash type 0x00")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x04"), ERR_HASHTYPE, "explicit hash type 0x04")
        self.attempt("single", alter(sig(a, "single"), lambda s: s + b"\x01\x01"), ERR_SIG_SIZE, "S + 2 bytes")
        self.attempt("single", alter(sig(a, "single"), lambda s: s[:-1]), ERR_SIG_SIZE, "S - 1 bytes")
        self.attempt("single", sig(a, "single", counter=20), None, "stateful signature at depth 21 (3-byte leaf index)")
        self.attempt("single", sig(a, "single", stateless=True), None, "stateless signature (5777 bytes)")
        self.attempt("single", sig(a, "single", SIGHASH_ALL, stateless=True), None, "stateless signature, explicit SIGHASH_ALL")
        self.attempt("single", alter(sig(a, "single"), lambda s: s[:100] + bytes([s[100] ^ 1]) + s[101:]), ERR_SIG, "altered byte")
        self.attempt("single", sig(a, "single", key_version=0), ERR_SIG, "signature over key_version 0")
        self.attempt("single", sig(a, "single", ctx=b""), ERR_SIG, "signature with an empty context")
        self.attempt("single", sig(b, "single"), ERR_SIG, "signature by another key")
        self.attempt("empty_ok", lambda tx, sp: [b""], None, "empty signature: false, no weight")
        self.attempt("key48", lambda tx, sp: [b""], ERR_PUBKEY_SIZE, "48-byte key fails even with an empty signature")
        self.attempt("unknown", lambda tx, sp: [b"\x01" * LARGE], None, "unknown key version: any signature passes")

        self.attempt("unknown", lambda tx, sp: [b"\x01"], ERR_WEIGHT, "unknown key version is charged 500")
        size = next(n for n in range(1, 520) if self.budget("unknown_pad", [b"\x01" * n]) == 500)
        assert_equal(self.budget("unknown_pad", [b"\x01" * (size - 1)]), 499)
        stack = [b"\x01" * size]
        self.attempt("unknown_pad", lambda tx, sp: stack, None, "budget of exactly 500 suffices")
        self.attempt("unknown_pad", lambda tx, sp: [stack[0][1:]], ERR_WEIGHT, "budget of 499 does not")

        self.log.info("OP_CHECKSHRINCSVERIFY and OP_CHECKSHRINCSADD")
        self.attempt("verify", sig(a, "verify"), None, "OP_CHECKSHRINCSVERIFY, valid signature")
        self.attempt("verify", lambda tx, sp: [b""], ERR_VERIFY, "OP_CHECKSHRINCSVERIFY, empty signature")

        def add2(sig_a, sig_b):
            return lambda tx, sp: [sig_b(tx, sp)[0], sig_a(tx, sp)[0]]
        empty = lambda tx, sp: [b""]  # noqa: E731
        self.attempt("add2", add2(sig(a, "add2"), sig(b, "add2")), None, "2-of-2")
        self.attempt("add2", add2(sig(a, "add2"), empty), ERR_EVAL_FALSE, "empty signature adds 0")
        self.attempt("add2", add2(sig(a, "add2"), lambda tx, sp: [bytes([254]) + b"\x01" * 547]), ERR_SIG,
                     "invalid second signature of the right length")

        def hybrid(tx, sp):
            return [a.sign(self.sighash(tx, sp, "hybrid")), sign_schnorr(sk, self.sighash(tx, sp, "hybrid", key_version=0), bytes(32))]
        self.attempt("hybrid", hybrid, None, "secp256k1 and SHRINCS in one script")

        self.log.info("49-byte keys in OP_CHECKSIG*")
        self.attempt("checksig49", lambda tx, sp: [b""], ERR_KEY_IN_CHECKSIG, "OP_CHECKSIG, empty signature")
        self.attempt("checksig49_true", lambda tx, sp: [b"\x01" * 64], ERR_KEY_IN_CHECKSIG, "OP_CHECKSIG, 64-byte signature")
        self.attempt("checksigverify49", lambda tx, sp: [b"\x01" * 64], ERR_KEY_IN_CHECKSIG, "OP_CHECKSIGVERIFY")
        self.attempt("checksigadd49", lambda tx, sp: [b""], ERR_KEY_IN_CHECKSIG, "OP_CHECKSIGADD")

        self.log.info("2-byte keys never verify: an empty signature fails the check, any other the script")
        self.attempt("dead", lambda tx, sp: [b""], None, "OP_CHECKSHRINCS, empty signature: false")
        self.attempt("dead", sig(a, "dead"), ERR_DEAD_KEY, "OP_CHECKSHRINCS, a valid signature by another key: fails")
        self.attempt("deadverify", lambda tx, sp: [b""], ERR_VERIFY, "OP_CHECKSHRINCSVERIFY, empty signature: fails the check")
        self.attempt("deadverify", lambda tx, sp: [b"\x01" * 548], ERR_DEAD_KEY, "OP_CHECKSHRINCSVERIFY, signature: fails")
        self.attempt("deadadd", lambda tx, sp: [b""], None, "OP_CHECKSHRINCSADD, empty signature: adds 0")
        self.attempt("deadadd", lambda tx, sp: [b"\x01"], ERR_DEAD_KEY, "OP_CHECKSHRINCSADD, signature: fails")

        self.log.info("Large elements: consumption and moves")
        for leaf, stack in (("hash", [big]), ("size", [big]), ("drop", [big]), ("nip", [big, b"\x01"]),
                            ("swap", [big, b"\x01"]), ("alt", [big]), ("rot", [big, b"\x01", b"\x01"]),
                            ("2swap", [big, b"\x01", b"\x01", b"\x01"]), ("2rot", [big] + [b"\x01"] * 5),
                            ("roll", [big, b"\x01"])):
            self.attempt(leaf, lambda tx, sp: stack, None, f"{leaf} with a {LARGE}-byte element")

        self.log.info("Large elements: copies")
        for leaf, stack in (("dup", [big]), ("2dup", [big, b"\x01"]), ("3dup", [big, b"\x01", b"\x01"]),
                            ("over", [big, b"\x01"]), ("2over", [big, b"\x01", b"\x01", b"\x01"]),
                            ("pick", [big, b"\x01"]), ("tuck", [b"\x01", big]), ("ifdup", [big])):
            self.attempt(leaf, lambda tx, sp: stack, ERR_LARGE, f"{leaf} of a {LARGE}-byte element")
        self.attempt("dup", lambda tx, sp: [just520], None, "dup of a 520-byte element")

        self.log.info("Large elements: the final element, and scripts without the opcodes")
        self.attempt("final", lambda tx, sp: [big], ERR_LARGE, "large element left as the result")
        self.attempt("final", lambda tx, sp: [just520], None, "520-byte element left as the result")
        self.attempt("plain_drop", lambda tx, sp: [big], ERR_PUSH_SIZE, "no OP_CHECKSHRINCS*: the 520-byte limit stays")
        self.attempt("success_wins", lambda tx, sp: [big, big], None, "an undefined OP_SUCCESSx still succeeds")

        self.log.info("Deployment inactive: the opcodes are OP_SUCCESSx, 49-byte keys an unknown type")
        # bip-checkshrincs activates with P2MR (BIP 360).
        self.restart_node(0, extra_args=["-testactivationheight=p2mr@100000"])
        self.flags = flags_without("CHECKSHRINCS", "P2MR")
        # Relay treats them as before the soft fork.
        self.attempt("single", lambda tx, sp: [b"\x01"], None, "OP_SUCCESS210 with a garbage signature",
                     relay_error="OP_SUCCESSx reserved for soft-fork upgrades")
        self.attempt("checksig49_true", lambda tx, sp: [b"\x01"], None, "49-byte key with a garbage signature",
                     relay_error="Public key version reserved for soft-fork upgrades")
        self.attempt("dup", lambda tx, sp: [big], None, "OP_SUCCESS210 in an unexecuted branch")
        self.dump.write()


if __name__ == '__main__':
    CheckShrincsTest(__file__).main()
