#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test bk383 and bk511 keys in tapscript (bip-bk-tapscript).

48-byte keys are bk383 and 64-byte keys bk511 Schnorr keys. Each check with a
non-empty signature costs 147 or 195 validation weight; signatures are 2L
bytes, or 2L + 1 with a non-zero hash type; the sighash commits to
key_version 0x01 or 0x02. Spends go in blocks, since relay policy still
rejects these witness sizes and key types.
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
    OP_2DUP,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_CODESEPARATOR,
    OP_DROP,
    OP_NOT,
    OP_NUMEQUAL,
    OP_TRUE,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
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
NOFN = 3   # keys in the n-of-n leaf
REUSE = 3  # extra checks with one key in the reuse leaf
EXACT = 3  # checks in the leaves that end with a budget of exactly 0 and -1

ERR_SIZE = "Invalid bk signature size"
ERR_HASHTYPE = "Invalid bk signature hash type"
ERR_SIG = "Invalid bk signature"
ERR_PUBKEYTYPE = "Public key version reserved for soft-fork upgrades"
ERR_WEIGHT = "Too much signature validation relative to witness weight"
ERR_EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
ERR_CHECKSIGVERIFY = "Script failed an OP_CHECKSIGVERIFY operation"


class CurveCase:
    def __init__(self, curve, key_version):
        self.C = curve
        self.L = curve.size
        self.key_version = key_version
        self.seckeys = [(1000 * key_version + i + 1).to_bytes(self.L, "big") for i in range(NOFN)]
        self.pks = [bk.pubkey_gen(curve, sk) for sk in self.seckeys]
        # L-byte strings that are not points: x = 0 is not on either curve, and
        # x = p and the largest x the encoding holds are not field elements.
        top = 1 << (8 * self.L - 1)
        self.badpks = {
            "badkey": bytes(self.L),
            "badkey_p": curve.p.to_bytes(self.L, "big"),
            "badkey_max": (top - 1).to_bytes(self.L, "big"),
        }
        for bad in self.badpks.values():
            assert bk.decode_point(curve, bad) is None
        pk = self.pks[0]
        # The same x with the other y: -P, a valid key that P's signatures do not verify under.
        self.negpk = (int.from_bytes(pk, "big") ^ top).to_bytes(self.L, "big")
        assert bk.decode_point(curve, self.negpk) is not None
        nofn = [self.pks[0], OP_CHECKSIG]
        for k in self.pks[1:]:
            nofn += [k, OP_CHECKSIGADD]
        nofn += [NOFN, OP_NUMEQUAL]
        self.weight = {48: 147, 64: 195}[self.L]
        internal = compute_xonly_pubkey(generate_privkey())[0]
        # "exact" and "short": EXACT checks with one key, padded so that the
        # budget left is exactly 0 and -1 (BIP342: 50 + witness size).
        # Each is padded on its own: the two leaves need not be at the same depth.
        pad, pad_short = 0, 0
        for _ in range(4):
            self.leaves = [
                ("single", CScript([pk, OP_CHECKSIG])),
                ("empty_ok", CScript([pk, OP_CHECKSIG, OP_NOT])),
                *((name, CScript([bad, OP_CHECKSIG, OP_NOT])) for name, bad in self.badpks.items()),
                ("negkey", CScript([self.negpk, OP_CHECKSIG])),
                ("codesep", CScript([OP_CODESEPARATOR, pk, OP_CHECKSIG])),
                ("nofn", CScript(nofn)),
                ("reuse", CScript([pk] + [OP_2DUP, OP_CHECKSIGVERIFY] * REUSE + [OP_CHECKSIG])),
                ("exact", self.padded(pad)),
                ("short", self.padded(pad_short)),
                ("verify", CScript([pk, OP_CHECKSIGVERIFY, OP_TRUE])),
            ]
            self.tap = taproot_construct(internal, self.leaves)
            pad += EXACT * self.weight - self.budget("exact")
            pad_short += EXACT * self.weight - 1 - self.budget("short")
        assert_equal(self.budget("exact"), EXACT * self.weight)
        assert_equal(self.budget("short"), EXACT * self.weight - 1)

    def padded(self, n):
        return CScript([b"\x01" * max(n, 1), OP_DROP, self.pks[0]] + [OP_2DUP, OP_CHECKSIGVERIFY] * (EXACT - 1) + [OP_CHECKSIG])

    def budget(self, leaf):
        """50 + the serialized witness of a SIGHASH_DEFAULT spend of leaf."""
        info = self.tap.leaves[leaf]
        stack = [bytes(2 * self.L), bytes(info.script), bytes(33 + len(info.merklebranch))]
        return 50 + len(ser_string_vector(stack))


class BkTapscriptTest(BitcoinTestFramework):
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
            assert_equal(node.getbestblockhash(), block.hash_hex)
        else:
            assert res is not None and f"({err})" in res, f"{msg}: expected '({err})', got {res}"
            assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"  {'accepted' if err is None else 'rejected'}: {msg}" + ("" if err is None else f" ({res})"))

    def fund(self, case, count):
        """count outputs to case's taproot output, confirmed."""
        tx = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=case.tap.scriptPubKey, amount=AMOUNT * count)["tx"]
        self.generate(self.nodes[0], 1)
        # Split it, so that every spend below has its own utxo.
        split = CTransaction()
        split.vin = [CTxIn(COutPoint(tx.txid_int, 1))]
        split.vout = [CTxOut(AMOUNT - FEE, case.tap.scriptPubKey) for _ in range(count)]
        utxo = CTxOut(AMOUNT * count, case.tap.scriptPubKey)
        sig = self.sign(case, split, [utxo], "single", 0)
        self.set_witness(case, split, "single", [sig])
        self.block_submit([split], None, f"{case.C.name}: split funding (SIGHASH_DEFAULT)")
        return [(COutPoint(split.txid_int, i), split.vout[i]) for i in range(count)]

    def sign(self, case, tx, spent, leaf, keyidx, hash_type=0, key_version=None, codeseparator_pos=0xffffffff):
        script = dict(case.leaves)[leaf]
        msg = TaprootSignatureHash(tx, spent, hash_type, 0, scriptpath=True, leaf_script=script, codeseparator_pos=codeseparator_pos,
                                   key_version=case.key_version if key_version is None else key_version)
        sig = bk.sign(case.C, msg, case.seckeys[keyidx], bytes(32))
        return sig + (bytes([hash_type]) if hash_type else b"")

    def set_witness(self, case, tx, leaf, stack):
        info = case.tap.leaves[leaf]
        cb = bytes([info.version + case.tap.negflag]) + case.tap.internal_pubkey + info.merklebranch
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack + [info.script, cb]

    def spend(self, case, utxo):
        tx = CTransaction()
        tx.vin = [CTxIn(utxo[0])]
        tx.vout = [CTxOut(utxo[1].nValue - FEE, self.wallet.get_output_script())]
        return tx, [utxo[1]]

    def test_curve(self, case):
        self.log.info(f"{case.C.name}: {case.L}-byte keys, key_version {case.key_version:#04x}")
        utxos = iter(self.fund(case, 40))
        L = case.L

        def attempt(leaf, make_stack, err, msg):
            tx, spent = self.spend(case, next(utxos))
            self.set_witness(case, tx, leaf, make_stack(tx, spent))
            self.dump.add(tx, spent, 0, FLAGS_ALL, f"bk/{case.C.name}: {msg}", err, ["BKCURVES"])
            self.block_submit([tx], err, f"{case.C.name}: {msg}")

        attempt("single", lambda tx, sp: [self.sign(case, tx, sp, "single", 0, SIGHASH_ALL)], None,
                "explicit SIGHASH_ALL (2L + 1 bytes)")
        attempt("single", lambda tx, sp: [self.sign(case, tx, sp, "single", 0)[:L * 2] + b"\x00"], ERR_HASHTYPE,
                "explicit hash type 0x00")
        # The other hash types BIP341 defines: the spend has one input and one output, so
        # SIGHASH_SINGLE has its output.
        for ht in (SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ALL | SIGHASH_ANYONECANPAY,
                   SIGHASH_NONE | SIGHASH_ANYONECANPAY, SIGHASH_SINGLE | SIGHASH_ANYONECANPAY):
            attempt("single", lambda tx, sp, ht=ht: [self.sign(case, tx, sp, "single", 0, ht)], None, f"hash type {ht:#04x}")
        for ht in (0x04, SIGHASH_ANYONECANPAY, 0xff):
            attempt("single", lambda tx, sp, ht=ht: [self.sign(case, tx, sp, "single", 0)[:L * 2] + bytes([ht])], ERR_HASHTYPE,
                    f"undefined hash type {ht:#04x}")
        # SIGHASH_SINGLE at input 1 of a transaction with one output has no message to sign.
        # The signature has the right size: the message fails, not the signature.
        msg = "SIGHASH_SINGLE without an output at its index"
        (u0, s0), (u1, s1) = next(utxos), next(utxos)
        tx = CTransaction()
        tx.vin = [CTxIn(u0), CTxIn(u1)]
        tx.vout = [CTxOut(s0.nValue + s1.nValue - FEE, self.wallet.get_output_script())]
        spent = [s0, s1]
        sig0 = self.sign(case, tx, spent, "single", 0)
        self.set_witness(case, tx, "single", [sig0])
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[1].scriptWitness.stack = [sig0 + bytes([SIGHASH_SINGLE])] + tx.wit.vtxinwit[0].scriptWitness.stack[1:]
        self.dump.add(tx, spent, 1, FLAGS_ALL, f"bk/{case.C.name}: {msg}", ERR_HASHTYPE, ["BKCURVES"])
        self.block_submit([tx], ERR_HASHTYPE, f"{case.C.name}: {msg}")
        attempt("single", lambda tx, sp: [self.sign(case, tx, sp, "single", 0, key_version=0)], ERR_SIG,
                "signature over key_version 0")
        attempt("single", lambda tx, sp: [self.sign(case, tx, sp, "single", 0, key_version=3 - case.key_version)], ERR_SIG,
                "signature over the other curve's key_version")

        def flip_s(tx, sp):
            sig = bytearray(self.sign(case, tx, sp, "single", 0))
            sig[-1] ^= 1
            return [bytes(sig)]
        attempt("single", flip_s, ERR_SIG, "altered s")
        attempt("single", lambda tx, sp: [self.sign(case, tx, sp, "single", 0)[:-1]], ERR_SIZE,
                "2L - 1 byte signature")
        attempt("single", lambda tx, sp: [self.sign(case, tx, sp, "single", 0) + b"\x01\x01"], ERR_SIZE,
                "2L + 2 byte signature")
        attempt("empty_ok", lambda tx, sp: [b""], None, "empty signature: false, no weight")
        attempt("empty_ok", lambda tx, sp: [b"\x01" * (2 * L)], ERR_SIG, "invalid non-empty signature fails the script")
        attempt("verify", lambda tx, sp: [self.sign(case, tx, sp, "verify", 0)], None,
                "OP_CHECKSIGVERIFY, valid signature: pushes nothing")
        attempt("verify", lambda tx, sp: [b""], ERR_CHECKSIGVERIFY, "OP_CHECKSIGVERIFY, empty signature: fails, no weight")
        for leaf, what in (("badkey", ""), ("badkey_p", " (x = p)"), ("badkey_max", " (x = 2^(8L-1) - 1)")):
            attempt(leaf, lambda tx, sp: [b""], None, f"key that is not a point{what}, empty signature")
            attempt(leaf, lambda tx, sp: [self.sign(case, tx, sp, "single", 0)], ERR_SIG,
                    f"key that is not a point{what}, non-empty signature")
        attempt("negkey", lambda tx, sp: [self.sign(case, tx, sp, "negkey", 0)], ERR_SIG,
                "key with the y parity bit flipped (-P): P's signature fails")
        # OP_CODESEPARATOR: the signature commits to the position of the last one executed.
        attempt("codesep", lambda tx, sp: [self.sign(case, tx, sp, "codesep", 0, codeseparator_pos=0)], None,
                "after OP_CODESEPARATOR, signed at its position 0")
        attempt("codesep", lambda tx, sp: [self.sign(case, tx, sp, "codesep", 0)], ERR_SIG,
                "after OP_CODESEPARATOR, signed as if none executed")
        attempt("nofn", lambda tx, sp: [self.sign(case, tx, sp, "nofn", i) for i in reversed(range(NOFN))], None,
                f"{NOFN}-of-{NOFN} fits the budget at weight {(2 * L + 1) + (L + 2)}")
        attempt("nofn", lambda tx, sp: [b""] + [self.sign(case, tx, sp, "nofn", i) for i in reversed(range(NOFN - 1))],
                ERR_EVAL_FALSE, "OP_CHECKSIGADD with an empty signature adds 0")
        attempt("reuse", lambda tx, sp: [self.sign(case, tx, sp, "reuse", 0)], ERR_WEIGHT,
                f"one key checked {REUSE + 1} times exhausts the budget")
        attempt("exact", lambda tx, sp: [self.sign(case, tx, sp, "exact", 0)], None,
                f"{EXACT} checks at weight {case.weight} leave a budget of exactly 0")
        attempt("short", lambda tx, sp: [self.sign(case, tx, sp, "short", 0)], ERR_WEIGHT,
                "one witness byte fewer leaves -1")

    def test_inactive(self, case):
        """Before activation these keys are unknown types: any non-empty
        signature passes and costs 50, as BIP342 specifies."""
        self.log.info(f"{case.C.name}: deployment inactive")
        utxos = iter(self.fund_unchecked(case, 2))
        for leaf, stack, msg in (("single", [b"\x01" * 3], "garbage signature passes"),
                                 ("reuse", [b"\x01"], f"{REUSE + 1} checks of one key cost 50 each")):
            tx, spent = self.spend(case, next(utxos))
            self.set_witness(case, tx, leaf, stack)
            self.dump.add(tx, spent, 0, flags_without("BKCURVES"), f"bk/inactive/{case.C.name}: {msg}", None, ["BKCURVES"])
            # Relay treats the keys as unknown types, as before the soft fork.
            res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
            assert not res["allowed"] and ERR_PUBKEYTYPE in res["reject-reason"], res
            self.block_submit([tx], None, f"{case.C.name}: {msg}")

    def test_activation(self, cases):
        """-testactivationheight=bkcurves@H: a block at H - 1 still treats the keys as unknown
        types, and one at H enforces bip-bk-tapscript."""
        node = self.nodes[0]
        utxos = {case.C.name: iter(self.fund_unchecked(case, 2)) for case in cases}
        h = node.getblockcount() + 2
        self.log.info(f"activation at height {h}")
        self.restart_node(0, extra_args=[f"-testactivationheight=bkcurves@{h}"])
        info = node.getdeploymentinfo()["deployments"]["bkcurves"]
        assert_equal((info["type"], info["height"], info["active"]), ("buried", h, False))
        txs = []
        for case in cases:
            tx, _ = self.spend(case, next(utxos[case.C.name]))
            self.set_witness(case, tx, "single", [b"\x01" * 3])
            txs.append(tx)
        self.block_submit(txs, None, f"height {h - 1}: garbage signatures pass")
        assert node.getdeploymentinfo()["deployments"]["bkcurves"]["active"]
        for case in cases:
            height = node.getblockcount() + 1
            tx, spent = self.spend(case, next(utxos[case.C.name]))
            self.set_witness(case, tx, "single", [b"\x01" * 3])
            self.block_submit([tx], ERR_SIZE, f"height {height}: {case.C.name} garbage signature fails")
            self.set_witness(case, tx, "single", [self.sign(case, tx, spent, "single", 0)])
            self.block_submit([tx], None, f"height {height}: {case.C.name} valid signature")

    def fund_unchecked(self, case, count):
        """Like fund(), but the split spends "single" with a garbage signature."""
        tx = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=case.tap.scriptPubKey, amount=AMOUNT * count)["tx"]
        self.generate(self.nodes[0], 1)
        split = CTransaction()
        split.vin = [CTxIn(COutPoint(tx.txid_int, 1))]
        split.vout = [CTxOut(AMOUNT - FEE, case.tap.scriptPubKey) for _ in range(count)]
        self.set_witness(case, split, "single", [b"\x01"])
        self.block_submit([split], None, f"{case.C.name}: split funding (garbage signature)")
        return [(COutPoint(split.txid_int, i), split.vout[i]) for i in range(count)]

    def run_test(self):
        self.dump = AssetDump(self.options.dump_assets)
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 101)
        cases = (CurveCase(bk.BK383, 0x01), CurveCase(bk.BK511, 0x02))
        for case in cases:
            self.test_curve(case)
        self.restart_node(0, extra_args=[f"-testactivationheight=bkcurves@{self.nodes[0].getblockcount() + 1000}"])
        for case in cases:
            self.test_inactive(case)
        self.test_activation(cases)
        self.dump.write()


if __name__ == '__main__':
    BkTapscriptTest(__file__).main()
