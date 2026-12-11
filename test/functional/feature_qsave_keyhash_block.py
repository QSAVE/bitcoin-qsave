#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: key-hash inputs (P2PKH, P2SH-P2WPKH, P2WPKH) in the mandatory
window, through a block, under both carriers, on the registered route.

Every coin is a registered coin of the public BIP39 test seed: its record is
mined before advance registration ends, and its second factor is an
SLH-DSA-SHA2-128s signature made by build/bin/test_qsave_factor. The first
factor (the ordinary signature) is made here in Python. Nothing is a test
double: the proof system is the registered route (proof system 8) with its
real verifier.

Advance registration ends at height 115 (inclusive). Mandatory height 130.

node0: paired proof transaction (the regtest default profile).
node1: OP_RETURN carrier (-qsaveprofile=regtest-recovery-v01). Not connected.

On each node, in the mandatory window, through submitblock:
  - a signed spend of each of the three types with its factor is accepted;
  - one transaction with one input of each type (three claims) is accepted;
  - without a factor the spend is rejected;
  - a factor that fails verification (an SLH-DSA signature over another
    message) is rejected;
  - an output changed after the factor was made (and signed again) is rejected;
  - a claim for one input does not cover a transaction with two;
and on node0 only:
  - the spend without its proof transaction is rejected;
  - a P2PKH spend with its S value changed is rejected with the original
    proof transaction and with a proof transaction re-made for its txid from
    the same witness (the bundle binds the spend's txid), and the original pair is then accepted.
"""

import copy
import hashlib

from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.qsave_factor import (
    REGISTERED_LANE,
    attach_factors,
    block_accepted,
    block_rejected,
    derive_family_key,
    factor_messages,
    hash160,
    proof_tx_for,
    s_complemented,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import (
    CScript,
    LegacySignatureHash,
    OP_0,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
)
from test_framework.script_util import keyhash_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet

OPTIONAL_HEIGHT = 112
CUTOFF = 115
MANDATORY_HEIGHT = 130
FUND = 100_000_000
FEE = 100_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
KINDS = ("p2pkh", "p2sh", "p2wpkh")
SCRIPT_TYPE = {"p2pkh": "P2PKH", "p2sh": "P2SH_P2WPKH", "p2wpkh": "P2WPKH"}
BAD = "qsave-registered-factor-invalid"


class QSAVEKeyHashBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        common = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF) + [
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
            f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
        ]
        self.start_node(0, common)
        self.start_node(1, common + ["-qsaveprofile=regtest-recovery-v01"])
        # not connected: the two profiles differ

    # ---- the producer ----------------------------------------------------
    # RegisteredSpender.spend takes inputs of one address. These build the
    # same spend for inputs of several addresses and types.

    def key(self, reg):
        return derive_family_key(self.rs.tool, reg["kind"], reg["index"])

    def skeleton(self, items):
        """An unsigned transaction spending `items` ([(registration, outpoint)]).
        A P2SH-P2WPKH input carries its redeem script already: that is how the
        node sees its type."""
        tx = CTransaction()
        tx.version = 2
        for reg, (txid, vout) in items:
            txin = CTxIn(COutPoint(int(txid, 16), vout), b"", 0xfffffffd)
            if reg["kind"] == "p2sh":
                txin.scriptSig = CScript([bytes(CScript([OP_0, hash160(self.key(reg).get_pubkey().get_bytes())]))])
            tx.vin.append(txin)
        tx.vout = [CTxOut(FUND * len(items) - FEE, RECIPIENT)]
        return tx

    def sign(self, tx, regs):
        """The ordinary signature of every input. Deterministic (RFC 6979)."""
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for i, reg in enumerate(regs):
            key = self.key(reg)
            pub = key.get_pubkey().get_bytes()
            p2pkh = keyhash_to_p2pkh_script(hash160(pub))
            if reg["kind"] == "p2pkh":
                sighash, err = LegacySignatureHash(p2pkh, tx, i, SIGHASH_ALL)
                assert err is None
                tx.vin[i].scriptSig = CScript([key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub])
            else:
                sighash = SegwitV0SignatureHash(p2pkh, tx, i, SIGHASH_ALL, FUND)
                tx.wit.vtxinwit[i].scriptWitness.stack = [key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub]
        return tx

    def bundled(self, node, items, *, other_message=False):
        """The signed spend of `items` with its carrier and one factor per
        input. Returns (tx, proof transaction's witness stack or None).
        other_message: each SLH-DSA signature is made over another message
        than the input's own, so the factor fails verification."""
        regs = [reg for reg, _ in items]
        prevouts = [{"amount_sat": FUND, "scriptpubkey": reg["script_pub_key"]} for reg in regs]
        commits = [reg["commitment_root"] for reg in regs]
        tx = self.skeleton(items)
        # Under the pair the factor's message binds the
        # spend's txid, so the factor is made for the signed spend. The node
        # appends the carrier output; that is signed; then the messages are
        # asked for (the carrier output is not appended twice).
        first = node.createqsavefactorspend(tx.serialize().hex(), prevouts, REGISTERED_LANE, commits)
        assert_equal("hex" in first, self.pair[node.index])
        if "hex" in first:
            tx = tx_from_hex(first["hex"])
        self.sign(tx, regs)
        msgs = factor_messages(node, tx, prevouts, REGISTERED_LANE, commits)
        assert_equal(msgs["script_types"], [SCRIPT_TYPE[reg["kind"]] for reg in regs])
        messages = msgs["messages"]
        assert_equal(len(set(messages)), len(messages))
        if other_message:
            messages = [hashlib.sha256(bytes.fromhex(m)).hexdigest() for m in messages]
        factors = [self.rs.factor(reg, self.rs.slh_sign(reg, m)) for reg, m in zip(regs, messages)]
        out, stack = attach_factors(node, tx, prevouts, REGISTERED_LANE, commits, factors)
        self.sign(out, regs)
        assert_equal(stack is not None, self.pair[node.index])
        if stack is not None:
            assert_equal(out.txid_hex, tx.txid_hex)
        return out, stack

    def with_proof(self, node, tx, stack):
        """The transactions to put in a block for `tx`."""
        if not self.pair[node.index]:
            return [tx]
        return [tx, proof_tx_for(node, tx, stack)]

    # ---- the test ------------------------------------------------------

    def run_test(self):
        self.pair = {0: True, 1: False}
        for node in self.nodes:
            self.run_node(node)

    def run_node(self, node):
        name = "paired proof transaction" if self.pair[node.index] else "OP_RETURN carrier"
        self.log.info(f"--- node{node.index}: {name}")
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx" if self.pair[node.index] else "op_return")
        assert REGISTERED_LANE in [p["proof_system_id"] for p in info["proof_systems"]]
        wallet = MiniWallet(node)
        self.generate(wallet, 110, sync_fun=self.no_op)
        self.rs = RegisteredSpender(self, node, fund=FUND, fee=FEE, recipient=RECIPIENT)
        regs = {kind: self.rs.registration(0, kind=kind) for kind in KINDS}
        coins = {kind: self.rs.fund(wallet, regs[kind], 5) for kind in KINDS}
        self.generate(wallet, 1, sync_fun=self.no_op)
        self.rs.mine_records(wallet, [regs[kind] for kind in KINDS])
        assert_greater_than(CUTOFF + 1, node.getblockcount())
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)

        self.log.info("Without a factor a key-hash spend is rejected")
        for kind in KINDS:
            bare = self.skeleton([(regs[kind], coins[kind][0])])
            block_rejected(node, [self.sign(bare, [regs[kind]])], "qsave-recovery-record-missing")

        for kind in KINDS:
            self.log.info(f"A signed {kind} spend with its factor")
            item = [(regs[kind], coins[kind][0])]
            tx, stack = self.bundled(node, item)
            self.log.info(f"  weight {tx.get_weight()}, outputs {len(tx.vout)}")
            # The same spend with a factor the verifier refuses.
            bad, bad_stack = self.bundled(node, item, other_message=True)
            block_rejected(node, self.with_proof(node, bad, bad_stack), BAD)
            if self.pair[node.index]:
                block_rejected(node, [tx], "qsave-pair-proof-tx-missing")
            # An output changed after the factor was made, signed again.
            moved = copy.deepcopy(tx)
            moved.vout[0].nValue -= 1
            self.sign(moved, [regs[kind]])
            block_rejected(node, self.with_proof(node, moved, stack), self.reason_output_changed)
            # The spend as made.
            block_accepted(node, self.with_proof(node, tx, stack))
            assert_equal(node.gettxout(coins[kind][0][0], coins[kind][0][1]), None)
            assert node.gettxout(tx.txid_hex, 0) is not None
            if self.pair[node.index]:
                assert_equal(node.gettxout(tx.txid_hex, len(tx.vout) - 1), None)

        self.log.info("One input of each type in one transaction: three claims")
        items = [(regs[kind], coins[kind][1]) for kind in KINDS]
        tx, stack = self.bundled(node, items)
        block_accepted(node, self.with_proof(node, tx, stack))
        for kind in KINDS:
            assert_equal(node.gettxout(coins[kind][1][0], coins[kind][1][1]), None)

        self.log.info("A bundle that claims one input does not cover a second")
        one, stack_one = self.bundled(node, [(regs["p2pkh"], coins["p2pkh"][2])])
        two = copy.deepcopy(one)
        txid, vout = coins["p2sh"][2]
        redeem = bytes(CScript([OP_0, hash160(self.key(regs["p2sh"]).get_pubkey().get_bytes())]))
        two.vin.append(CTxIn(COutPoint(int(txid, 16), vout), CScript([redeem]), 0xfffffffd))
        self.sign(two, [regs["p2pkh"], regs["p2sh"]])
        block_rejected(node, self.with_proof(node, two, stack_one), self.reason_uncovered)

        if self.pair[node.index]:
            self.log.info("P2PKH with its S value changed, mandatory window")
            tx, stack = self.bundled(node, [(regs["p2pkh"], coins["p2pkh"][3])])
            changed = s_complemented(tx, 0)
            assert tx.txid_hex != changed.txid_hex
            original = self.with_proof(node, tx, stack)
            block_rejected(node, [changed, original[1]], "qsave-pair-proof-tx-missing")
            # A proof transaction
            # re-made for the changed spend's txid, with the same witness, is
            # refused too. The bundle binds the original txid.
            block_rejected(node, self.with_proof(node, changed, stack), self.reason_output_changed)
            block_accepted(node, original)

    reason_output_changed = "malformed-qsave-bundle"  # the recomputed public inputs differ from the descriptor's
    reason_uncovered = "qsave-claim-missing"


if __name__ == '__main__':
    QSAVEKeyHashBlockTest(__file__).main()
