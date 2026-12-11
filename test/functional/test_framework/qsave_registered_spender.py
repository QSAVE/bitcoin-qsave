#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A source of valid QSAVE spends for functional tests: registered coins spent
with an SLH-DSA-SHA2-128s signature as the second factor (the registered
route, proof system 8).

For tests whose subject is not the factor itself (acceptance, relay, the
mandatory stage, the pair in a block, the mempool, eviction, a reorganisation,
the carrier readers). The factor's own positives and negatives are in
feature_qsave_registered_spend.py.

Every key is from the public BIP39 test mnemonic. The first factor (the
ordinary signature) is made in Python; the registration and the SLH-DSA
signature are made by build/bin/test_qsave_factor. A spend costs milliseconds.

Use:
    args = RegisteredSpender.registry_args(self.options.tmpdir, cutoff)   # node arguments
    rs = RegisteredSpender(self, node)
    reg = rs.registration(0)
    coins = rs.fund(wallet, reg, 3)          # then mine a block
    rs.mine_records(wallet, [reg])           # at or below the height at which advance registration ends
    tx, proof = rs.spend(reg, [coins[0]])    # proof is None under the OP_RETURN carrier

The node needs a registry in force (registry_args) and a mandatory height above
the height at which advance registration ends. Works under both carriers: the paired proof transaction (the
regtest default) and the OP_RETURN carrier (-qsaveprofile=regtest-recovery-v01).
"""
import os

from .qsave_factor import (
    FACTOR_ID,
    FACTOR_VERSION,
    FAMILY,
    REGISTERED_LANE,
    attach_factors,
    derive_family_key,
    encode_factor,
    factor_messages,
    factor_tool,
    load_testtx_tool,
    proof_tx_for,
    sealed,
    sign_first_factor,
    spend_skeleton,
)
from .qsave_registered import SLH_DSA_SHA2_128S, make_registry, record_output, write_registry

# The worst case of SLH-DSA-SHA2-128s in compressions; the loader refuses less.
VERIFY_COST_128S = 3_894


class RegisteredSpender:
    def __init__(self, test, node, *, fund=100_000_000, fee=100_000, recipient=bytes([0x00, 0x14]) + bytes(20)):
        self.test = test
        self.node = node
        self.fund_amount = fund
        self.fee = fee
        self.recipient = recipient
        self.tool = load_testtx_tool()

    @staticmethod
    def registry_args(tmpdir, cutoff, name="registry.bin"):
        """Write a regtest registry (one SLH-DSA-SHA2-128s entry, advance
        registration ends at height `cutoff`, inclusive) and return the node arguments that put it in force."""
        art = make_registry(cutoff, parameter_set=SLH_DSA_SHA2_128S, verify_cost=VERIFY_COST_128S)
        return write_registry(os.path.join(tmpdir, name), art)

    # ---- registration ------------------------------------------------------

    def registration(self, index, kind="p2wpkh"):
        """The registration of the test seed's address `index` of family `kind`."""
        args = dict(param_set=SLH_DSA_SHA2_128S, authority_profile=3, format=0x41, network=3,
                    family=FAMILY[kind], account=0, change=0, index=index)
        reg = factor_tool(self.test, "reg-make", **args)
        reg["args"] = args
        reg["kind"] = kind
        reg["index"] = index
        return reg

    def script(self, reg):
        return bytes.fromhex(reg["script_pub_key"])

    def fund(self, wallet, reg, count=1):
        """Send `count` coins of the fund amount to `reg`'s address (unconfirmed). Returns [(txid, vout)]."""
        coins = []
        for _ in range(count):
            f = wallet.send_to(from_node=self.node, scriptPubKey=self.script(reg), amount=self.fund_amount)
            coins.append((f["txid"], f["sent_vout"]))
        return coins

    def record_tx_hex(self, wallet, regs):
        """A transaction carrying the records of `regs`, for a block at or below the height at which advance registration ends."""
        tx = wallet.create_self_transfer()["tx"]
        for reg in regs:
            tx.vout.append(record_output(bytes.fromhex(reg["record"])))
        return tx.serialize().hex()

    def mine_records(self, wallet, regs):
        """Mine one block carrying the records of `regs` (one transaction each)."""
        txs = [self.record_tx_hex(wallet, [reg]) for reg in regs]
        self.test.generateblock(self.node, output=wallet.get_address(), transactions=txs, sync_fun=self.test.no_op)
        for reg in regs:
            assert self.node.getqsaveanchor(reg["record"])["anchored"], "record mined after advance registration ends"

    # ---- the spend ---------------------------------------------------------

    def prevouts(self, reg, n=1):
        return [{"amount_sat": self.fund_amount, "scriptpubkey": reg["script_pub_key"]}] * n

    def slh_sign(self, reg, message_hex):
        return bytes.fromhex(factor_tool(self.test, "reg-sign", **reg["args"], factor_id=FACTOR_ID.hex(),
                                         factor_version=FACTOR_VERSION, message=message_hex)["signature"])

    def factor(self, reg, signature):
        return encode_factor(bytes.fromhex(reg["record"]), bytes.fromhex(reg["commitment_blind"]),
                             bytes.fromhex(reg["source_proof"]), bytes.fromhex(reg["public_key"]), signature)

    def spend(self, reg, outpoints, *, fee=None, recipient=None, node=None):
        """A fully signed spend of `outpoints` (all at `reg`'s address) with one
        factor per input. Returns (spend, proof transaction). The proof
        transaction is None under the OP_RETURN carrier, where the factor
        bytes travel in the spend's own outputs."""
        node = node or self.node
        kind = reg["kind"]
        key = derive_family_key(self.tool, kind, reg["index"])
        amount = self.fund_amount
        skel = spend_skeleton(kind, key, outpoints, amount, self.fee if fee is None else fee, recipient or self.recipient)
        prevouts = self.prevouts(reg, len(outpoints))
        commits = [reg["commitment_root"]] * len(outpoints)
        # Under the paired carrier the message binds the spend's txid: the
        # factor is made over the signed spend with its carrier output.
        skel = sealed(node, skel, prevouts, REGISTERED_LANE, commits, kind, key, amount)
        msgs = factor_messages(node, skel, prevouts, REGISTERED_LANE, commits)
        factors = [self.factor(reg, self.slh_sign(reg, m)) for m in msgs["messages"]]
        tx, stack = attach_factors(node, skel, prevouts, REGISTERED_LANE, commits, factors)
        sign_first_factor(tx, kind, key, amount)
        proof = proof_tx_for(node, tx, stack) if stack is not None else None
        return tx, proof

    def unsigned_by_factor(self, reg, outpoints, *, fee=None, recipient=None):
        """The same spend with its ordinary signature and no second factor at all."""
        kind = reg["kind"]
        key = derive_family_key(self.tool, kind, reg["index"])
        tx = spend_skeleton(kind, key, outpoints, self.fund_amount, self.fee if fee is None else fee, recipient or self.recipient)
        return sign_first_factor(tx, kind, key, self.fund_amount)
