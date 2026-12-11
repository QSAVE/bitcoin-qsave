#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE paired proof transaction: mempool, relay and block assembly on
upgraded nodes.

The valid spends are registered coins spent on the SLH-DSA registered route
(test_framework/qsave_registered_spender.py). Every node runs the regtest
default profile with the same registry (advance registration ends at height 111; the registration records
are mined at height 110 on each chain): the paired proof transaction is its
carrier.

All nodes run with standard relay policy (no -acceptnonstdtxn), so the four
policy exceptions of the pair are what lets it in:
  1. the proof transaction's input is an undefined witness version;
  2. the spend's zero-value carrier output is dust and the spend pays a fee;
  3. the proof transaction pays no fee;
  4. the standard script flags discourage undefined witness versions.

node0 and node1 are connected and in the mandatory window.
  - a spend alone fails in a way that can be reconsidered; a proof transaction
    alone has missing inputs;
  - testmempoolaccept on the pair; a pair whose SLH-DSA signature has one byte
    changed is refused; submitpackage admits the pair;
  - the pair relays from node0 to node1 (one transaction at a time on the
    wire; node1 puts the pair together);
  - another spender of the carrier output, and the same proof transaction with
    another witness, are refused;
  - a replacement pair with a higher fee replaces both;
  - the block template holds each pair with the proof transaction immediately
    after its spend, and the block is mined;
node2 (-blockmaxweight small): the spend fits and the proof transaction does
    not, so the template has neither.
node3 (optional window, -maxmempool=5):
  - when the pool is full the pair leaves together;
  - a pair admitted before the mandatory height survives the revalidation at
    the boundary.
"""

from decimal import Decimal

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.qsave_factor import (
    REGISTERED_LANE,
    attach_factors,
    derive_family_key,
    factor_messages,
    proof_tx_for,
    sealed,
    sign_first_factor,
    spend_skeleton,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    create_lots_of_big_transactions,
    gen_return_txouts,
)
from test_framework.wallet import MiniWallet

from math import ceil

CUTOFF = 111
RECORD_HEIGHT = 110
OPTIONAL_HEIGHT = 112
MANDATORY_HEIGHT = 130
LATE_MANDATORY_HEIGHT = 400
FUND = 100_000_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
BAD_FACTOR = "qsave-registered-factor-invalid"
# node2: the block weight limit and the weight kept back for the coinbase.
SMALL_BLOCK_WEIGHT = 6000
SMALL_BLOCK_RESERVED = 4000


class QSAVEPairMempoolTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        common = [
            "-qsavecarrierkind=pair",
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
        ]
        near = common + [f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        self.extra_args = [
            near,
            near,
            near + [f"-blockmaxweight={SMALL_BLOCK_WEIGHT}", f"-blockreservedweight={SMALL_BLOCK_RESERVED}"],
            common + [f"-qsavemandatoryheight={LATE_MANDATORY_HEIGHT}", "-maxmempool=5"],
        ]

    def setup_nodes(self):
        # One registry file, the same arguments on every node.
        registry = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.extra_args = [args + registry for args in self.extra_args]
        super().setup_nodes()

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    # ---- helpers -------------------------------------------------------

    def proof_tx(self, info, spend, stack):
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin = [CTxIn(COutPoint(spend.txid_int, len(spend.vout) - 1), b"", 0xffffffff)]
        tx.vout = [CTxOut(0, bytes.fromhex(info["pair_proof_output_script"]))]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = list(stack)
        return tx

    def prepare(self, node, wallet, count, sync_fun):
        """A chain of RECORD_HEIGHT blocks on `node` with `count` coins at a
        registered address whose record is in the last block. Returns the
        spender, the registration and the coins."""
        rs = RegisteredSpender(self, node, fund=FUND, recipient=RECIPIENT)
        reg = rs.registration(0)
        self.generate(wallet, 105, sync_fun=sync_fun)
        outs = rs.fund(wallet, reg, count)
        self.generate(wallet, RECORD_HEIGHT - 1 - node.getblockcount(), sync_fun=sync_fun)
        rs.mine_records(wallet, [reg])
        assert_equal(node.getblockcount(), RECORD_HEIGHT)
        for txid, vout in outs:
            assert node.gettxout(txid, vout, False) is not None
        return rs, reg, outs

    def make_pair(self, rs, reg, outpoint, fee):
        spend, proof = rs.spend(reg, [outpoint], fee=fee)
        stack = list(proof.wit.vtxinwit[0].scriptWitness.stack)
        return spend, proof, stack

    def pair_with_changed_factor(self, rs, reg, outpoint, fee, change):
        """The steps of RegisteredSpender.spend, with `change` applied to the
        factor bytes before the bundle is built around them."""
        node = rs.node
        kind = reg["kind"]
        key = derive_family_key(rs.tool, kind, reg["index"])
        prevouts = rs.prevouts(reg)
        commits = [reg["commitment_root"]]
        skel = spend_skeleton(kind, key, [outpoint], FUND, fee, rs.recipient)
        skel = sealed(node, skel, prevouts, REGISTERED_LANE, commits, kind, key, FUND)
        msgs = factor_messages(node, skel, prevouts, REGISTERED_LANE, commits)
        factors = [change(rs.factor(reg, rs.slh_sign(reg, m))) for m in msgs["messages"]]
        tx, stack = attach_factors(node, skel, prevouts, REGISTERED_LANE, commits, factors)
        sign_first_factor(tx, kind, key, FUND)
        return tx, proof_tx_for(node, tx, stack)

    def in_pool(self, node, tx):
        return tx.txid_hex in node.getrawmempool()

    def empty_block(self, node):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["mediantime"] + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=ntime)
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)

    # ---- the test ------------------------------------------------------

    def run_test(self):
        self.run_admission_relay_template()
        self.run_small_block()
        self.run_boundary_and_eviction()

    def run_admission_relay_template(self):
        node, peer = self.nodes[0], self.nodes[1]
        wallet = MiniWallet(node)
        rs, reg, outs = self.prepare(node, wallet, 3, lambda: self.sync_blocks(self.nodes[0:2]))
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=lambda: self.sync_blocks(self.nodes[0:2]))
        info = node.getqsaveinfo()
        assert_equal(info["mandatory_active"], True)
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal(node.getmempoolinfo()["size"], 0)
        assert_equal(peer.getqsaveinfo()["pair_carrier_script"], info["pair_carrier_script"])
        assert_equal(peer.getqsaveanchor(reg["record"])["anchored"], True)

        spend, proof, stack = self.make_pair(rs, reg, outs[0], fee=1_000_000)
        spend_hex, proof_hex = spend.serialize().hex(), proof.serialize().hex()
        self.log.info(f"spend weight {spend.get_weight()}, proof transaction weight {proof.get_weight()}, "
                      f"witness items {[len(x) for x in stack]}")

        self.log.info("A spend alone can be reconsidered; a proof transaction alone has missing inputs")
        res = node.testmempoolaccept([spend_hex])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-pair-proof-tx-missing")
        assert_raises_rpc_error(-26, "qsave-pair-proof-tx-missing", node.sendrawtransaction, spend_hex, 0)
        res = node.testmempoolaccept([proof_hex])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "missing-inputs")
        assert_raises_rpc_error(-25, "bad-txns-inputs-missingorspent", node.sendrawtransaction, proof_hex)
        assert_equal(node.getmempoolinfo()["size"], 0)

        self.log.info("testmempoolaccept on the pair")
        res = node.testmempoolaccept([spend_hex, proof_hex])
        assert_equal([r["allowed"] for r in res], [True, True])
        assert_equal(res[1]["fees"]["base"], Decimal("0"))
        assert_equal(node.getmempoolinfo()["size"], 0)
        # The pair with one byte of its SLH-DSA signature changed (the same
        # spend, the bundle built around the changed factor), and in the
        # wrong order.
        bad_spend, bad_proof = self.pair_with_changed_factor(
            rs, reg, outs[0], 1_000_000, lambda f: f[:-1] + bytes([f[-1] ^ 0xff]))
        assert_equal(bad_spend.txid_hex, spend.txid_hex)
        res = node.testmempoolaccept([spend_hex, bad_proof.serialize().hex()])
        assert_equal(res[0]["allowed"], False)
        assert_equal(res[0]["reject-reason"], BAD_FACTOR)
        res = node.testmempoolaccept([proof_hex, spend_hex])
        assert_equal(res[0]["package-error"], "package-not-sorted")

        self.log.info("submitpackage admits the pair; it relays to the peer")
        res = node.submitpackage([spend_hex, proof_hex], 0)
        assert_equal(res["package_msg"], "success")
        assert self.in_pool(node, spend) and self.in_pool(node, proof)
        entry = node.getmempoolentry(proof.txid_hex)
        assert_equal(entry["fees"]["base"], Decimal("0"))
        assert_equal(entry["depends"], [spend.txid_hex])
        self.wait_until(lambda: self.in_pool(peer, spend) and self.in_pool(peer, proof), timeout=60)
        assert_equal(sorted(peer.getrawmempool()), sorted([spend.txid_hex, proof.txid_hex]))

        self.log.info("Nothing else may spend the carrier output of a spend in the pool")
        thief = CTransaction()
        thief.version = 2
        thief.vin = [CTxIn(COutPoint(spend.txid_int, len(spend.vout) - 1), b"", 0xffffffff)]
        thief.vout = [CTxOut(0, bytes.fromhex(info["pair_proof_output_script"])), CTxOut(0, b"\x6a")]
        assert_raises_rpc_error(-26, "qsave-pair-proof-tx-shape", node.sendrawtransaction, thief.serialize().hex(), 0)
        same_txid = self.proof_tx(info, spend, stack[:-1] + [stack[-1] + b"\x00"])
        assert_equal(same_txid.txid_hex, proof.txid_hex)
        res = node.testmempoolaccept([same_txid.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "txn-same-nonwitness-data-in-mempool")
        assert self.in_pool(node, spend) and self.in_pool(node, proof)

        self.log.info("A replacement pair with a higher fee replaces both")
        spend2, proof2, _ = self.make_pair(rs, reg, outs[0], fee=3_000_000)
        assert spend2.txid_hex != spend.txid_hex
        res = node.submitpackage([spend2.serialize().hex(), proof2.serialize().hex()], 0)
        assert_equal(res["package_msg"], "success")
        assert_equal(sorted(node.getrawmempool()), sorted([spend2.txid_hex, proof2.txid_hex]))
        assert_equal(sorted(res["replaced-transactions"]), sorted([spend.txid_hex, proof.txid_hex]))
        self.wait_until(lambda: sorted(peer.getrawmempool()) == sorted([spend2.txid_hex, proof2.txid_hex]), timeout=60)
        # A replacement that pays less is refused and changes nothing.
        spend_low, proof_low, _ = self.make_pair(rs, reg, outs[0], fee=2_000_000)
        res = node.submitpackage([spend_low.serialize().hex(), proof_low.serialize().hex()], 0)
        assert res["package_msg"] != "success"
        assert_equal(sorted(node.getrawmempool()), sorted([spend2.txid_hex, proof2.txid_hex]))

        self.log.info("Block template: each proof transaction immediately after its spend")
        spend3, proof3, _ = self.make_pair(rs, reg, outs[1], fee=9_000_000)   # higher feerate than spend2
        spend4, proof4, _ = self.make_pair(rs, reg, outs[2], fee=500_000)     # lower
        for s, p in ((spend3, proof3), (spend4, proof4)):
            assert_equal(node.submitpackage([s.serialize().hex(), p.serialize().hex()], 0)["package_msg"], "success")
        template = node.getblocktemplate({"rules": ["segwit", "qsave"]})
        order = [t["txid"] for t in template["transactions"]]
        assert_equal(order, [spend3.txid_hex, proof3.txid_hex, spend2.txid_hex, proof2.txid_hex,
                             spend4.txid_hex, proof4.txid_hex])
        self.sync_mempools(self.nodes[0:2])
        blockhash = self.generate(node, 1, sync_fun=lambda: self.sync_blocks(self.nodes[0:2]))[0]
        assert_equal(node.getblock(blockhash)["tx"][1:], order)
        assert_equal(node.getmempoolinfo()["size"], 0)
        assert_equal(peer.getmempoolinfo()["size"], 0)
        assert_equal(peer.getbestblockhash(), blockhash)

    def run_small_block(self):
        node = self.nodes[2]
        wallet = MiniWallet(node)
        rs, reg, outs = self.prepare(node, wallet, 1, self.no_op)
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getmempoolinfo()["size"], 0)
        spend, proof, _ = self.make_pair(rs, reg, outs[0], fee=1_000_000)
        self.log.info(f"spend weight {spend.get_weight()}, proof transaction weight {proof.get_weight()}")
        assert_greater_than(SMALL_BLOCK_WEIGHT - SMALL_BLOCK_RESERVED, spend.get_weight())  # the spend alone would fit
        assert_greater_than(proof.get_weight(), SMALL_BLOCK_WEIGHT)                         # the proof transaction does not
        assert_equal(node.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        self.log.info("Block too small for the proof transaction: the template has neither")
        template = node.getblocktemplate({"rules": ["segwit", "qsave"]})
        assert_equal(template["transactions"], [])
        blockhash = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(len(node.getblock(blockhash)["tx"]), 1)
        assert self.in_pool(node, spend) and self.in_pool(node, proof)

    def run_boundary_and_eviction(self):
        node = self.nodes[3]
        wallet = MiniWallet(node)
        # The registered coins and their record, then coins for the filler
        # transactions and maturity.
        rs, reg, outs = self.prepare(node, wallet, 2, self.no_op)
        self.generate(node, 100, sync_fun=self.no_op)
        assert_greater_than(LATE_MANDATORY_HEIGHT - 3, node.getblockcount())
        assert_equal(node.getqsaveinfo()["optional_spend_active"], True)

        self.log.info("When the pool is full the pair leaves together")
        relayfee = node.getnetworkinfo()["relayfee"]
        # The pair pays less per byte, taken as a whole, than any filler below
        # (1.2 times the relay fee against 2 times and more), so it is the
        # first to go. (feature_qsave_pair_eviction.py covers the ranking: a
        # pair that pays more stays.)
        probe_spend, probe_proof, _ = self.make_pair(rs, reg, outs[0], fee=1_000_000)
        pair_vsize = ceil((probe_spend.get_weight() + probe_proof.get_weight()) / 4)
        low_fee = ceil(1.2 * float(relayfee) * 1e5 * pair_vsize)
        self.log.info(f"  pair vsize {pair_vsize}, fee {low_fee} sat")
        spend, proof, _ = self.make_pair(rs, reg, outs[0], fee=low_fee)
        assert_equal(node.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        assert self.in_pool(node, spend) and self.in_pool(node, proof)
        txouts = gen_return_txouts()
        utxos = [wallet.get_utxo(confirmed_only=True) for _ in range(76)]
        base_fee = relayfee * 130
        sent = 0
        while node.getmempoolinfo()["mempoolminfee"] == relayfee:
            assert sent < 75, "the pool never filled"
            sent += 1
            create_lots_of_big_transactions(wallet, node, sent * base_fee, 1, txouts, utxos[sent - 1:sent])
            # At no point is one of the two in the pool without the other.
            assert_equal(self.in_pool(node, spend), self.in_pool(node, proof))
        self.log.info(f"  eviction after {sent} filler transactions")
        assert not self.in_pool(node, spend)
        assert not self.in_pool(node, proof)
        # Empty the pool for the next step.
        while node.getmempoolinfo()["size"] > 0:
            self.generate(node, 1, sync_fun=self.no_op)

        self.log.info("A pair admitted in the optional window survives the boundary revalidation")
        while node.getblockcount() < LATE_MANDATORY_HEIGHT - 2:
            self.generate(node, min(50, LATE_MANDATORY_HEIGHT - 2 - node.getblockcount()), sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["mandatory_active"], False)
        spend_b, proof_b, _ = self.make_pair(rs, reg, outs[1], fee=1_000_000)
        assert_equal(node.submitpackage([spend_b.serialize().hex(), proof_b.serialize().hex()], 0)["package_msg"], "success")
        self.empty_block(node)
        self.empty_block(node)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)
        assert self.in_pool(node, spend_b) and self.in_pool(node, proof_b)
        blockhash = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(node.getblock(blockhash)["tx"][1:], [spend_b.txid_hex, proof_b.txid_hex])


if __name__ == '__main__':
    QSAVEPairMempoolTest(__file__).main()
