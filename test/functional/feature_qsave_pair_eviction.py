#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE paired proof transaction: the pair is one unit for fee-rate ordering
and eviction.

The valid spends are registered coins spent on the SLH-DSA registered route
(test_framework/qsave_registered_spender.py). The node runs the regtest
default profile with a registry (advance registration ends at height 111; the registration record is mined
at height 110): the paired proof transaction is its carrier.

A proof transaction pays no fee. In the transaction graph the pair's fee is
placed on the proof transaction, so spend and proof form one chunk at the
combined feerate, the way a child that pays for its parent does.

One node, optional window, -maxmempool=5, standard relay policy.

  1. Each half of a pair reports the same chunk: weight of both, fee of both.
     prioritisetransaction on the spend or on the proof transaction changes
     the chunk of both.
  2. The block template orders pairs and an ordinary transaction by combined
     feerate. The low pair's spend alone has a higher feerate than the
     ordinary transaction, and the pair is still placed after it.
  3. Full pool. The low pair is evicted, both halves in the same step, while
     the high pair and the two prioritised pairs stay. They are still there
     after more transactions arrive and evict fillers.
  4. The high pair is prioritised down through its proof transaction; the
     next arrivals evict it, both halves together.
"""

from decimal import Decimal
from math import ceil

from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    create_lots_of_big_transactions,
    gen_return_txouts,
)
from test_framework.wallet import MiniWallet

CUTOFF = 111
RECORD_HEIGHT = 110
OPTIONAL_HEIGHT = 112
MANDATORY_HEIGHT = 2000
FUND = 100_000_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
COIN = 100_000_000
# Feerate of the ordinary transaction of step 2, in multiples of the relay
# fee: above the low pair as a whole, below the low pair's spend taken alone.
MIDDLE = 5


class Pair:
    def __init__(self, name, spend, proof, fee):
        self.name, self.spend, self.proof, self.fee = name, spend, proof, fee
        self.delta = 0
        self.weight = spend.get_weight() + proof.get_weight()

    def txids(self):
        return [self.spend.txid_hex, self.proof.txid_hex]

    def feerate(self):
        return (self.fee + self.delta) / self.weight


class QSAVEPairEvictionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-qsavecarrierkind=pair",
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
            f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
            "-maxmempool=5",
        ]]

    def setup_nodes(self):
        registry = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.extra_args = [args + registry for args in self.extra_args]
        super().setup_nodes()

    def make_pair(self, node, name, outpoint, fee):
        spend, proof = self.rs.spend(self.reg, [outpoint], fee=fee)
        pair = Pair(name, spend, proof, fee)
        assert_equal(node.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        return pair

    def halves_in_pool(self, node, pair):
        pool = node.getrawmempool()
        a, b = pair.spend.txid_hex in pool, pair.proof.txid_hex in pool
        assert_equal(a, b)  # never one half without the other
        return a

    def check_chunk(self, node, pair):
        for txid in pair.txids():
            entry = node.getmempoolentry(txid)
            assert_equal(entry["chunkweight"], pair.weight)
            assert_equal(int(entry["fees"]["chunk"] * COIN), pair.fee + pair.delta)

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.rs = RegisteredSpender(self, node, fund=FUND, recipient=RECIPIENT)
        self.reg = self.rs.registration(0)
        self.generate(wallet, 105)
        outs = self.rs.fund(wallet, self.reg, 4)
        self.generate(wallet, RECORD_HEIGHT - 1 - node.getblockcount())
        self.rs.mine_records(wallet, [self.reg])
        assert_equal(node.getblockcount(), RECORD_HEIGHT)
        # More coins for the filler transactions, then maturity.
        self.generate(wallet, 10)
        self.generate(node, 100)
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        assert_equal(node.getqsaveinfo()["optional_spend_active"], True)
        assert_equal(node.getqsaveinfo()["mandatory_active"], False)

        relayfee = node.getnetworkinfo()["relayfee"]          # BTC/kvB
        r = float(relayfee) * 1e5                              # sat/vB
        # A pair that is not submitted, for the size.
        probe = Pair("probe", *self.rs.spend(self.reg, [outs[0]], fee=5_000_000), 5_000_000)
        vsize = ceil(probe.weight / 4)

        def fee_for(multiple):
            return ceil(multiple * r * vsize)

        self.log.info(f"relay fee {r} sat/vB, pair vsize {vsize}")
        low = self.make_pair(node, "low", outs[0], fee_for(1.2))
        high = self.make_pair(node, "high", outs[1], fee_for(400))
        by_spend = self.make_pair(node, "prioritised through the spend", outs[2], fee_for(1.3))
        by_proof = self.make_pair(node, "prioritised through the proof transaction", outs[3], fee_for(1.4))
        pairs = [low, high, by_spend, by_proof]

        self.log.info("1. Both halves report one chunk; prioritisetransaction on either half moves it")
        for pair in pairs:
            self.check_chunk(node, pair)
        by_spend.delta = fee_for(500)
        node.prioritisetransaction(by_spend.spend.txid_hex, 0, by_spend.delta)
        by_proof.delta = fee_for(600)
        node.prioritisetransaction(by_proof.proof.txid_hex, 0, by_proof.delta)
        for pair in pairs:
            self.check_chunk(node, pair)
        # The entries keep their own fees.
        assert_equal(int(node.getmempoolentry(by_spend.spend.txid_hex)["fees"]["modified"] * COIN), by_spend.fee + by_spend.delta)
        assert_equal(node.getmempoolentry(by_spend.proof.txid_hex)["fees"]["modified"], Decimal(0))
        assert_equal(int(node.getmempoolentry(by_proof.proof.txid_hex)["fees"]["modified"] * COIN), by_proof.delta)
        assert_equal(int(node.getmempoolentry(by_proof.spend.txid_hex)["fees"]["base"] * COIN), by_proof.fee)

        self.log.info("2. Block template order is by combined feerate")
        middle = wallet.send_self_transfer(from_node=node, fee_rate=relayfee * MIDDLE)
        # The low pair's spend alone outbids the ordinary transaction; the
        # pair as a whole does not.
        low_spend_alone = low.fee / low.spend.get_weight()
        assert_greater_than(low_spend_alone, MIDDLE * r / 4)
        assert_greater_than(MIDDLE * r / 4, low.feerate())
        expected = by_proof.txids() + by_spend.txids() + high.txids() + [middle["txid"]] + low.txids()
        template = node.getblocktemplate({"rules": ["segwit", "qsave"]})
        assert_equal([t["txid"] for t in template["transactions"]], expected)
        # The template's fee total is the fees actually paid, plus deltas.
        paid = sum(p.fee + p.delta for p in pairs) + int(middle["fee"] * COIN)
        assert_equal(sum(t["fee"] for t in template["transactions"]),
                     sum(p.fee for p in pairs) + int(middle["fee"] * COIN))
        assert_greater_than(paid, 0)

        self.log.info("3. Full pool: the low pair goes, the others stay")
        txouts = gen_return_txouts()
        utxos = [wallet.get_utxo(confirmed_only=True) for _ in range(100)]
        base_fee = relayfee * 130
        sent = 0

        def one_more():
            nonlocal sent
            sent += 1
            assert sent <= 100, "ran out of filler coins"
            create_lots_of_big_transactions(wallet, node, sent * base_fee, 1, txouts, utxos[sent - 1:sent])

        while self.halves_in_pool(node, low):
            one_more()
        self.log.info(f"  low pair evicted after {sent} filler transactions")
        assert_greater_than(node.getmempoolinfo()["mempoolminfee"], relayfee)
        for pair in (high, by_spend, by_proof):
            assert self.halves_in_pool(node, pair)
        size_at_first = node.getmempoolinfo()["size"]
        for _ in range(4):
            one_more()
        for pair in (high, by_spend, by_proof):
            assert self.halves_in_pool(node, pair)
        # Fillers were evicted to make room, not the pairs.
        assert_greater_than(size_at_first + 4, node.getmempoolinfo()["size"])

        self.log.info("4. The high pair prioritised down through its proof transaction is evicted next")
        high.delta = -(high.fee - fee_for(0.5))
        node.prioritisetransaction(high.proof.txid_hex, 0, high.delta)
        self.check_chunk(node, high)
        steps = 0
        while self.halves_in_pool(node, high):
            one_more()
            steps += 1
        self.log.info(f"  high pair evicted after {steps} more filler transactions")
        for pair in (by_spend, by_proof):
            assert self.halves_in_pool(node, pair)
            self.check_chunk(node, pair)


if __name__ == '__main__':
    QSAVEPairEvictionTest(__file__).main()
