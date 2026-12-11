#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE paired proof transaction: pairs across a reorganisation and across
a restart.

The valid spends are registered coins spent on the SLH-DSA registered route
(test_framework/qsave_registered_spender.py). Both nodes run the regtest
default profile with the same registry (advance registration ends at height 111; the registration record is
mined at height 110): the paired proof transaction is its carrier.

Two connected upgraded nodes in the mandatory window, standard relay policy.

  1. invalidateblock on a block with two pairs: all four transactions are back
     in the mempool, each proof transaction depending on its spend;
     reconsiderblock takes them out again.
  2. Competing miners. The nodes are disconnected; node0 mines a block with a
     pair, node1 mines two empty blocks. Reconnected, node0 moves to node1's
     chain and the pair is back in node0's mempool. node0 mines it again and
     node1 accepts the block.
  3. Restart with a pair in the mempool: both transactions are loaded from
     mempool.dat (the log says 2 succeeded, 0 failed), and are then mined.
  4. Restart with pairs in blocks; restart with -reindex-chainstate; restart
     with -reindex. Same tip each time, the carrier outputs are not in the
     unspent set, and the registration record is still anchored.
"""

from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 111
RECORD_HEIGHT = 110
OPTIONAL_HEIGHT = 112
MANDATORY_HEIGHT = 130
FUND = 100_000_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)


class QSAVEPairReorgTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        args = [
            "-qsavecarrierkind=pair",
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
            f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
        ]
        self.extra_args = [args, args]

    def setup_nodes(self):
        # One registry file, the same arguments on both nodes.
        registry = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.extra_args = [args + registry for args in self.extra_args]
        super().setup_nodes()

    def submit_pair(self, node, outpoint, fee):
        spend, proof = self.rs.spend(self.reg, [outpoint], fee=fee, node=node)
        assert_equal(node.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        return spend, proof

    def assert_pairs_in_pool(self, node, pairs):
        pool = node.getrawmempool()
        assert_equal(sorted(pool), sorted(t.txid_hex for pair in pairs for t in pair))
        for spend, proof in pairs:
            assert_equal(node.getmempoolentry(proof.txid_hex)["depends"], [spend.txid_hex])

    def assert_carrier_outputs_spent(self, node, pairs):
        for spend, _ in pairs:
            assert node.gettxout(spend.txid_hex, 0) is not None
            assert_equal(node.gettxout(spend.txid_hex, len(spend.vout) - 1), None)

    def run_test(self):
        node, peer = self.nodes
        wallet = MiniWallet(node)
        self.rs = RegisteredSpender(self, node, fund=FUND, recipient=RECIPIENT)
        self.reg = self.rs.registration(0)
        self.generate(wallet, 105)
        outs = self.rs.fund(wallet, self.reg, 5)
        self.generate(wallet, RECORD_HEIGHT - 1 - node.getblockcount())
        self.rs.mine_records(wallet, [self.reg])
        assert_equal(node.getblockcount(), RECORD_HEIGHT)
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount())
        assert_equal(peer.getqsaveanchor(self.reg["record"])["anchored"], True)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")

        self.log.info("1. invalidateblock: both halves of each pair return to the mempool")
        pairs = [self.submit_pair(node, outs[0], 1_000_000), self.submit_pair(node, outs[1], 2_000_000)]
        self.sync_mempools()
        block = self.generate(node, 1)[0]
        assert_equal(len(node.getblock(block)["tx"]), 5)
        assert_equal(node.getmempoolinfo()["size"], 0)
        for n in self.nodes:
            n.invalidateblock(block)
            self.assert_pairs_in_pool(n, pairs)
        for n in self.nodes:
            n.reconsiderblock(block)
            assert_equal(n.getbestblockhash(), block)
            assert_equal(n.getmempoolinfo()["size"], 0)
            self.assert_carrier_outputs_spent(n, pairs)

        self.log.info("2. Competing miners: the losing block's pair returns and is mined again")
        self.disconnect_nodes(0, 1)
        pair_c = self.submit_pair(node, outs[2], 1_000_000)
        lost = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(len(node.getblock(lost)["tx"]), 3)
        winning = self.generate(peer, 2, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node.getbestblockhash(), winning[-1])
        self.assert_pairs_in_pool(node, [pair_c])
        assert_equal(node.gettxout(pair_c[0].txid_hex, 0, False), None)   # not confirmed
        again = self.generate(node, 1)[0]
        assert_equal(node.getblock(again)["tx"][1:], [pair_c[0].txid_hex, pair_c[1].txid_hex])
        assert_equal(peer.getbestblockhash(), again)
        self.assert_carrier_outputs_spent(peer, [pair_c])
        self.sync_mempools()
        assert_equal(node.getmempoolinfo()["size"], 0)

        self.log.info("3. Restart with a pair in the mempool")
        pair_d = self.submit_pair(node, outs[3], 1_000_000)
        self.sync_mempools()
        with node.assert_debug_log(["Imported mempool transactions from file: 2 succeeded, 0 failed"], timeout=60):
            self.restart_node(0)
        self.wait_until(lambda: node.getmempoolinfo()["loaded"])
        self.assert_pairs_in_pool(node, [pair_d])
        self.connect_nodes(0, 1)
        block_d = self.generate(node, 1)[0]
        assert_equal(node.getblock(block_d)["tx"][1:], [pair_d[0].txid_hex, pair_d[1].txid_hex])
        self.sync_mempools()

        self.log.info("4. Restart, -reindex-chainstate and -reindex with pairs in blocks")
        all_pairs = pairs + [pair_c, pair_d]
        tip = node.getbestblockhash()
        height = node.getblockcount()
        txouts = node.gettxoutsetinfo()["txouts"]
        for extra in ([], ["-reindex-chainstate"], ["-reindex"]):
            self.restart_node(0, extra_args=self.extra_args[0] + extra)
            self.wait_until(lambda: node.getblockcount() == height, timeout=120)
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(node.gettxoutsetinfo()["txouts"], txouts)
            self.assert_carrier_outputs_spent(node, all_pairs)
            assert_equal(node.getqsaveanchor(self.reg["record"])["anchored"], True)
        # The node still builds on that chain.
        self.connect_nodes(0, 1)
        pair_e = self.submit_pair(node, outs[4], 1_000_000)
        block_e = self.generate(node, 1)[0]
        assert_equal(node.getblock(block_e)["tx"][1:], [pair_e[0].txid_hex, pair_e[1].txid_hex])
        assert_equal(peer.getbestblockhash(), block_e)


if __name__ == '__main__':
    QSAVEPairReorgTest(__file__).main()
