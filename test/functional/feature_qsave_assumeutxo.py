#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE and AssumeUTXO.

The snapshot format does not carry QSAVE chain state, so a node with a QSAVE
profile loaded refuses snapshots, in two places:

- loadtxoutset is refused while a profile is loaded;
- a node refuses to start with a profile over a snapshot chainstate that has
  not finished background validation.

A node started with -qsave=off loads the same snapshot, and once background
validation has completed it starts with the profile.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

START_HEIGHT = 199
SNAPSHOT_BASE_HEIGHT = 299
REFUSAL = "QSAVE: snapshots are refused while a QSAVE profile is loaded"


class QSAVEAssumeutxoTest(BitcoinTestFramework):
    def set_test_params(self):
        """Use the pregenerated, deterministic chain up to height 199."""
        self.num_nodes = 3
        self.rpc_timeout = 120
        # node0 makes the snapshot; node1 has a profile; node2 has QSAVE off.
        self.extra_args = [[], [], ["-qsave=off"]]

    def setup_network(self):
        self.add_nodes(3, self.extra_args)
        self.start_nodes()

    def run_test(self):
        n0, n1, n2 = self.nodes
        wallet = MiniWallet(n0)
        for n in self.nodes:
            n.setmocktime(n.getblockheader(n.getbestblockhash())['time'])

        # The same hundred blocks feature_assumeutxo.py mines: the snapshot
        # hash compiled into the regtest parameters is for this chain.
        assert_equal(n0.getblockcount(), START_HEIGHT)
        for i in range(100):
            if i % 3 == 0:
                wallet.send_self_transfer(from_node=n0)
            self.generate(n0, nblocks=1, sync_fun=self.no_op)
        assert_equal(n0.getblockcount(), SNAPSHOT_BASE_HEIGHT)
        assert_equal(n0.getqsaveinfo()["enabled"], True)
        dump = n0.dumptxoutset('utxos.dat', "latest")

        for i in range(1, SNAPSHOT_BASE_HEIGHT + 1):
            block = n0.getblock(n0.getblockhash(i), 0)
            n1.submitheader(block)
            n2.submitheader(block)

        self.log.info("A node with a QSAVE profile refuses the snapshot")
        assert_equal(n1.getqsaveinfo()["enabled"], True)
        assert_raises_rpc_error(-1, REFUSAL, n1.loadtxoutset, dump['path'])
        assert_equal(len(n1.getchainstates()["chainstates"]), 1)
        assert_equal(n1.getblockcount(), START_HEIGHT)

        self.log.info("A node with QSAVE off loads the same snapshot")
        assert_equal(n2.getqsaveinfo()["enabled"], False)
        loaded = n2.loadtxoutset(dump['path'])
        assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(len(n2.getchainstates()["chainstates"]), 2)

        self.log.info("That node refuses to start with a profile until validation completes")
        self.stop_node(2)
        n2.assert_start_raises_init_error(
            extra_args=["-qsave=auto"],
            expected_msg="has not finished background validation",
            match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("After background validation the node starts with the profile")
        self.start_node(2, extra_args=["-qsave=off"])
        self.connect_nodes(0, 2)
        self.wait_until(lambda: len(n2.getchainstates()["chainstates"]) == 1)
        assert_equal(n2.getblockcount(), SNAPSHOT_BASE_HEIGHT)
        self.restart_node(2, extra_args=["-qsave=auto"])
        assert_equal(n2.getqsaveinfo()["enabled"], True)
        assert_equal(n2.getblockcount(), SNAPSHOT_BASE_HEIGHT)
        # The refusal applies again now that a profile is loaded.
        assert_raises_rpc_error(-1, REFUSAL, n2.loadtxoutset, dump['path'])


if __name__ == '__main__':
    QSAVEAssumeutxoTest(__file__).main()
