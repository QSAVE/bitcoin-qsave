#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE registered route: a UTXO snapshot is refused where a registry is in force.

The snapshot format does not carry the anchor index, so a node started from one
would have no table for the blocks under the snapshot. node0 makes the regtest
snapshot (the same deterministic chain as feature_assumeutxo.py). node1 has a
registry in force and refuses it. node2 has none and loads the SAME file, which
shows the refusal is the registry's doing and not a defect of the file.
"""
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet
from test_framework.qsave_registered import make_registry, write_registry

START_HEIGHT = 199
SNAPSHOT_BASE_HEIGHT = 299


class QSAVERegisteredSnapshotTest(BitcoinTestFramework):
    def set_test_params(self):
        # The pregenerated, deterministic chain up to height 199.
        self.num_nodes = 3
        self.rpc_timeout = 120

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        self.reg_args = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), make_registry(150))
        self.start_node(0)
        self.start_node(1, self.reg_args)
        # A snapshot is refused whenever a QSAVE profile is loaded. Node 2
        # therefore runs with -qsave=off to be able to load one at all.
        self.start_node(2, ["-qsave=off"])

    def run_test(self):
        n0, n1, n2 = self.nodes
        wallet = MiniWallet(n0)
        for n in self.nodes:
            n.setmocktime(n.getblockheader(n.getbestblockhash())['time'])
        assert_equal(n1.getqsaveanchor()["registry_in_force"], True)
        assert_equal(n2.getqsaveanchor()["registry_in_force"], False)

        assert_equal(n0.getblockcount(), START_HEIGHT)
        for i in range(100):
            if i % 3 == 0:
                wallet.send_self_transfer(from_node=n0)
            self.generate(n0, nblocks=1, sync_fun=self.no_op)
        assert_equal(n0.getblockcount(), SNAPSHOT_BASE_HEIGHT)
        dump = n0.dumptxoutset('utxos.dat', "latest")
        for i in range(1, SNAPSHOT_BASE_HEIGHT + 1):
            block = n0.getblock(n0.getblockhash(i), 0)
            n1.submitheader(block)
            n2.submitheader(block)

        self.log.info("A node with a registry in force refuses the snapshot")
        # The refusal a caller sees is the profile-level one (rpc/blockchain.cpp);
        # the registry-level refusal in ActivateSnapshot lies beneath it and is
        # held by the unit test qsave_registered_anchor_tests/snapshot_refused.
        assert_raises_rpc_error(-1, "QSAVE: snapshots are refused while a QSAVE profile is loaded",
                                n1.loadtxoutset, dump['path'])
        assert_equal(len(n1.getchainstates()["chainstates"]), 1)
        assert_equal(n1.getblockcount(), START_HEIGHT)
        # Still refused after a restart, and the node is unharmed.
        self.restart_node(1, extra_args=self.reg_args)
        n1.setmocktime(n0.getblockheader(n0.getbestblockhash())['time'])
        assert_raises_rpc_error(-1, "QSAVE: snapshots are refused while a QSAVE profile is loaded", n1.loadtxoutset, dump['path'])
        assert_equal(n1.getblockcount(), START_HEIGHT)

        self.log.info("A node with no profile and no registry loads the same file")
        loaded = n2.loadtxoutset(dump['path'])
        assert_equal(loaded['base_height'], SNAPSHOT_BASE_HEIGHT)
        assert_equal(len(n2.getchainstates()["chainstates"]), 2)

        self.log.info("A node that loaded a snapshot and is then given a registry")
        self.stop_node(2)
        # Advance registration ends at height 250: blocks 200 to 250 lie under the snapshot and are not on disk.
        # The table cannot be built, and the node refuses to start.
        late = write_registry(os.path.join(self.options.tmpdir, "registry-250.bin"), make_registry(250))
        n2.assert_start_raises_init_error(
            extra_args=late,
            expected_msg="QSAVE registered route: the registered-route anchor table has to be rebuilt for registry .* from blocks 1 to 250, but block 200 is not on disk",
            match=ErrorMatch.PARTIAL_REGEX)
        # Advance registration ends at height 150: every block up to that
        # height is on disk (the cached chain reaches 199), so the table can be
        # built in full. A profile is loaded with the registry, and a node with
        # a profile refuses to run on a snapshot chainstate that background
        # validation has not finished.
        n2.assert_start_raises_init_error(
            extra_args=self.reg_args,
            expected_msg="QSAVE: this datadir holds an assumeutxo snapshot chainstate that has not finished background validation",
            match=ErrorMatch.PARTIAL_REGEX)


if __name__ == '__main__':
    QSAVERegisteredSnapshotTest(__file__).main()
