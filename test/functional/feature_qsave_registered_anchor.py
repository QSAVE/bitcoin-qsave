#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE registered route: the registry at startup and the anchor index on a real node.

node0: startup refusals; clean restart; crash in the middle of a flush and the
       replay that follows; -reindex-chainstate; -reindex; back-fill when the
       registry is added, changed and removed.
node1: a pruned node keeps the table, and refuses to start when the table would
       have to be rebuilt from blocks it no longer has.
node2: reorganisations across the height at which advance registration ends
       and across the enforcement height.

Every node runs the regtest default profile (the paired proof transaction is
its carrier). That profile takes a registry of SLH-DSA-SHA2-128s entries only.
"""
import os
import subprocess
import tempfile

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet
from test_framework.qsave_registered import (
    SLH_DSA_SHA2_128F,
    filler_record,
    make_registry,
    record_output,
    registry_hash_hex,
    write_registry,
)

CUTOFF = 110
ENFORCEMENT = 116


class QSAVERegisteredAnchorTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.rpc_timeout = 240

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        d = self.options.tmpdir
        self.art = make_registry(CUTOFF)
        self.reg_args = write_registry(os.path.join(d, "registry-110.bin"), self.art)
        self.reg108_args = write_registry(os.path.join(d, "registry-108.bin"), make_registry(108))
        # Another registry whose advance registration ends at the same height (another hash): its verification cost differs.
        self.regc_args = write_registry(os.path.join(d, "registry-110c.bin"), make_registry(CUTOFF, verify_cost=10_000_001))
        # A registry of SLH-DSA-SHA2-128f entries: the regtest default refuses it.
        self.regf_args = write_registry(os.path.join(d, "registry-110f.bin"), make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128F))
        self.prune_args = ["-fastprune", "-prune=1"]
        self.enf_args = [f"-qsavemandatoryheight={ENFORCEMENT}"]
        self.start_node(0, self.reg_args)
        self.start_node(1, self.reg_args + self.prune_args)
        self.start_node(2, self.reg_args + self.enf_args)

    # ---- helpers ----
    def mine(self, node, wallet, records_per_tx=()):
        """Mine one block holding one transaction per entry of records_per_tx; each
        transaction spends a fresh mature coinbase and carries its record at output 1."""
        txs = []
        for record in records_per_tx:
            tx = wallet.create_self_transfer()["tx"]
            tx.vout.append(record_output(record))
            txs.append(tx.serialize().hex())
        return self.generateblock(node, output=wallet.get_address(), transactions=txs, sync_fun=self.no_op)["hash"]

    def anchor(self, node, record):
        r = node.getqsaveanchor(record.hex())
        assert_equal(r["structure_valid"], True)
        return (r["height"], r["tx_position"], r["output_index"]) if r["anchored"] else None

    def check(self, node, expected, *, on_disk=None):
        """expected: {record: (height, tx_position, output_index) or None}"""
        for record, want in expected.items():
            assert_equal(self.anchor(node, record), want)
            if on_disk is not None:
                assert_equal(node.getqsaveanchor(record.hex())["anchored_on_disk"], on_disk and want is not None)

    def restart(self, i, args):
        self.restart_node(i, extra_args=args)
        return self.nodes[i]

    # ---- node0 ----
    def test_startup_refusals(self):
        self.log.info("Startup: every wrong registry option refuses to start")
        node = self.nodes[0]
        self.stop_node(0)
        d = self.options.tmpdir
        good_file, good_hash = self.reg_args
        other_hash = "-qsaveregistryhash=" + registry_hash_hex(self.art + b"\x00")
        main_art = make_registry(CUTOFF, network_id=0)
        main_args = write_registry(os.path.join(d, "registry-main.bin"), main_art)
        damaged = bytearray(self.art)
        damaged[10] = 9
        damaged_args = write_registry(os.path.join(d, "registry-damaged.bin"), bytes(damaged))
        cases = [
            ([good_file, other_hash], "does not have the pinned hash"),
            ([good_file], r"-qsaveregistryhash \(the hash the artifact must have\) is missing"),
            ([good_hash], r"-qsaveregistry \(the artifact file\) is missing"),
            ([good_file, "-qsaveregistryhash=abcd"], "exactly 64 hexadecimal digits"),
            (["-qsaveregistry=" + os.path.join(d, "absent.bin"), good_hash], "the registry artifact file is missing"),
            (main_args, "the registry artifact is for another network"),
            (damaged_args, "registry-unknown-cutoff-rule"),
            ([damaged_args[0], good_hash], "does not have the pinned hash"),
            # Enforcement height too close to the height at which advance registration ends (gap 6 required).
            (self.reg_args + [f"-qsavemandatoryheight={CUTOFF + 5}"], "registry-enforcement-too-close-to-cutoff"),
            # The regtest default takes SLH-DSA-SHA2-128s entries only.
            (self.regf_args, "takes a registry of SLH-DSA-SHA2-128s entries only"),
        ]
        for args, msg in cases:
            node.assert_start_raises_init_error(extra_args=args, expected_msg="QSAVE registered-route registry: .*" + msg, match=ErrorMatch.PARTIAL_REGEX)
        self.log.info(f"  {len(cases)} regtest startups refused")

        self.log.info("Startup: mainnet, testnet4 and signet refuse the registry options")
        refused = 0
        for chain, net in (("main", 0), ("testnet4", 1), ("signet", 2)):
            own = write_registry(os.path.join(d, f"registry-{chain}.bin"), make_registry(CUTOFF, network_id=net))
            for args in (own, self.reg_args, [own[0]], [own[1]]):
                with tempfile.TemporaryDirectory(dir=d) as datadir:
                    argv = self.get_binaries().node_argv() + [f"-datadir={datadir}", f"-chain={chain}", "-connect=0", "-listen=0", "-server=0", "-printtoconsole=0"] + args
                    p = subprocess.run(argv, capture_output=True, text=True, timeout=120)
                assert_equal(p.returncode, 1)
                assert f"QSAVE registered-route registry: no registered-route registry is pinned for the {chain} chain" in p.stderr, p.stderr
                assert "refused on this chain" in p.stderr, p.stderr
                refused += 1
        self.log.info(f"  {refused} production-chain and public-test-chain startups refused")
        self.start_node(0, self.reg_args)

    def test_node0(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        a, b, c, d = (filler_record(0x41, 1), filler_record(0x43, 2), filler_record(0x41, 3), filler_record(0x43, 4))
        info = node.getqsaveanchor()
        assert_equal(info["registry_in_force"], True)
        assert_equal(info["registry_hash"], registry_hash_hex(self.art))
        assert_equal(info["cutoff_height"], CUTOFF)
        assert_equal(info["marker_registry_hash"], registry_hash_hex(self.art))
        assert_equal(info["marker_from_height"], 0)

        self.log.info("Clean restart: a record survives a shutdown and a start")
        self.mine(node, wallet, [a])  # 106
        self.check(node, {a: (106, 1, 1), b: None})
        node = self.restart(0, self.reg_args)
        self.check(node, {a: (106, 1, 1)}, on_disk=True)
        assert_equal(node.getqsaveanchor()["records_on_disk"], 1)

        self.log.info("Crash in the middle of a flush, then the replay")
        # Every database batch after the first written one ends the process.
        crash_args = self.reg_args + ["-dbbatchsize=1", "-dbcrashratio=1"]
        node = self.restart(0, crash_args)
        self.mine(node, wallet, [])   # 107
        self.mine(node, wallet, [b])  # 108
        tip108 = node.getbestblockhash()
        self.check(node, {a: (106, 1, 1), b: (108, 1, 1)})
        assert_equal(node.getqsaveanchor(b.hex())["anchored_on_disk"], False)
        try:
            node.gettxoutsetinfo()  # forces a flush; the node dies in it
            raise AssertionError("the node survived a flush with -dbcrashratio=1")
        except AssertionError:
            raise
        except Exception:
            pass
        node.wait_until_stopped()
        with node.assert_debug_log(["Replaying blocks", "Rolling forward"]):
            self.start_node(0, self.reg_args)
        assert_equal(node.getbestblockhash(), tip108)
        self.check(node, {a: (106, 1, 1), b: (108, 1, 1)}, on_disk=True)
        utxo_after_replay = node.gettxoutsetinfo()["hash_serialized_3"]

        self.log.info("Crash in the middle of a flush that holds a disconnected block")
        node = self.restart(0, crash_args)
        try:
            node.invalidateblock(tip108)
            assert_equal(self.anchor(node, b), None)
            node.gettxoutsetinfo()
            raise AssertionError("the node survived a flush with -dbcrashratio=1")
        except AssertionError:
            raise
        except Exception:
            pass
        node.wait_until_stopped()
        self.start_node(0, self.reg_args)
        # The block's invalid mark may or may not have reached disk before the
        # crash; the index must match whichever tip the node came back to.
        height = node.getblockcount()
        self.log.info(f"  after the crash the node is at height {height}")
        assert height in (107, 108)
        self.check(node, {a: (106, 1, 1), b: (108, 1, 1) if height == 108 else None})
        node.invalidateblock(tip108)
        self.check(node, {a: (106, 1, 1), b: None})
        node = self.restart(0, self.reg_args)
        self.check(node, {a: (106, 1, 1), b: None}, on_disk=True)
        node.reconsiderblock(tip108)
        assert_equal(node.getbestblockhash(), tip108)
        self.check(node, {a: (106, 1, 1), b: (108, 1, 1)})
        assert_equal(node.gettxoutsetinfo()["hash_serialized_3"], utxo_after_replay)

        self.mine(node, wallet, [])      # 109
        self.mine(node, wallet, [c, a])  # 110 = the height at which advance registration ends (inclusive); a is a duplicate
        self.mine(node, wallet, [d])     # 111: after advance registration ends
        self.mine(node, wallet, [])      # 112
        want = {a: (106, 1, 1), b: (108, 1, 1), c: (110, 1, 1), d: None}
        self.check(node, want)
        tip = node.getbestblockhash()

        for flag in ("-reindex-chainstate", "-reindex"):
            self.log.info(f"{flag} rebuilds the table")
            node = self.restart(0, self.reg_args + [flag])
            self.wait_until(lambda: self.nodes[0].getbestblockhash() == tip)
            self.check(node, want)
            node = self.restart(0, self.reg_args)
            self.check(node, want, on_disk=True)
            info = node.getqsaveanchor()
            assert_equal(info["records_on_disk"], 3)
            assert_equal(info["marker_registry_hash"], registry_hash_hex(self.art))

        self.log.info("Back-fill: registry removed, added, changed")
        # With a table on disk and no registry the node refuses to start, and changes nothing.
        self.stop_node(0)
        node.assert_start_raises_init_error(
            extra_args=[],
            expected_msg="QSAVE registered route: this chainstate holds a registered-route anchor table built for registry "
                         + registry_hash_hex(self.art) + ", and no registry is in force.*-qsavedropanchortable",
            match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(0, self.reg_args)
        self.check(node, want, on_disk=True)
        # Asked to, it erases the table and runs without a registry.
        node = self.restart(0, ["-qsavedropanchortable"])
        info = node.getqsaveanchor()
        assert_equal(info["registry_in_force"], False)
        assert_equal(info["records_on_disk"], 0)
        assert "marker_registry_hash" not in info
        assert_equal(node.getqsaveanchor(a.hex())["anchored"], False)
        self.mine(node, wallet, [filler_record(0x41, 9)])  # 113, connected with no registry
        with node.assert_debug_log(["anchor table rebuilt for registry " + registry_hash_hex(self.art)]):
            node = self.restart(0, self.reg_args)
        self.check(node, want, on_disk=True)
        assert_equal(node.getqsaveanchor()["records_on_disk"], 3)
        node = self.restart(0, self.reg108_args)
        self.check(node, {a: (106, 1, 1), b: (108, 1, 1), c: None, d: None}, on_disk=True)
        assert_equal(node.getqsaveanchor()["records_on_disk"], 2)
        node = self.restart(0, self.reg_args)
        self.check(node, want, on_disk=True)
        self.records = (a, b, c, d)
        self.want = want

    # ---- node1: pruned ----
    def test_pruned(self):
        self.log.info("Pruned node: the table outlives the blocks")
        node0, node = self.nodes[0], self.nodes[1]
        a, b, c, d = self.records
        self.connect_nodes(0, 1)
        self.generate(node0, 600, sync_fun=lambda: self.sync_blocks([node0, node]))
        self.check(node, self.want)
        self.disconnect_nodes(0, 1)
        pruned_to = node.pruneblockchain(400)
        self.log.info(f"  pruned to height {pruned_to}")
        assert pruned_to >= CUTOFF
        for h in (106, 108, 110):
            assert_raises_rpc_error(-1, "Block not available (pruned data)", node.getblock, node.getblockhash(h))
        self.check(node, self.want)
        node = self.restart(1, self.reg_args + self.prune_args)
        self.check(node, self.want, on_disk=True)
        assert_equal(node.getqsaveanchor()["records_on_disk"], 3)

        self.log.info("Pruned node: a rebuild that needs pruned blocks refuses to start")
        self.stop_node(1)
        for args in (self.reg108_args, self.regc_args):
            node.assert_start_raises_init_error(
                extra_args=args + self.prune_args,
                expected_msg="QSAVE registered route: the registered-route anchor table has to be rebuilt for registry .* but block 1 is not on disk .*Restart with -reindex",
                match=ErrorMatch.PARTIAL_REGEX)
        # The refusals changed nothing: the node still starts with its own registry.
        self.start_node(1, self.reg_args + self.prune_args)
        self.check(node, self.want, on_disk=True)
        # A start with no registry is refused and the table survives it.
        self.stop_node(1)
        node.assert_start_raises_init_error(extra_args=self.prune_args, expected_msg="QSAVE registered route: this chainstate holds a registered-route anchor table",
                                            match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1, self.reg_args + self.prune_args)
        self.check(node, self.want, on_disk=True)
        # Erased on request, it cannot then be rebuilt on this pruned node.
        node = self.restart(1, self.prune_args + ["-qsavedropanchortable"])
        assert_equal(node.getqsaveanchor()["records_on_disk"], 0)
        self.stop_node(1)
        node.assert_start_raises_init_error(
            extra_args=self.reg_args + self.prune_args,
            expected_msg="QSAVE registered route: the registered-route anchor table has to be rebuilt .* is not on disk",
            match=ErrorMatch.PARTIAL_REGEX)

    # ---- node2: reorganisations ----
    def test_reorg(self):
        self.log.info("Reorganisation across the height at which advance registration ends and across the enforcement height")
        node = self.nodes[2]
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["mandatory_height"], ENFORCEMENT)
        a, b, c, d = (filler_record(0x41, 11), filler_record(0x43, 12), filler_record(0x41, 13), filler_record(0x43, 14))
        self.mine(node, wallet, [])   # 106
        h107 = self.mine(node, wallet, [a])  # 107
        self.mine(node, wallet, [])   # 108
        h109 = self.mine(node, wallet, [b])  # 109
        self.mine(node, wallet, [c])  # 110 = the height at which advance registration ends
        self.mine(node, wallet, [d])  # 111
        for _ in range(112, ENFORCEMENT + 3):
            self.mine(node, wallet, [])  # to 118, past enforcement
        old_tip = node.getbestblockhash()
        assert_equal(node.getblockcount(), ENFORCEMENT + 2)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)
        old = {a: (107, 1, 1), b: (109, 1, 1), c: (110, 1, 1), d: None}
        self.check(node, old)

        # Leave the old chain from below the height at which advance registration ends.
        node.invalidateblock(h109)
        assert_equal(node.getblockcount(), 108)
        self.check(node, {a: (107, 1, 1), b: None, c: None, d: None})
        # Another chain: b and c move to the block at which advance registration ends, a is mined again after it, with d.
        self.mine(node, wallet, [])      # 109'
        self.mine(node, wallet, [c, b])  # 110'
        self.mine(node, wallet, [a, d])  # 111'
        for _ in range(112, ENFORCEMENT + 2):
            self.mine(node, wallet, [])  # to 117', past enforcement, one short of the old chain
        assert_equal(node.getblockcount(), ENFORCEMENT + 1)
        new = {a: (107, 1, 1), b: (110, 2, 1), c: (110, 1, 1), d: None}
        self.check(node, new)
        node = self.restart(2, self.reg_args + self.enf_args)
        self.check(node, new, on_disk=True)

        # Back to the old chain (it has more work): across enforcement and the end of advance registration, both ways.
        node.reconsiderblock(h109)
        assert_equal(node.getbestblockhash(), old_tip)
        self.check(node, old)
        node = self.restart(2, self.reg_args + self.enf_args)
        self.check(node, old, on_disk=True)

        # Deeper: below the first record.
        node.invalidateblock(h107)
        assert_equal(node.getblockcount(), 106)
        self.check(node, {a: None, b: None, c: None, d: None})
        assert_equal(node.getqsaveanchor()["pending_changes"] > 0, True)
        node = self.restart(2, self.reg_args + self.enf_args)
        self.check(node, {a: None, b: None, c: None, d: None}, on_disk=True)
        assert_equal(node.getqsaveanchor()["records_on_disk"], 0)
        node.reconsiderblock(h107)
        assert_equal(node.getbestblockhash(), old_tip)
        self.check(node, old)

    def run_test(self):
        self.test_startup_refusals()
        self.test_node0()
        self.test_pruned()
        self.test_reorg()


if __name__ == '__main__':
    QSAVERegisteredAnchorTest(__file__).main()
