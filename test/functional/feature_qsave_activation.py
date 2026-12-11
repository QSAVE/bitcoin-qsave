#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE activation mechanism, SIGNALLED mode.

doc/qsave/activation-design-note.md: the profile's two heights apply on a chain
if and only if the version-bits state of the block at the optional height is
ACTIVE on that chain. This test drives two regtest nodes with the same rules:

- node0 mines signalling blocks; node1 mines with -blockversion (no signal).
- Signalling locks in on node0's chain. At the optional height the carrier
  rules become consensus; at the mandatory height a factorless spend must
  redirect to protective recovery.
- The mempool is revalidated at each boundary.
- invalidateblock and reconsiderblock across each boundary move the stage back
  and forward.
- node1's longer chain never signalled. node0 reorganizes onto it and the rule
  is not in force there: each chain is judged by its own blocks. Invalidating
  the first block of that chain returns node0 to its own chain and the rule.
- Parameter sets that the startup check refuses.

Negative tests name the node's reject reason.

Both nodes run -qsaveprofile=regtest-recovery-v01 with the same
registered-route registry in force (that profile does not load without one).
No registered spend is made: the subject is the stage, shown by a malformed
carrier, an ordinary factorless spend and a protective redirection.
"""

import importlib.util
import os

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import CTxOut, tx_from_hex
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

PERIOD = 144          # regtest signalling period for the qsave deployment
OPTIONAL_HEIGHT = 432  # three periods: the earliest height the check allows
MANDATORY_HEIGHT = 450
REGISTRY_CUTOFF = 440
NO_SIGNAL_VERSION = 0x20000000
QSAVE_BIT = 27

COMMON_ARGS = [
    "-qsaveprofile=regtest-recovery-v01",
    "-qsaveactivation=signalled",
    f"-vbparams=qsave:0:9223372036854775807:{OPTIONAL_HEIGHT}",
    f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
    f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
    "-acceptnonstdtxn=1",
    "-datacarriersize=1000000",
]


def load_testtx():
    """contrib/qsave-devnet/qsave_testtx.py, the test-transaction library."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                        "..", "..", "contrib", "qsave-devnet", "qsave_testtx.py")
    spec = importlib.util.spec_from_file_location("qsave_testtx", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def spend_magic(info):
    import hashlib

    def wire(display_hex):
        return bytes.fromhex(display_hex)[::-1]
    tag = hashlib.sha256(b"QSAVE/v1/spend-magic").digest()
    return hashlib.sha256(tag + tag + wire(info["network_id"]) + wire(info["activation_id"]) +
                          wire(info["carrier_format_id"])).digest()[:16]


class QSAVEActivationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.rpc_timeout = 240

    def setup_network(self):
        # The same registry file and hash on both nodes.
        self.registry = RegisteredSpender.registry_args(self.options.tmpdir, REGISTRY_CUTOFF)
        self.extra_args = [COMMON_ARGS + self.registry,
                           COMMON_ARGS + self.registry + [f"-blockversion={NO_SIGNAL_VERSION}"]]
        super().setup_network()

    # ---- helpers ----

    def empty_block(self, node):
        """Mine a block with no transactions other than the coinbase."""
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["mediantime"] + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=ntime)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        return block.hash_hex

    def block_with(self, node, tx_hex):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["mediantime"] + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=ntime, txlist=[tx_from_hex(tx_hex)])
        add_witness_commitment(block)
        block.solve()
        return block

    def malformed_carrier_tx(self, node, utxo):
        """A spend with an output in the reserved carrier namespace that is not a chunk."""
        magic = spend_magic(node.getqsaveinfo())
        tx = self.wallet.create_self_transfer(utxo_to_spend=utxo)["tx"]
        tx.vout.append(CTxOut(0, CScript([OP_RETURN, bytes([len(magic)]) + magic + bytes.fromhex("deadbeef")])))
        return tx.serialize().hex()

    def redirect_tx(self, node, utxo):
        """A protective redirection of a MiniWallet coin, from the test-transaction library."""
        leaf = list(self.wallet._taproot_info.leaves.values())[0]
        source = {
            "txid": utxo["txid"], "vout": utxo["vout"],
            "amount": int(round(utxo["value"] * 100_000_000)),
            "spk": bytes(self.wallet._scriptPubKey), "coinbase": utxo["coinbase"],
            "base_type": self.tt.BASE_TYPE_P2TR, "path_kind": self.tt.PATH_EXTRACTED,
            "executed_path": bytes(leaf.script),
        }

        def sign(tx):
            tx.wit.vtxinwit[0].scriptWitness.stack = [
                leaf.script,
                bytes([leaf.version | self.wallet._taproot_info.negflag]) + self.wallet._taproot_info.internal_pubkey,
            ]

        info = node.getqsaveinfo()
        self.tt.require_mandatory_active(info)
        tx, _, _ = self.tt.build_redirect(info, source, fee=2000, sign=sign)
        return tx.serialize().hex()

    def assert_stage(self, node, *, status, optional, mandatory):
        info = node.getqsaveinfo()
        assert_equal(info["activation"]["mode"], "signalled")
        assert_equal(info["activation"]["status"], status)
        assert_equal(info["optional_spend_active"], optional)
        assert_equal(info["mandatory_active"], mandatory)

    def assert_rejected(self, node, tx_hex, reason):
        res = node.testmempoolaccept([tx_hex])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)

    def assert_allowed(self, node, tx_hex):
        res = node.testmempoolaccept([tx_hex])[0]
        assert_equal(res.get("reject-reason"), None)
        assert_equal(res["allowed"], True)

    # ---- the test ----

    def run_test(self):
        node0, node1 = self.nodes
        self.tt = load_testtx()
        self.wallet = MiniWallet(node0)

        self.log.info("Refused parameter sets (negative tests on a stopped node)")
        self.stop_node(1)
        base = self.registry + ["-qsaveprofile=regtest-recovery-v01", "-qsaveactivation=signalled"]
        never = 9223372036854775807
        for args, msg in [
            (base + ["-qsaveoptionalheight=432", "-qsavemandatoryheight=450"],
             "needs a real signalling start"),
            (base + [f"-vbparams=qsave:0:{never}:433", "-qsaveoptionalheight=433", "-qsavemandatoryheight=450"],
             "is not a multiple of the signalling period"),
            (base + [f"-vbparams=qsave:0:{never}:288", "-qsaveoptionalheight=288", "-qsavemandatoryheight=450"],
             "is below three signalling periods"),
            (base + [f"-vbparams=qsave:0:{never}:288", "-qsaveoptionalheight=432", "-qsavemandatoryheight=450"],
             "must equal the optional height"),
            (base + [f"-vbparams=qsave:0:1000:432", "-qsaveoptionalheight=432", "-qsavemandatoryheight=450"],
             "takes no clock timeout"),
            (["-qsaveactivation=bogus"], "Invalid -qsaveactivation value 'bogus'"),
        ]:
            node1.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)
        self.start_node(1)
        self.connect_nodes(0, 1)

        self.log.info("Common history: one period, no decision yet")
        self.generate(self.wallet, PERIOD - 1)
        assert_equal(node0.getblockcount(), PERIOD - 1)
        self.assert_stage(node0, status="undecided", optional=False, mandatory=False)
        self.assert_stage(node1, status="undecided", optional=False, mandatory=False)
        fork_point = node0.getbestblockhash()
        self.disconnect_nodes(0, 1)

        self.log.info("node0 signals through the second period: locked in")
        self.generate(self.wallet, PERIOD, sync_fun=self.no_op)
        assert_equal(node0.getblockcount(), 2 * PERIOD - 1)
        assert node0.getblockheader(node0.getbestblockhash())["version"] & (1 << QSAVE_BIT)
        dep = node0.getdeploymentinfo()["deployments"]["qsave"]["bip9"]
        assert_equal(dep["status"], "started")
        assert_equal(dep["status_next"], "locked_in")
        # Locked in is not active: nothing is enforced and nothing is decided.
        self.assert_stage(node0, status="undecided", optional=False, mandatory=False)

        self.log.info("Optional boundary: mempool revalidation")
        self.generate(self.wallet, OPTIONAL_HEIGHT - 2 - node0.getblockcount(), sync_fun=self.no_op)
        assert_equal(node0.getblockcount(), OPTIONAL_HEIGHT - 2)
        utxo_m = self.wallet.get_utxo()
        malformed = self.malformed_carrier_tx(node0, utxo_m)
        self.assert_allowed(node0, malformed)
        malformed_txid = node0.sendrawtransaction(malformed)
        assert malformed_txid in node0.getrawmempool()
        last_before_optional = self.empty_block(node0)
        assert_equal(node0.getblockcount(), OPTIONAL_HEIGHT - 1)
        # The next block is the optional height and signalling is ACTIVE for it.
        self.assert_stage(node0, status="activated", optional=True, mandatory=False)
        assert malformed_txid not in node0.getrawmempool()
        self.assert_rejected(node0, malformed, "malformed-qsave-carrier")
        bad_block = self.block_with(node0, malformed)
        assert_equal(node0.submitblock(bad_block.serialize().hex()), "malformed-qsave-carrier")
        assert_equal(node0.getblockcount(), OPTIONAL_HEIGHT - 1)

        self.log.info("invalidateblock and reconsiderblock across the optional boundary")
        node0.invalidateblock(last_before_optional)
        assert_equal(node0.getblockcount(), OPTIONAL_HEIGHT - 2)
        self.assert_stage(node0, status="undecided", optional=False, mandatory=False)
        self.assert_allowed(node0, malformed)
        node0.reconsiderblock(last_before_optional)
        assert_equal(node0.getbestblockhash(), last_before_optional)
        self.assert_stage(node0, status="activated", optional=True, mandatory=False)
        self.assert_rejected(node0, malformed, "malformed-qsave-carrier")

        self.log.info("Mandatory boundary: mempool revalidation")
        self.generate(node0, MANDATORY_HEIGHT - 2 - node0.getblockcount(), sync_fun=self.no_op)
        assert_equal(node0.getblockcount(), MANDATORY_HEIGHT - 2)
        self.wallet.rescan_utxos()
        utxo_a = self.wallet.get_utxo()
        utxo_b = self.wallet.get_utxo()
        ordinary_a = self.wallet.create_self_transfer(utxo_to_spend=utxo_a)["hex"]
        ordinary_b = self.wallet.create_self_transfer(utxo_to_spend=utxo_b)["hex"]
        self.assert_allowed(node0, ordinary_a)
        ordinary_txid = node0.sendrawtransaction(ordinary_a)
        last_before_mandatory = self.empty_block(node0)
        assert_equal(node0.getblockcount(), MANDATORY_HEIGHT - 1)
        self.assert_stage(node0, status="activated", optional=True, mandatory=True)
        assert ordinary_txid not in node0.getrawmempool()
        self.assert_rejected(node0, ordinary_a, "qsave-recovery-record-missing")
        bad_block = self.block_with(node0, ordinary_a)
        assert_equal(node0.submitblock(bad_block.serialize().hex()), "qsave-recovery-record-missing")
        assert_equal(node0.getblockcount(), MANDATORY_HEIGHT - 1)

        self.log.info("The same coin redirected to protective recovery is accepted and mined")
        redirect = self.redirect_tx(node0, utxo_a)
        self.assert_allowed(node0, redirect)
        redirect_txid = node0.sendrawtransaction(redirect)
        self.generate(node0, 1, sync_fun=self.no_op)
        assert_equal(node0.getblockcount(), MANDATORY_HEIGHT)
        assert redirect_txid in node0.getblock(node0.getbestblockhash())["tx"]
        self.generate(node0, 10, sync_fun=self.no_op)
        own_tip = node0.getbestblockhash()
        own_height = node0.getblockcount()

        self.log.info("invalidateblock and reconsiderblock across the mandatory boundary")
        node0.invalidateblock(last_before_mandatory)
        assert_equal(node0.getblockcount(), MANDATORY_HEIGHT - 2)
        self.assert_stage(node0, status="activated", optional=True, mandatory=False)
        self.assert_allowed(node0, ordinary_b)
        node0.reconsiderblock(last_before_mandatory)
        assert_equal(node0.getbestblockhash(), own_tip)
        self.assert_stage(node0, status="activated", optional=True, mandatory=True)
        self.assert_rejected(node0, ordinary_b, "qsave-recovery-record-missing")

        self.log.info("node1 mines a longer chain that never signals: the rule is not in force on it")
        assert_equal(node1.getbestblockhash(), fork_point)
        self.generate(node1, MANDATORY_HEIGHT + 5 - node1.getblockcount(), sync_fun=self.no_op)
        assert_equal(node1.getblockheader(node1.getbestblockhash())["version"], NO_SIGNAL_VERSION)
        self.assert_stage(node1, status="failed", optional=False, mandatory=False)
        # Past the profile's mandatory height on this chain: an ordinary spend
        # and a malformed carrier are both valid and both get mined.
        self.assert_allowed(node1, ordinary_b)
        ordinary_b_txid = node1.sendrawtransaction(ordinary_b)
        malformed_txid_1 = node1.sendrawtransaction(malformed)
        self.generate(node1, 1, sync_fun=self.no_op)
        mined = node1.getblock(node1.getbestblockhash())["tx"]
        assert ordinary_b_txid in mined
        assert malformed_txid_1 in mined
        self.generate(node1, own_height + 10 - node1.getblockcount(), sync_fun=self.no_op)
        other_tip = node1.getbestblockhash()
        other_first = node1.getblockhash(PERIOD)

        self.log.info("node0 reorganizes onto the longer chain and judges it by its own blocks")
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(node0.getbestblockhash(), other_tip)
        self.assert_stage(node0, status="failed", optional=False, mandatory=False)
        utxo_c = self.wallet.get_utxo()
        ordinary_c = self.wallet.create_self_transfer(utxo_to_spend=utxo_c)["hex"]
        self.assert_allowed(node0, ordinary_c)

        self.log.info("Invalidating the other chain returns node0 to its own chain and the rule")
        self.disconnect_nodes(0, 1)
        node0.invalidateblock(other_first)
        assert_equal(node0.getbestblockhash(), own_tip)
        self.assert_stage(node0, status="activated", optional=True, mandatory=True)
        self.assert_rejected(node0, ordinary_c, "qsave-recovery-record-missing")
        node0.reconsiderblock(other_first)
        assert_equal(node0.getbestblockhash(), other_tip)
        self.assert_stage(node0, status="failed", optional=False, mandatory=False)
        self.assert_allowed(node0, ordinary_c)

        self.log.info("The stage survives a restart on either chain (nothing is stored)")
        self.restart_node(0)
        assert_equal(node0.getbestblockhash(), other_tip)
        self.assert_stage(node0, status="failed", optional=False, mandatory=False)
        node0.invalidateblock(other_first)
        self.restart_node(0)
        assert_equal(node0.getbestblockhash(), own_tip)
        self.assert_stage(node0, status="activated", optional=True, mandatory=True)


if __name__ == '__main__':
    QSAVEActivationTest(__file__).main()
