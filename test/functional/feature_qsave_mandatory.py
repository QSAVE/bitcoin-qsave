#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that MANDATORY QSAVE enforcement actually triggers on a live regtest node.

QSAVE is height-gated: an in-scope spend may omit the QSAVE second-factor bundle
while only `qsave_optional_spend_height` is reached, but once
`qsave_mandatory_height` is reached every in-scope input MUST carry a QSAVE
bundle or take the protective-recovery path. A transaction that does neither is
rejected with reason `qsave-recovery-record-missing` (the universal classifier).

On a default regtest chain the mandatory height is never reached
(mandatory_height defaults to the INT_MAX sentinel; see feature_qsave.py). This
test pins it low via the regtest-only override arg `-qsavemandatoryheight=<N>`.
The node runs the regtest default profile (the paired proof transaction is the
carrier) with a registered-route registry in force (advance registration ends
at height 99, six blocks below the mandatory height). The reject path under test (a transaction with NO
bundle) never invokes a verifier and does not depend on the carrier kind.

The test:
  (a) starts the node with mandatory pinned low and a registry in force,
  (b) mines past the mandatory height (coins go to a MiniWallet so no node
      wallet is required and the spend type is a deterministic in-scope P2PK),
  (c) confirms getqsaveinfo now reports mandatory_active:true,
  (d) builds a NORMAL in-scope spend with NO QSAVE bundle and asserts it is
      REJECTED at the mempool with reason `qsave-recovery-record-missing`, both via
      testmempoolaccept (reject-reason) and via sendrawtransaction (RPC error).

This proves mandatory enforcement triggers. The positive live accept path with
a valid second factor is covered by feature_qsave_accept.py (a registered coin
spent with its SLH-DSA factor).

Dependency note: this test relies on the regtest-only arg
`-qsavemandatoryheight=<N>`. If that arg is renamed, update QSAVE_MANDATORY_ARG
below.
"""

from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.wallet import (
    MiniWallet,
    MiniWalletMode,
)

# QSAVE: regtest-only override arg that pins the mandatory enforcement height.
# Parsed in src/chainparams.cpp ReadRegTestArgs (IsArgSet("-qsavemandatoryheight")).
QSAVE_MANDATORY_ARG = "-qsavemandatoryheight"
# QSAVE: pin mandatory low so we can mine past it on a clean chain.
QSAVE_MANDATORY_HEIGHT = 105
# QSAVE: the height at which advance registration ends; the mandatory height must be at least six above it.
QSAVE_REGISTRY_CUTOFF = 99


class QSAVEMandatoryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self):
        # QSAVE: pin mandatory enforcement low, on the regtest default profile
        # with a registry in force (the registered route is then a lane).
        self.add_nodes(1)
        self.start_node(0, RegisteredSpender.registry_args(self.options.tmpdir, QSAVE_REGISTRY_CUTOFF) + [
            f"{QSAVE_MANDATORY_ARG}={QSAVE_MANDATORY_HEIGHT}",
        ])

    def skip_test_if_missing_module(self):
        # MiniWallet is used (no node wallet needed), but it relies on the
        # descriptor-scan RPCs which are always available; nothing to skip.
        pass

    def run_test(self):
        node = self.nodes[0]

        # QSAVE: RAW_P2PK gives a deterministic pay-to-pubkey output, which is an
        # in-scope prevout type (not PROVABLY_UNSPENDABLE), so a spend of it is exactly an "in-scope spend" subject to
        # mandatory enforcement.
        wallet = MiniWallet(node, mode=MiniWalletMode.RAW_P2PK)

        # (b) Mine well past the mandatory height. Coinbase outputs go to the
        # MiniWallet; we need >100 confirmations for the spent coin to be mature
        # and tip height >= mandatory so that the next-block (tip+1) target the
        # mempool evaluates against is in the mandatory window.
        self.log.info("Mining past the pinned QSAVE mandatory height")
        wallet.generate(QSAVE_MANDATORY_HEIGHT + 20)
        assert_greater_than(node.getblockcount(), QSAVE_MANDATORY_HEIGHT)

        # QSAVE: (c) mandatory enforcement must now be active for tip+1.
        self.log.info("Checking getqsaveinfo reports mandatory_active")
        info = node.getqsaveinfo()
        assert_equal(info["enabled"], True)
        assert_equal(info["mandatory_active"], True)
        assert_equal(info["mandatory_height"], QSAVE_MANDATORY_HEIGHT)
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal(node.getqsaveanchor()["registry_in_force"], True)
        assert 8 in [p["proof_system_id"] for p in info["proof_systems"]]

        # (d) Build a NORMAL in-scope spend with NO QSAVE bundle. The tx is
        # otherwise fully valid (signed P2PK), so the ONLY reason it can be
        # rejected is the QSAVE mandatory gate.
        self.log.info("Building a normal in-scope spend with no QSAVE bundle")
        tx = wallet.create_self_transfer()
        rawtx = tx["hex"]

        # QSAVE: testmempoolaccept must surface the precise consensus reason
        # `qsave-recovery-record-missing` (ConsensusQSAVEChecks runs in ATMP and fills the
        # TxValidationState reason; see src/consensus/qsave/verify.cpp and
        # src/validation.cpp MemPoolAccept::ConsensusQSAVEChecks).
        self.log.info("Asserting mandatory enforcement rejects it (testmempoolaccept)")
        result = node.testmempoolaccept(rawtxs=[rawtx], maxfeerate=0)
        assert_equal(len(result), 1)
        assert_equal(result[0]["allowed"], False)
        assert_equal(result[0]["txid"], tx["txid"])
        assert_equal(result[0]["reject-reason"], "qsave-recovery-record-missing")
        assert not result[0]["reject-reason"].startswith("missing-qsave-bundle"), (
            f"unexpected reject-reason: {result[0]['reject-reason']!r}")

        # QSAVE: the same rejection must occur on a real submission, not only the
        # dry-run testmempoolaccept. sendrawtransaction raises an RPC error whose
        # message carries the reject reason (code -26, TX_CONSENSUS).
        self.log.info("Asserting mandatory enforcement rejects it (sendrawtransaction)")
        assert_raises_rpc_error(-26, "qsave-recovery-record-missing",
                                node.sendrawtransaction, rawtx, 0)

        # Sanity: the mempool stayed empty (nothing slipped through).
        assert_equal(node.getrawmempool(), [])

        # NOTE: the ACCEPT path (a spend with a valid second factor) is in
        # feature_qsave_accept.py and feature_qsave_registered_spend.py.

if __name__ == '__main__':
    QSAVEMandatoryTest(__file__).main()
