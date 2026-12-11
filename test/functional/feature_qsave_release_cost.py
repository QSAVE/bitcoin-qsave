#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: a release by seed proof is charged its proof's cost row,
against the same per-block ceiling as spends.

PROVISIONAL: the BIP drafts do not yet fix the carrier; it may change. This test
uses the paired proof transaction. Release by seed proof (route 2) is admitted.

The verifier does the same work for a release by seed proof as for a spend
with one, so the release is charged the cost row of its proof's shape
(50,000,000 for a P2WPKH source; the Taproot row is covered by the unit case
release_by_seed_proof_is_charged_its_shape_row). The per-block ceiling is
400,000,000: eight such proofs, spends and releases together.

Two seed proofs are made, at the same time: one for a spend of address 0, one
for the release of the recovery output that came from address 1. Every other
proof in the blocks below is the spend's proof bytes on another transaction:
right in form and length, so it passes the structure check and is charged its
row, and wrong for that transaction, so the verifier refuses it cheaply. The
block cost is checked before any proof is verified, which is what tells the
cases apart:

  - 7 spends and 1 release (400,000,000, the ceiling): not refused for cost;
    refused for its proofs;
  - 6 spends and 2 releases (400,000,000): the same;
  - 7 spends and 2 releases (450,000,000): qsave-consensus-cost-exceeded.
    At the flat 2,000 units a release was charged before, this block cost
    350,004,000 and was not refused for cost;
  - 8 spends and 1 release (450,000,000): qsave-consensus-cost-exceeded;
  - the true spend and the true release in one block (100,000,000): accepted,
    and the pair of the release is accepted by the mempool.
"""
import concurrent.futures
import os
import time

from feature_qsave_release_factors import (
    DEST,
    FUND,
    MANDATORY_HEIGHT,
    QSAVEReleaseFactorsTest,
    tagged,
)
from test_framework.qsave_factor import (
    FAMILY,
    SEED_LANE,
    attach_factors,
    block_accepted,
    derive_family_key,
    factor_messages,
    factor_tool,
    load_testtx_tool,
    proof_tx_for,
    sign_first_factor,
    spend_skeleton,
    submit_block,
)
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

KIND = "p2wpkh"
ROW = 50_000_000          # profile.h SEED_LANE_PROOF_COST_P2WPKH
CEILING = 400_000_000     # profile.h SEED_LANE_MAX_BLOCK_COST
SPEND_FEE = 100_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
COST = "qsave-consensus-cost-exceeded"
PROOF_REASONS = ("qsave-proof-invalid", "qsave-release-proof-invalid")


class QSAVEReleaseCostTest(QSAVEReleaseFactorsTest):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 1200

    def run_test(self):
        node = self.nodes[0]
        tool = self.tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["max_consensus_verify_cost_per_block"], CEILING)

        st = factor_tool(self, "seed-info", family=FAMILY[KIND], network=3, account=0, change=0, index=0)
        key = derive_family_key(tool, KIND, 0)
        prevouts = [{"amount_sat": FUND, "scriptpubkey": st["script_pub_key"]}]
        spend_coins = []
        for _ in range(8):
            f = wallet.send_to(from_node=node, scriptPubKey=bytes.fromhex(st["script_pub_key"]), amount=FUND)
            spend_coins.append((f["txid"], f["sent_vout"]))
        source_coins = {}
        for i in (1, 2):
            spk = tool.p2wpkh_script(tool.derive_key(tool.seed_from_test_mnemonic(), i))
            f = wallet.send_to(from_node=node, scriptPubKey=spk, amount=FUND)
            source_coins[i] = (f["txid"], f["sent_vout"])
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)

        self.log.info("Two coins are redirected to recovery by a factorless spend")
        rec = {i: self.redirect(i, source_coins[i]) for i in (1, 2)}
        self.generate(node, 1, sync_fun=self.no_op)

        # The release pays for its proof transaction too; the fee stays under the recovery rule's cap.
        fee = min(tool.recovery_fee_cap(self.info, 277_000), 80_000)
        dest_value = rec[1]["value"] - fee
        release_tx, message = self.release_parts(rec[1], 2, dest_value)

        skels = [spend_skeleton(KIND, key, [c], FUND, SPEND_FEE, RECIPIENT) for c in spend_coins]
        ppih = factor_messages(node, skels[0], prevouts, SEED_LANE[KIND], [st["cx"]])["proof_public_inputs_hashes"][0]

        self.log.info(f"Proving one spend and one release at the same time; load {os.getloadavg()}")
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            spend_job = pool.submit(factor_tool, self, "seed-prove", family=FAMILY[KIND], network=3, account=0, change=0,
                                    index=0, amount=FUND, ppih=ppih)
            release_job = pool.submit(self.seed_artifact, 1, rec[1]["source_amount"], tagged("QSAVE/v1/seedproof-release", message))
            spend_proof = spend_job.result()
            release_artifact = release_job.result()
        wire = bytes.fromhex(spend_proof["wire"])
        self.log.info(f"  proved in {time.time() - t0:.0f} s wall; spend proof {spend_proof['proof_bytes']} bytes")

        def spend_pair(skel):
            tx, stack = attach_factors(node, skel, prevouts, SEED_LANE[KIND], [st["cx"]], [wire])
            sign_first_factor(tx, KIND, key, FUND)
            return [tx, proof_tx_for(node, tx, stack)]

        def release_pair(coin, artifact):
            tx, _ = self.release_parts(coin, 2, coin["value"] - fee)
            return list(self.with_artifact(tx, artifact))

        true_spend = spend_pair(skels[0])
        # The spend's proof on seven other spends, and as the artifact of two releases.
        fill_spends = [spend_pair(s) for s in skels[1:]]
        fill_artifact = bytes.fromhex(st["cx"]) + wire
        fill_releases = [release_pair(rec[1], fill_artifact), release_pair(rec[2], fill_artifact)]

        def flat(pairs):
            return [t for pair in pairs for t in pair]

        def refused(pairs, reasons, what):
            tip = node.getbestblockhash()
            t0 = time.time()
            res, block = submit_block(node, flat(pairs))
            self.log.info(f"  {what}: {res}, {time.time() - t0:.2f} s, block weight {block.get_weight()}")
            assert res in reasons, f"{what}: {res}"
            assert_equal(node.getbestblockhash(), tip)

        self.log.info("At the ceiling: the block is not refused for its cost")
        refused(fill_spends + fill_releases[:1], PROOF_REASONS, "7 spends and 1 release, 400,000,000")
        refused(fill_spends[:6] + fill_releases, PROOF_REASONS, "6 spends and 2 releases, 400,000,000")

        self.log.info("Releases and spends together over the ceiling: refused for cost")
        refused(fill_spends + fill_releases, (COST,), "7 spends and 2 releases, 450,000,000")
        refused([true_spend] + fill_spends + fill_releases[:1], (COST,), "8 spends and 1 release, 450,000,000")
        # The true release counts as the stand-ins do.
        true_release = list(self.with_artifact(release_tx, release_artifact))
        refused([true_spend] + fill_spends[:6] + [true_release] + fill_releases[1:], (COST,),
                "7 spends and 2 releases with the true spend and the true release, 450,000,000")

        self.log.info("Under the ceiling, with true proofs: the release pair in the mempool, then the block")
        res = node.testmempoolaccept([t.serialize().hex() for t in true_release])
        self.log.info(f"  mempool: {[(r.get('allowed'), r.get('reject-reason')) for r in res]}")
        assert_equal([r["allowed"] for r in res], [True, True])
        t0 = time.time()
        block_accepted(node, true_spend + true_release)
        self.log.info(f"  1 spend and 1 release, 100,000,000: accepted in {time.time() - t0:.1f} s")
        assert_equal(node.gettxout(rec[1]["txid"], 0), None)
        assert_equal(node.gettxout(true_release[0].txid_hex, 0)["scriptPubKey"]["hex"], DEST.hex())
        assert_equal(node.gettxout(spend_coins[0][0], spend_coins[0][1]), None)
        assert node.gettxout(rec[2]["txid"], 0) is not None


if __name__ == '__main__':
    QSAVEReleaseCostTest(__file__).main()
