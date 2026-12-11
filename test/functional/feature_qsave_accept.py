#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE end-to-end accept path on regtest, on the registered route.

One node on the regtest default profile (the paired proof transaction is the
carrier) with a registry in force. Advance registration ends at height 112
(inclusive); mandatory height 120.

A P2WPKH coin of the public test seed is registered: its record is mined at
or below that height. In the mandatory window the coin is spent with an
SLH-DSA-SHA2-128s signature as its second factor (RegisteredSpender). The
spend and its proof transaction travel as a pair. The test asserts that the
node:
  - reports the spend and its proof transaction valid (verifyqsavebundle);
  - refuses, in the mempool, the same pair with one byte of the factor
    changed in the proof transaction's witness, with the registered route's
    reason;
  - admits the untouched pair to the mempool (testmempoolaccept and
    submitpackage);
  - mines both transactions into a block;
  - refuses, in the mempool and in a block, a spend whose bundle is of a seed
    lane (proof system 9) and whose proof is bytes that are no proof: the
    structure check passes, the seed-proof verifier answers, and the reason
    is qsave-proof-invalid. No proof is made.

Nothing here is specific to a carrier kind. The factor's own negatives are in
feature_qsave_registered_spend.py; the OP_RETURN carrier's readers are in
rpc_qsave_carrier_readers.py.
"""
import copy

from test_framework.qsave_factor import (
    SEED_LANE,
    attach_factors,
    block_rejected,
    derive_family_key,
    proof_tx_for,
    sign_first_factor,
    spend_skeleton,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet

CUTOFF = 112
QSAVE_MANDATORY_HEIGHT = 120
BAD = "qsave-registered-factor-invalid"
# verifyqsavebundle and the registered route. The RPC gives the structure
# check the same chain context as mempool acceptance (the registry and the
# anchor index), so it reports a valid registered bundle valid. (The False
# branches below are what an RPC that passed no context would answer: every
# registered bundle invalid.)
VERIFY_RPC_SEES_REGISTERED = True


class QSAVEAcceptTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self):
        self.add_nodes(1)
        self.start_node(0, RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF) + [
            "-qsaveoptionalheight=1",   # a present QSAVE bundle is verified from height 1
            f"-qsavemandatoryheight={QSAVE_MANDATORY_HEIGHT}",
        ])

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.generate(wallet, 105)  # coinbase maturity + spendable funds

        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert 8 in [p["proof_system_id"] for p in info["proof_systems"]]

        self.log.info("Registering a P2WPKH coin of the test seed and funding it")
        rs = RegisteredSpender(self, node)
        reg = rs.registration(0)
        coin, seed_coin = rs.fund(wallet, reg, 2)
        self.generate(wallet, 1)
        rs.mine_records(wallet, [reg])
        assert_greater_than(CUTOFF + 1, node.getblockcount())
        self.generate(wallet, QSAVE_MANDATORY_HEIGHT - 1 - node.getblockcount())
        info = node.getqsaveinfo()
        assert_equal(info["mandatory_height"], QSAVE_MANDATORY_HEIGHT)
        assert_equal(info["mandatory_active"], True)

        self.log.info("Building the spend with its SLH-DSA factor (the registered route)")
        tx, proof = rs.spend(reg, [coin])
        spend_hex, proof_hex = tx.serialize().hex(), proof.serialize().hex()
        stack = proof.wit.vtxinwit[0].scriptWitness.stack
        self.log.info(f"  spend weight {tx.get_weight()}; proof transaction weight {proof.get_weight()}; "
                      f"{len(stack)} witness items")

        self.log.info("Node self-verify: verifyqsavebundle")
        vr = node.verifyqsavebundle(spend_hex, proof_hex)
        self.log.info(f"  verifyqsavebundle: {vr}")
        assert_equal(vr["enabled"], True)
        assert_equal(vr["optional_active"], True)
        assert_equal(vr["mandatory_active"], True)
        assert_equal(vr["valid"], VERIFY_RPC_SEES_REGISTERED)
        if not VERIFY_RPC_SEES_REGISTERED:
            assert_equal(vr["reject_reason"], BAD)

        # The reject half, at the live node's mempool: one byte changed in the
        # middle of the proof payload (inside the SLH-DSA signature, which is
        # most of the factor), so the bundle still parses and the signature
        # check itself fails. Done before the pair is submitted, so the coin
        # is still unspent.
        self.log.info("Change one factor byte and assert the mempool refuses the pair")
        tampered = copy.deepcopy(proof)
        item = bytearray(tampered.wit.vtxinwit[0].scriptWitness.stack[1])
        item[len(item) // 2] ^= 0xFF
        tampered.wit.vtxinwit[0].scriptWitness.stack[1] = bytes(item)
        rej = node.testmempoolaccept(rawtxs=[spend_hex, tampered.serialize().hex()], maxfeerate=0)[0]
        self.log.info(f"tampered testmempoolaccept: {rej}")
        assert not rej.get("allowed", False), "mempool accepted a tampered QSAVE factor"
        assert_equal(rej.get("reject-reason", rej.get("package-error")), BAD)
        assert_equal(node.verifyqsavebundle(spend_hex, tampered.serialize().hex())["valid"], False)
        assert_equal(node.getrawmempool(), [])

        self.log.info("Mempool accept (testmempoolaccept + submitpackage)")
        acc = node.testmempoolaccept(rawtxs=[spend_hex, proof_hex], maxfeerate=0)
        assert_equal(len(acc), 2)
        self.log.info(f"testmempoolaccept result: {acc}")
        assert_equal([r["allowed"] for r in acc], [True, True])
        assert_equal(node.submitpackage([spend_hex, proof_hex], 0)["package_msg"], "success")
        mempool = node.getrawmempool()
        assert tx.txid_hex in mempool
        assert proof.txid_hex in mempool

        self.log.info("Mining the pair into a block")
        blockhash = self.generate(node, 1)[0]
        block = node.getblock(blockhash)
        assert tx.txid_hex in block["tx"], "the registered spend was not mined into the block"
        assert proof.txid_hex in block["tx"], "the proof transaction was not mined into the block"
        assert_equal(block["tx"].index(proof.txid_hex), block["tx"].index(tx.txid_hex) + 1)
        assert_equal(node.gettxout(coin[0], coin[1]), None)

        self.log.info("A seed-lane bundle with bytes that are no proof: refused by the mempool and in a block")
        assert 9 in [p["proof_system_id"] for p in info["proof_systems"]]
        key = derive_family_key(rs.tool, "p2wpkh", reg["index"])
        prevouts = rs.prevouts(reg)
        cx = "42" * 32  # the commitment a seed-lane spender names; compared with nothing but the proof
        # The wire form's 20-byte prefix and the proof's magic, then nothing a
        # proof has; and bytes of the length of nothing in particular.
        cut_off = bytes(20) + b"QSP\x09" + bytes([0x5a]) * 64
        for what, garbage in (("a proof cut off after its first bytes", cut_off), ("4,096 bytes of 0xa5", bytes([0xa5]) * 4096)):
            skel = spend_skeleton("p2wpkh", key, [seed_coin], rs.fund_amount, rs.fee, rs.recipient)
            bad, stack = attach_factors(node, skel, prevouts, SEED_LANE["p2wpkh"], [cx], [garbage])
            sign_first_factor(bad, "p2wpkh", key, rs.fund_amount)
            bad_proof = proof_tx_for(node, bad, stack)
            pair_hex = [bad.serialize().hex(), bad_proof.serialize().hex()]
            rej = node.testmempoolaccept(rawtxs=pair_hex, maxfeerate=0)[0]
            self.log.info(f"  {what}: mempool {rej.get('reject-reason', rej.get('package-error'))}")
            assert not rej.get("allowed", False), "mempool accepted a seed-lane bundle with no proof in it"
            assert_equal(rej.get("reject-reason", rej.get("package-error")), "qsave-proof-invalid")
            assert_equal(node.verifyqsavebundle(*pair_hex)["valid"], False)
            assert_equal(node.verifyqsavebundle(*pair_hex)["reject_reason"], "qsave-proof-invalid")
            block_rejected(node, [bad, bad_proof], "qsave-proof-invalid")
        assert_equal(node.getrawmempool(), [])
        assert node.gettxout(seed_coin[0], seed_coin[1]) is not None

        self.log.info("A registered spend with its SLH-DSA factor was accepted and mined on regtest")


if __name__ == '__main__':
    QSAVEAcceptTest(__file__).main()
