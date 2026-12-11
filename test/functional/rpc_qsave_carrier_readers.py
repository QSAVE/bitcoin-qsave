#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: decodeqsavebundle, verifyqsavebundle and the relay-policy carrier
step read a bundle through the carrier interface, for both carrier kinds.

The bundles are those of registered coins of the public test seed, spent with
an SLH-DSA signature as the second factor (RegisteredSpender). Every node has
the same registry in force (advance registration ends at height 115).

verifyqsavebundle reports a valid registered bundle valid; its carrier-reading
answers are asserted, and the valid verdict is also asserted through the mempool.

node0: paired proof transaction (the regtest default profile), mandatory window.
node1: OP_RETURN carrier (-qsaveprofile=regtest-recovery-v01), mandatory window.
node2: paired proof transaction with -qsavecarrier=0 (and -qsave=on).
Not connected (the profiles differ).
"""

import hashlib

from test_framework.messages import (
    CTxOut,
    tx_from_hex,
)
from test_framework.qsave_factor import derive_family_key, sign_first_factor
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet

OPTIONAL_HEIGHT = 112
CUTOFF = 115
MANDATORY_HEIGHT = 125
BAD = "qsave-registered-factor-invalid"
# verifyqsavebundle and the registered route. The RPC gives the structure
# check the same chain context as mempool acceptance (the registry and the
# anchor index), so it reports a valid registered bundle valid. (The False branches below
# are what an RPC that passed no context would answer.)
VERIFY_RPC_SEES_REGISTERED = True


def tagged_hash(tag, payload):
    tag_hash = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(tag_hash + tag_hash + payload).digest()


def spend_magic(info):
    def wire(display_hex):
        return bytes.fromhex(display_hex)[::-1]
    return tagged_hash(
        "QSAVE/v1/spend-magic",
        wire(info["network_id"]) + wire(info["activation_id"]) + wire(info["carrier_format_id"]),
    )[:16]


class QSAVECarrierReadersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        common = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF) + [
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
            f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
        ]
        self.start_node(0, common + ["-qsavecarrierkind=pair"])
        self.start_node(1, common + ["-qsaveprofile=regtest-recovery-v01"])
        self.start_node(2, common + ["-qsave=on", "-qsavecarrier=0"])

    def prepare(self, node, count):
        """`count` registered coins on `node`, their record mined before
        advance registration ends, and the chain in the mandatory window. Returns (spender,
        registration, outpoints)."""
        wallet = MiniWallet(node)
        self.generate(wallet, 110, sync_fun=self.no_op)
        rs = RegisteredSpender(self, node)
        reg = rs.registration(0)
        outs = rs.fund(wallet, reg, count)
        self.generate(wallet, 1, sync_fun=self.no_op)
        rs.mine_records(wallet, [reg])
        assert_greater_than(CUTOFF + 1, node.getblockcount())
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)
        return rs, reg, outs

    def spend(self, rs, reg, outpoint):
        """{"hex", "proof_hex" (paired carrier only), "carrier_outputs"}"""
        tx, proof = rs.spend(reg, [outpoint], fee=1_000_000)
        res = {"hex": tx.serialize().hex(),
               "carrier_outputs": sum(1 for o in tx.vout if o.nValue == 0 and o.scriptPubKey[:1] == b"\x6a")}
        if proof is not None:
            res["proof_hex"] = proof.serialize().hex()
        return res

    def check_valid_verdict(self, res):
        """verifyqsavebundle's answer for a valid registered bundle, read
        through the carrier (see VERIFY_RPC_SEES_REGISTERED)."""
        assert_equal(res["valid"], VERIFY_RPC_SEES_REGISTERED)
        if VERIFY_RPC_SEES_REGISTERED:
            assert_greater_than(res["computed_cost"], 0)
        else:
            # Not a carrier-reading reason: the bundle was read and decoded.
            assert_equal(res["reject_reason"], BAD)

    def run_test(self):
        self.run_pair(self.nodes[0])
        self.run_op_return(self.nodes[1])
        self.run_pair_disabled(self.nodes[2])

    def run_pair(self, node):
        self.log.info("Paired proof transaction: decodeqsavebundle and verifyqsavebundle")
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        rs, reg, outs = self.prepare(node, 2)
        a = self.spend(rs, reg, outs[0])
        b = self.spend(rs, reg, outs[1])
        spend_hex, proof_hex = a["hex"], a["proof_hex"]

        res = node.decodeqsavebundle(spend_hex)
        assert_equal(res["carrier_kind"], "paired_proof_tx")
        assert_equal(res["carrier_present"], True)
        assert_equal(res["carrier_output_count"], 1)
        assert_equal(res["error"], "qsave-pair-proof-tx-missing")
        assert "bundle" not in res

        res = node.decodeqsavebundle(spend_hex, proof_hex)
        assert_equal(res["carrier_present"], True)
        assert_equal(res["chunk_count"], 2)
        assert_equal(len(res["bundle"]["claims"]), 1)
        assert "error" not in res

        # The proof transaction of another spend.
        res = node.decodeqsavebundle(spend_hex, b["proof_hex"])
        assert_equal(res["error"], "qsave-pair-proof-tx-shape")
        # A byte after the last chunk.
        padded = tx_from_hex(proof_hex)
        padded.wit.vtxinwit[0].scriptWitness.stack[1] += b"\x00"
        res = node.decodeqsavebundle(spend_hex, padded.serialize().hex())
        assert_equal(res["error"], "qsave-pair-witness-noncanonical")
        # A proof transaction offered for a transaction without a carrier output.
        bare = tx_from_hex(spend_hex)
        bare.vout.pop()
        res = node.decodeqsavebundle(bare.serialize().hex(), proof_hex)
        assert_equal(res["error"], "qsave-pair-proof-tx-shape")
        res = node.decodeqsavebundle(bare.serialize().hex())
        assert_equal(res["carrier_present"], False)

        res = node.verifyqsavebundle(spend_hex)
        assert_equal(res["valid"], False)
        assert_equal(res["reject_reason"], "qsave-pair-proof-tx-missing")
        res = node.verifyqsavebundle(spend_hex, proof_hex)
        self.check_valid_verdict(res)
        assert_equal(res["mandatory_active"], True)
        res = node.verifyqsavebundle(spend_hex, b["proof_hex"])
        assert_equal(res["valid"], False)
        assert_equal(res["reject_reason"], "qsave-pair-proof-tx-shape")
        flipped = tx_from_hex(proof_hex)
        item = bytearray(flipped.wit.vtxinwit[0].scriptWitness.stack[1])
        item[len(item) // 2] ^= 0xff
        flipped.wit.vtxinwit[0].scriptWitness.stack[1] = bytes(item)
        res = node.verifyqsavebundle(spend_hex, flipped.serialize().hex())
        assert_equal(res["valid"], False)
        assert_equal(res["reject_reason"], BAD)
        # The mempool admits the pair.
        assert_equal([r["allowed"] for r in node.testmempoolaccept([spend_hex, proof_hex])], [True, True])
        assert_equal(node.submitpackage([spend_hex, proof_hex], 0)["package_msg"], "success")

    def run_op_return(self, node):
        self.log.info("OP_RETURN carrier: the same RPCs, and a malformed carrier")
        rs, reg, outs = self.prepare(node, 1)
        a = self.spend(rs, reg, outs[0])
        assert "proof_hex" not in a
        assert_greater_than(a["carrier_outputs"], 1)
        res = node.decodeqsavebundle(a["hex"])
        assert_equal(res["carrier_kind"], "op_return")
        assert_equal(res["carrier_present"], True)
        assert_equal(res["carrier_output_count"], a["carrier_outputs"])
        assert_equal(res["chunk_count"], a["carrier_outputs"])
        assert_equal(len(res["bundle"]["claims"]), 1)
        res = node.verifyqsavebundle(a["hex"])
        self.check_valid_verdict(res)

        # An output in the reserved namespace that is not a canonical chunk.
        # The lenient reader reported "no carrier" for this transaction.
        magic = spend_magic(node.getqsaveinfo())
        junk = bytes([len(magic)]) + magic + bytes.fromhex("deadbeef")
        bad = tx_from_hex(a["hex"])
        bad.vout = [bad.vout[0], CTxOut(0, CScript([OP_RETURN, junk]))]
        # Signed again over the changed outputs: the carrier is its only defect.
        sign_first_factor(bad, reg["kind"], derive_family_key(rs.tool, reg["kind"], reg["index"]), rs.fund_amount)
        res = node.decodeqsavebundle(bad.serialize().hex())
        assert_equal(res["carrier_present"], True)
        assert_equal(res["error"], "malformed-qsave-carrier")
        res = node.verifyqsavebundle(bad.serialize().hex())
        assert_equal(res["valid"], False)
        assert_equal(res["reject_reason"], "malformed-qsave-carrier")
        res = node.testmempoolaccept([bad.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "malformed-qsave-carrier")
        # The mempool admits the spend.
        assert_equal(node.testmempoolaccept([a["hex"]])[0]["allowed"], True)
        node.sendrawtransaction(a["hex"], 0)
        assert a["hex"] and tx_from_hex(a["hex"]).txid_hex in node.getrawmempool()

    def run_pair_disabled(self, node):
        self.log.info("Paired proof transaction with -qsavecarrier=0: not relayed")
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        rs, reg, outs = self.prepare(node, 1)
        a = self.spend(rs, reg, outs[0])
        # The RPC's verdict does not depend on the switch: the rule is relay policy only.
        self.check_valid_verdict(node.verifyqsavebundle(a["hex"], a["proof_hex"]))
        res = node.testmempoolaccept([a["hex"], a["proof_hex"]])
        assert_equal(res[0]["allowed"], False)
        assert_equal(res[0]["reject-reason"], "qsave-policy-size-exceeded")
        assert_equal(node.getmempoolinfo()["size"], 0)
        # A block with the pair is valid on this node.
        from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblockheader(tip)["mediantime"] + 1,
                             txlist=[tx_from_hex(a["hex"]), tx_from_hex(a["proof_hex"])])
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        # The node warned at startup about this combination of options.
        self.stop_node(node.index, expected_stderr="Warning: QSAVE: -qsavecarrier=0 is set together with -qsave=on or -qsave=required; this node will not relay or mine the QSAVE carrier transactions it is configured to require.")


if __name__ == '__main__':
    QSAVECarrierReadersTest(__file__).main()
