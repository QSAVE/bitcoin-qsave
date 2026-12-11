#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE optional stage: a malformed carrier in the reserved namespace.

From the optional height the carrier rules are consensus rules. The
conditional-spending draft
("Normal-spend rule") says a malformed carrier in the reserved QSAVE namespace
makes the transaction invalid.

  (a) Before the optional height QSAVE has no meaning: a transaction with an
      output in the namespace that is not a carrier is accepted to the mempool,
      and a block that contains it is valid.
  (b) From the optional height, and before the mandatory height, the same shape
      of transaction is refused by the mempool and a block that contains it is
      invalid, with the same reason.
  (c) An OP_RETURN one bit away from the magic is outside the namespace and is
      unaffected in the optional window.

Two nodes, not connected, each on its own chain, one for each carrier:

  node 0  the regtest default profile (regtest-qsave-default-v01). Its carrier
          is the paired proof transaction: nothing of a spend's second factor
          travels in an OP_RETURN output, and ANY output in the reserved
          namespace is refused. The reason is qsave-pair-opreturn-carrier.
  node 1  -qsaveprofile=regtest-recovery-v01 with a registered-route registry
          (that profile does not load without one), the OP_RETURN carrier.
          An output in the namespace that is not a chunk is a malformed
          carrier. The reason is malformed-qsave-carrier.
"""

import hashlib

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import tx_from_hex
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

OPTIONAL_HEIGHT = 110
MANDATORY_HEIGHT = 400
REGISTRY_CUTOFF = 300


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


class QSAVEOptionalStageTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        heights = [f"-qsaveoptionalheight={OPTIONAL_HEIGHT}", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        self.extra_args = [
            heights,
            heights + RegisteredSpender.registry_args(self.options.tmpdir, REGISTRY_CUTOFF) +
            ["-qsaveprofile=regtest-recovery-v01"],
        ]
        # Not connected: two profiles, two chains.
        self.setup_nodes()

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def data_tx(self, node, data):
        """A wallet-funded, signed transaction with one OP_RETURN <data> output."""
        raw = node.createrawtransaction([], [{"data": data.hex()}])
        funded = node.fundrawtransaction(raw)["hex"]
        signed = node.signrawtransactionwithwallet(funded)
        assert signed["complete"]
        return signed["hex"]

    def block_with(self, node, tx_hex):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["mediantime"] + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=ntime, txlist=[tx_from_hex(tx_hex)])
        add_witness_commitment(block)
        block.solve()
        return block

    def run_test(self):
        self.log.info("The regtest default profile: the paired carrier")
        self.run_carrier(self.nodes[0], "paired_proof_tx", "qsave-pair-opreturn-carrier")
        self.log.info("regtest-recovery-v01: the OP_RETURN carrier")
        self.run_carrier(self.nodes[1], "op_return", "malformed-qsave-carrier")

    def run_carrier(self, node, carrier_kind, reason):
        addr = node.getnewaddress()
        self.generatetoaddress(node, 101, addr, sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], carrier_kind)
        assert_equal(info["optional_spend_height"], OPTIONAL_HEIGHT)
        assert_equal(info["mandatory_height"], MANDATORY_HEIGHT)
        magic = spend_magic(info)
        # The chunk's first field is the magic as a byte vector: 0x10, then the
        # sixteen bytes. What follows is not a chunk.
        malformed = bytes([len(magic)]) + magic + bytes.fromhex("deadbeef")
        outside = bytes([len(magic)]) + bytes([magic[0] ^ 1]) + magic[1:] + bytes.fromhex("deadbeef")

        self.log.info("(a) before the optional height: accepted, and valid in a block")
        assert node.getblockcount() + 1 < OPTIONAL_HEIGHT
        tx_before = self.data_tx(node, malformed)
        res = node.testmempoolaccept([tx_before])[0]
        assert_equal(res["allowed"], True)
        block = self.block_with(node, tx_before)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

        self.log.info("(b) in the optional window: refused, and invalid in a block")
        self.generatetoaddress(node, OPTIONAL_HEIGHT - node.getblockcount(), addr, sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["optional_spend_active"], True)
        assert_equal(info["mandatory_active"], False)
        tx_after = self.data_tx(node, malformed)
        res = node.testmempoolaccept([tx_after])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)
        tip_before = node.getbestblockhash()
        block = self.block_with(node, tx_after)
        assert_equal(node.submitblock(block.serialize().hex()), reason)
        assert_equal(node.getbestblockhash(), tip_before)

        self.log.info("(c) one bit off the magic is outside the namespace")
        tx_outside = self.data_tx(node, outside)
        res = node.testmempoolaccept([tx_outside])[0]
        assert_equal(res["allowed"], True)
        block = self.block_with(node, tx_outside)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)


if __name__ == '__main__':
    QSAVEOptionalStageTest(__file__).main()
