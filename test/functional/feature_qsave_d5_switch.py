#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: the optional-stage mode as a switch.

The optional-stage mode is consensus. The regtest default profile takes
that value and refuses -qsaveoptionalmode=relay at startup. The switch is kept
on the test profile, and both nodes here run it:
-qsaveprofile=regtest-recovery-v01, on the OP_RETURN carrier (cases M and B
below are OP_RETURN outputs), with a registered-route registry (advance
registration ends at height 104).

The mode is a field of the deployment profile and is committed by its hash.
On that profile it is selected with -qsaveoptionalmode=consensus|relay.

consensus (default): from the optional height a bundle that is present is
    held to every rule by consensus, and a malformed carrier in the reserved
    namespace makes a block invalid.
relay: before the mandatory height the rules are relay policy only. The node
    refuses such a transaction in its mempool and accepts a block that
    contains it.

node0 runs the default, node1 runs relay. They are connected and share a
chain into the optional window. Three transactions that break a rule:

  M  an output in the reserved namespace that is not a carrier;
  B  a well-formed carrier that holds a malformed bundle;
  P  a well-formed bundle whose factor is false: a registered coin's spend
     with one byte of its SLH-DSA signature changed in a carrier output (and
     the ordinary signature made again over the changed outputs).

  1. The two nodes report different modes and different deployment-profile
     hashes.
  2. Both refuse M, B and P in the mempool, each with the same reason.
  3. A block from a miner who has not upgraded, holding one of them: node0
     rejects each (on its own tip); node1 accepts all three. After the first,
     the two nodes are on different tips: with the two modes mixed on one
     network, such a block splits them.
  4. node1 mines on to the mandatory height. There the same shape of block
     is invalid on node1 too.
"""

import hashlib

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
import struct

from test_framework.address import program_to_witness
from test_framework.messages import tx_from_hex
from test_framework.qsave_factor import derive_family_key, sign_first_factor
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

FUND = 100_000_000

CUTOFF = 104
OPTIONAL_HEIGHT = 110
MANDATORY_HEIGHT = 125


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


class QSAVED5SwitchTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        common = ["-qsaveprofile=regtest-recovery-v01"] + RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF) + [
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}", f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
            "-acceptnonstdtxn=1", "-datacarriersize=1000000", "-limitclustersize=1000"]
        self.start_node(0, common)
        self.start_node(1, common + ["-qsaveoptionalmode=relay"])
        self.import_deterministic_coinbase_privkeys()
        self.connect_nodes(0, 1)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def data_tx(self, node, data):
        raw = node.createrawtransaction([], [{"data": data.hex()}])
        # Lock the coins so that the test's transactions do not share inputs
        # or spend each other's change: each must be valid on both tips.
        funded = node.fundrawtransaction(raw, {"lockUnspents": True})["hex"]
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

    def block_of(self, node, tx_hex):
        """Submit a block holding the transaction on the node's own tip."""
        block = self.block_with(node, tx_hex)
        return node.submitblock(block.serialize().hex()), block

    def run_test(self):
        strict, relay = self.nodes
        self.log.info("1. Mode and deployment-profile hash")
        info_s, info_r = strict.getqsaveinfo(), relay.getqsaveinfo()
        assert_equal(info_s["optional_stage_mode"], "consensus")
        assert_equal(info_r["optional_stage_mode"], "relay")
        assert "optional_stage_mode" not in info_s["deployment_profile"]  # the default leaves the profile as it was
        assert_equal(info_r["deployment_profile"]["optional_stage_mode"], "relay")
        assert info_s["deployment_profile"]["deployment_profile_hash"] != info_r["deployment_profile"]["deployment_profile_hash"]
        # Every other identifier is shared, so a bundle made on one node is
        # the same bytes on the other.
        for key in ("network_id", "activation_id", "carrier_format_id"):
            assert_equal(info_s[key], info_r[key])

        for node in self.nodes:
            assert_equal(node.getqsaveinfo()["carrier_kind"], "op_return")
            assert_equal(node.getqsaveanchor()["registry_in_force"], True)

        self.generatetoaddress(relay, 5, relay.getnewaddress())
        self.generatetoaddress(strict, CUTOFF - 6, strict.getnewaddress())
        # A registered coin of the public test seed, for the false-factor
        # case: funded, and its record mined at the height at which advance
        # registration ends.
        rs = RegisteredSpender(self, relay, fund=FUND, fee=1_000_000)
        reg = rs.registration(0)
        qsave_spk = rs.script(reg)
        fund_txid = relay.sendtoaddress(program_to_witness(0, qsave_spk[2:]), 1)
        record_txid = relay.sendrawtransaction(self.data_tx(relay, bytes.fromhex(reg["record"])))
        self.generatetoaddress(relay, 1, relay.getnewaddress())
        assert_equal(relay.getblockcount(), CUTOFF)
        assert_equal(relay.gettransaction(record_txid)["confirmations"], 1)
        relay.lockunspent(True)
        for node in self.nodes:
            assert_equal(node.getqsaveanchor(reg["record"])["anchored"], True)
        fund_tx = tx_from_hex(relay.gettransaction(fund_txid)["hex"])
        fund_vout = next(n for n, o in enumerate(fund_tx.vout) if o.scriptPubKey == qsave_spk)
        self.generatetoaddress(relay, OPTIONAL_HEIGHT - relay.getblockcount(), relay.getnewaddress())
        for node in self.nodes:
            info = node.getqsaveinfo()
            assert_equal(info["optional_spend_active"], True)
            assert_equal(info["mandatory_active"], False)
        magic = spend_magic(strict.getqsaveinfo())

        # M: in the namespace, not a carrier.
        tx_m = self.data_tx(relay, bytes([len(magic)]) + magic + bytes.fromhex("deadbeef"))
        # B: a canonical chunk (right magic, role BINDING_DATA, empty payload)
        # that is not a decodable bundle.
        chunk = b"".join([
            bytes([len(magic)]), magic,
            struct.pack("<H", 1), bytes(32), struct.pack("<H", 0), struct.pack("<H", 1),
            bytes([1]), bytes(32), bytes(32), struct.pack("<I", 0), bytes([0]),
        ])
        tx_b = self.data_tx(relay, chunk)
        # P: a real registered spend with one byte of its factor changed. The
        # byte is in the SLH-DSA signature (the last three quarters of the
        # carrier outputs hold nothing else). The carrier outputs are signed
        # by the ordinary signature, so that is made again: the transaction is
        # valid in everything but its second factor.
        spend, proof = rs.spend(reg, [(fund_txid, fund_vout)])
        assert proof is None  # OP_RETURN carrier: the factor is in the spend's own outputs
        # Untouched, both modes admit it. (Not verifyqsavebundle: that RPC
        # does not give the registered route its chain context and reports
        # every registered bundle invalid; reported as a defect of the RPC.)
        for node in self.nodes:
            assert_equal(node.testmempoolaccept([spend.serialize().hex()])[0]["allowed"], True)
        victim = 1 + (len(spend.vout) - 1) * 3 // 4
        script = bytearray(spend.vout[victim].scriptPubKey)
        script[-5] ^= 0xff
        spend.vout[victim].scriptPubKey = bytes(script)
        sign_first_factor(spend, reg["kind"], derive_family_key(rs.tool, reg["kind"], reg["index"]), FUND)
        tx_p = spend.serialize().hex()
        cases = [
            ("M, not a carrier", tx_m, "malformed-qsave-carrier"),
            ("B, malformed bundle in a well-formed carrier", tx_b, "malformed-qsave-bundle"),
            ("P, false factor", tx_p, "qsave-registered-factor-invalid"),
        ]

        self.log.info("2. Both modes refuse all three in the mempool")
        for name, tx, reason in cases:
            for node in self.nodes:
                res = node.testmempoolaccept([tx])[0]
                assert_equal(res["allowed"], False)
                assert_equal(res["reject-reason"], reason)
        assert_equal(relay.getmempoolinfo()["size"], 0)

        self.log.info("3. A block that holds one: invalid by default, valid in relay mode")
        tip = strict.getbestblockhash()
        assert_equal(relay.getbestblockhash(), tip)
        # Each node is given its block directly. (Connected, the default node
        # forwards a block that extends its tip before it has validated it,
        # and the relay-mode node takes it from there.)
        self.disconnect_nodes(0, 1)
        for name, tx, reason in cases:
            res, _ = self.block_of(strict, tx)
            assert_equal(res, reason)
            assert_equal(strict.getbestblockhash(), tip)
            res, block = self.block_of(relay, tx)
            assert_equal(res, None)
            assert_equal(relay.getbestblockhash(), block.hash_hex)
            self.log.info(f"   {name}: default {reason}; relay accepted at height {relay.getblockcount()}")
        assert_equal(strict.getbestblockhash(), tip)
        assert_equal(relay.getblockcount(), strict.getblockcount() + 3)
        # In relay mode the false-factor spend moved the coin: the registration
        # did not protect it in the optional window.
        assert_equal(relay.gettxout(fund_txid, fund_vout), None)
        assert strict.gettxout(fund_txid, fund_vout) is not None

        self.log.info("4. At the mandatory height relay mode rejects the same shape")
        addr = relay.getnewaddress()
        self.generatetoaddress(relay, MANDATORY_HEIGHT - 1 - relay.getblockcount(), addr, sync_fun=self.no_op)
        assert_equal(relay.getqsaveinfo()["mandatory_active"], True)
        assert_equal(strict.getbestblockhash(), tip)  # the default node never followed
        relay.lockunspent(True)
        tx2 = self.data_tx(relay, bytes([len(magic)]) + magic + bytes.fromhex("deadbeef"))
        res = relay.testmempoolaccept([tx2])[0]
        assert_equal(res["allowed"], False)
        tip_relay = relay.getbestblockhash()
        res, _ = self.block_of(relay, tx2)
        assert_equal(res, "malformed-qsave-carrier")
        assert_equal(relay.getbestblockhash(), tip_relay)


if __name__ == '__main__':
    QSAVED5SwitchTest(__file__).main()
