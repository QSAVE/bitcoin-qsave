#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE OP_RETURN carrier transport: the relay-policy ceilings and the
-qsavecarrier switch, on -qsaveprofile=regtest-recovery-v01 (the test profile
on the OP_RETURN carrier) with a registered-route registry.

A carrier transaction has no exemption from the standard weight and
data-carrier limits. The option that once offered one, -qsavecarrierrelay, is
removed: a node given it refuses to start.

Part 1 (node2, -acceptnonstdtxn=1; synthetic well-framed carriers):
  the carrier policy ceilings and the -qsavecarrier=0 switch are enforced on a
  node that does not require standard transactions. Every assertion is a
  refusal raised by the policy step, which runs before the bundle is decoded,
  so the synthetic carriers need only parse as chunks. Then, with standard
  transactions required, a carrier above 400,000 weight units has the
  "tx-size" verdict. Last, the node refuses to start with -qsavecarrierrelay,
  whatever its value.

Part 2 (node0 and node1, connected; real carriers: registered coins spent with
  an SLH-DSA factor, the factor bytes in OP_RETURN outputs of the spend):
  - a valid carrier spend of five inputs, above 400,000 weight units, is
    refused with "tx-size" by both nodes, and is valid in a block;
  - a valid carrier spend of one input, below the standard weight limit, is
    admitted with no -acceptnonstdtxn, -datacarriersize or -limitclustersize,
    relays node0 -> node1 and is mined.
"""
import hashlib
import struct

from test_framework.messages import CTxOut
from test_framework.qsave_factor import block_accepted
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
)
from test_framework.wallet import MiniWallet

MAX_STANDARD_TX_WEIGHT = 400000
PROFILE = "-qsaveprofile=regtest-recovery-v01"
CUTOFF = 122
MANDATORY_HEIGHT = 130
REMOVED_OPTION_ERROR = ("Error: QSAVE: -qsavecarrierrelay has been removed: no profile had a "
                        "carrier weight budget, so the option never changed what this node "
                        "relays. Remove the option.")


def tagged_hash(tag, payload):
    tag_hash = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(tag_hash + tag_hash + payload).digest()


def qsave_wire_uint256(display_hex):
    return bytes.fromhex(display_hex)[::-1]


def spend_magic_from_info(info):
    return tagged_hash(
        "QSAVE/v1/spend-magic",
        qsave_wire_uint256(info["network_id"])
        + qsave_wire_uint256(info["activation_id"])
        + qsave_wire_uint256(info["carrier_format_id"]),
    )[:16]


def compact_size(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def carrier_chunk(spend_magic, payload_len):
    """A well-framed BINDING_DATA qsave_spend_chunk with payload_len payload bytes.

    Framing parses (ExtractQSAVECarriers recognizes it as a carrier); it is NOT
    a decodable canonical bundle — every assertion using it expects a POLICY
    reject, which fires before consensus bundle validation.
    """
    payload = bytes(payload_len)
    return b"".join([
        compact_size(len(spend_magic)),
        spend_magic,
        struct.pack("<H", 1),            # chunk.version
        bytes(32),                       # logical_bundle_id
        struct.pack("<H", 0),            # chunk_index
        struct.pack("<H", 1),            # chunk_count
        bytes([1]),                      # ChunkRole::BINDING_DATA
        bytes(32),                       # binding_header_hash
        bytes(32),                       # transport_header_hash
        struct.pack("<I", payload_len),  # chunk_payload_length
        compact_size(payload_len),       # chunk_payload vector length
        payload,
    ])


def carrier_script(spend_magic, payload_len):
    chunk = carrier_chunk(spend_magic, payload_len)
    if len(chunk) <= 0xff:
        return b"\x6a\x4c" + bytes([len(chunk)]) + chunk        # OP_RETURN OP_PUSHDATA1
    return b"\x6a\x4e" + struct.pack("<I", len(chunk)) + chunk  # OP_RETURN OP_PUSHDATA4


class QSAVECarrierRelayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        base = [PROFILE] + RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF) + ["-qsaveoptionalheight=1"]
        # Nodes 0/1: standard transactions required, the mandatory window.
        self.relay_args = base + [f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        # Node 2: require_standard=false, carrier window active from height 1;
        # then (w1_standard_args) standard transactions required.
        self.w1_args = base + ["-acceptnonstdtxn=1"]
        self.w1_standard_args = base
        self.start_node(0, self.relay_args)
        self.start_node(1, self.relay_args)
        self.start_node(2, self.w1_args)
        self.connect_nodes(0, 1)
        # node2 stays isolated: it exercises LOCAL policy verdicts only.

    def sync_relay_pair(self):
        self.sync_all(self.nodes[0:2])

    def run_test(self):
        self.part1_require_standard_decoupling()
        self.part2_real_carriers()

    def part1_require_standard_decoupling(self):
        node = self.nodes[2]
        wallet = MiniWallet(node)
        # 110 blocks -> ~10 mature MiniWallet coins (node2 is isolated: no sync).
        self.generate(wallet, 110, sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "op_return")
        magic = spend_magic_from_info(info)

        self.log.info("Ceiling enforced on an -acceptnonstdtxn=1 node "
                      "(81-byte chunk payload > POLICY_MAX_QSAVE_CHUNK_PAYLOAD_BYTES=80)")
        tx = wallet.create_self_transfer()["tx"]
        tx.vout.append(CTxOut(0, carrier_script(magic, 81)))
        res = node.testmempoolaccept(rawtxs=[tx.serialize().hex()], maxfeerate=0)[0]
        assert_equal(res["allowed"], False)
        assert res["reject-reason"].startswith("qsave-policy-size-exceeded"), (
            f"expected qsave-policy-size-exceeded, got {res['reject-reason']!r}")

        self.log.info("-qsavecarrier=0 switch enforced on an -acceptnonstdtxn=1 node")
        self.restart_node(2, extra_args=self.w1_args + ["-qsavecarrier=0"])
        tx = wallet.create_self_transfer()["tx"]
        tx.vout.append(CTxOut(0, carrier_script(magic, 40)))
        res = node.testmempoolaccept(rawtxs=[tx.serialize().hex()], maxfeerate=0)[0]
        assert_equal(res["allowed"], False)
        assert res["reject-reason"].startswith("qsave-policy-size-exceeded"), (
            f"expected qsave-policy-size-exceeded, got {res['reject-reason']!r}")
        assert_equal(node.getrawmempool(), [])

        self.log.info("With standard transactions required, a carrier above 400,000 weight units is tx-size")
        self.restart_node(2, extra_args=self.w1_standard_args)
        tx = wallet.create_self_transfer()["tx"]
        tx.vout.append(CTxOut(0, carrier_script(magic, 110000)))
        assert_greater_than(tx.get_weight(), MAX_STANDARD_TX_WEIGHT)
        res = node.testmempoolaccept(rawtxs=[tx.serialize().hex()], maxfeerate=0)[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "tx-size")

        self.log.info("-qsavecarrierrelay is a removed option: the node refuses to start with it, whatever its value")
        # Node 2 is not used again.
        self.stop_node(2)
        for removed in ("-qsavecarrierrelay=1", "-qsavecarrierrelay=0", "-qsavecarrierrelay"):
            node.assert_start_raises_init_error(extra_args=self.w1_standard_args + [removed],
                                                expected_msg=REMOVED_OPTION_ERROR)

    def part2_real_carriers(self):
        node0, node1 = self.nodes[0], self.nodes[1]

        info = node0.getqsaveinfo()
        assert_equal(info["carrier_kind"], "op_return")
        assert 8 in [p["proof_system_id"] for p in info["proof_systems"]]

        wallet = MiniWallet(node0)
        self.generate(wallet, 110, sync_fun=self.sync_relay_pair)

        self.log.info("A registered coin of the test seed: funded, its record mined before advance registration ends")
        rs = RegisteredSpender(self, node0)
        reg = rs.registration(0)
        coins = rs.fund(wallet, reg, 12)
        self.generate(wallet, 1, sync_fun=self.sync_relay_pair)
        rs.mine_records(wallet, [reg])
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node0.getblockcount(), sync_fun=self.sync_relay_pair)
        assert_equal(node0.getqsaveinfo()["mandatory_active"], True)

        self.log.info("Building a real carrier spend (one input, SLH-DSA factor in OP_RETURN outputs)")
        tx, proof = rs.spend(reg, [coins[0]])
        assert proof is None
        rawtx = tx.serialize().hex()
        carrier_outputs = sum(1 for o in tx.vout if o.scriptPubKey[:1] == b"\x6a")
        weight = tx.get_weight()
        self.log.info(f"  carrier tx: {weight} WU, {tx.get_vsize()} vB, {carrier_outputs} carrier outputs")
        assert_greater_than(carrier_outputs, 0)
        assert_greater_than(MAX_STANDARD_TX_WEIGHT, weight)

        self.log.info("A real carrier spend above 400,000 weight units: tx-size on both nodes")
        n = MAX_STANDARD_TX_WEIGHT // weight + 1
        assert_greater_than(len(coins), n)
        big, _ = rs.spend(reg, coins[1:1 + n])
        big_hex = big.serialize().hex()
        self.log.info(f"  {n} inputs: {big.get_weight()} WU")
        assert_greater_than(big.get_weight(), MAX_STANDARD_TX_WEIGHT)
        for node in (node0, node1):
            rej = node.testmempoolaccept(rawtxs=[big_hex], maxfeerate=0)[0]
            assert_equal(rej["allowed"], False)
            assert_equal(rej["reject-reason"], "tx-size")
        # The refusal is relay policy: the same transaction is valid in a block.
        block_accepted(node0, [big])
        self.sync_blocks(self.nodes[0:2])

        self.log.info("The one-input carrier relays node0 -> node1 with no -acceptnonstdtxn, "
                      "-datacarriersize or -limitclustersize")
        for node in (node0, node1):
            acc = node.testmempoolaccept(rawtxs=[rawtx], maxfeerate=0)[0]
            assert acc["allowed"], f"node{node.index} refused the carrier: {acc.get('reject-reason')}"
        txid = node0.sendrawtransaction(rawtx, 0)
        self.sync_mempools(nodes=self.nodes[0:2])
        assert txid in node1.getrawmempool(), "carrier tx did not relay to node1"

        self.log.info("The relayed carrier is mined and both nodes advance")
        blockhash = self.generate(node0, 1, sync_fun=self.sync_relay_pair)[0]
        assert txid in node0.getblock(blockhash)["tx"], "carrier tx was not mined"
        assert_equal(node1.getbestblockhash(), blockhash)


if __name__ == '__main__':
    QSAVECarrierRelayTest(__file__).main()
