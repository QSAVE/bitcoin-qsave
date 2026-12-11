#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Smoke test for the QSAVE post-quantum second-factor soft fork on regtest.

QSAVE is height-gated and, on a default regtest chain, mandatory enforcement
is effectively disabled (mandatory_height defaults to INT_MAX). The node loads
the regtest default profile (regtest-qsave-default-v01): its carrier is the
paired proof transaction, and with no registry its proof systems are the seed
lanes 9 to 12. This test deliberately keeps a realistic, non-flaky scope. It
asserts that:

  (a) the node starts and reaches a normal tip,
  (b) getdeploymentinfo exposes a "qsave" deployment entry,
  (c) getqsaveinfo returns enabled:true with the documented keys
      (optional_spend_height, mandatory_height, proof_systems,
      aggregation_modes),
  (d) decodeqsavebundle on obviously-invalid hex raises an RPC error; a
      chunk in an OP_RETURN output is reported as the paired carrier's
      refusal (qsave-pair-opreturn-carrier); the same chunk as the witness
      of a proof transaction is read and reported as a malformed bundle,
  (e) a normal regtest spend (no QSAVE carrier) still confirms in a block,
      proving QSAVE does not break ordinary operation before mandatory
      activation.

Everything uses only confirmed framework/RPC APIs. The QSAVE-specific checks
are marked with # QSAVE: comments.
"""

import hashlib
import struct

from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.qsave_factor import proof_tx_for
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)


def tagged_hash(tag, payload):
    tag_hash = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(tag_hash + tag_hash + payload).digest()


def compact_size(n):
    assert 0 <= n < 0xfd
    return bytes([n])


def qsave_wire_uint256(display_hex):
    return bytes.fromhex(display_hex)[::-1]


def malformed_qsave_chunk(info, payload=b""):
    spend_magic = tagged_hash(
        "QSAVE/v1/spend-magic",
        qsave_wire_uint256(info["network_id"])
        + qsave_wire_uint256(info["activation_id"])
        + qsave_wire_uint256(info["carrier_format_id"]),
    )[:16]

    # qsave_spend_chunk with the right magic and a BINDING_DATA payload that is
    # empty or junk: a valid carrier frame, but not a decodable canonical QSAVE
    # bundle.
    chunk = b"".join([
        compact_size(len(spend_magic)),
        spend_magic,
        struct.pack("<H", 1),        # chunk.version
        bytes(32),                   # logical_bundle_id
        struct.pack("<H", 0),        # chunk_index
        struct.pack("<H", 1),        # chunk_count
        bytes([1]),                  # ChunkRole::BINDING_DATA
        bytes(32),                   # binding_header_hash
        bytes(32),                   # transport_header_hash
        struct.pack("<I", len(payload)),  # chunk_payload_length
        compact_size(len(payload)),  # chunk_payload vector
        payload,
    ])
    assert len(chunk) > 75
    return chunk


def malformed_qsave_carrier_tx(info):
    """A transaction whose one output is OP_RETURN <the chunk>."""
    chunk = malformed_qsave_chunk(info)
    script = b"\x6a\x4c" + bytes([len(chunk)]) + chunk

    tx = b"".join([
        struct.pack("<i", 2),        # version
        compact_size(1),             # vin
        bytes(32),                   # prevout txid
        struct.pack("<I", 0),        # prevout vout
        compact_size(0),             # scriptSig
        struct.pack("<I", 0xffffffff),
        compact_size(1),             # vout
        struct.pack("<q", 0),        # value
        compact_size(len(script)),
        script,
        struct.pack("<I", 0),        # locktime
    ])
    return tx.hex()


class QSAVEFeatureTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        # Part (e) spends real coins, which needs the wallet.
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]

        # (a) The node started; mine a few blocks to get out of IBD / fund the wallet.
        self.log.info("Mining initial blocks")
        addr = node.getnewaddress()
        self.generatetoaddress(node, 101, addr)
        assert_greater_than(node.getblockcount(), 0)

        # QSAVE: (b) getdeploymentinfo must expose a "qsave" deployment entry.
        self.log.info("Checking getdeploymentinfo exposes the qsave deployment")
        deployments = node.getdeploymentinfo()["deployments"]
        assert "qsave" in deployments, "getdeploymentinfo missing 'qsave' entry"

        # QSAVE: (c) getqsaveinfo reports enabled:true with the documented keys.
        self.log.info("Checking getqsaveinfo shape")
        info = node.getqsaveinfo()
        assert_equal(info["enabled"], True)
        for key in ("optional_spend_height", "mandatory_height",
                    "proof_systems", "aggregation_modes"):
            assert key in info, f"getqsaveinfo missing key '{key}'"
        # optional/mandatory heights are plain integers; aggregation_modes is a list.
        assert isinstance(info["optional_spend_height"], int)
        assert isinstance(info["mandatory_height"], int)
        assert isinstance(info["aggregation_modes"], list)
        # mandatory should not yet be active on a fresh default regtest chain.
        assert_equal(info["mandatory_active"], False)

        # QSAVE: (d) decodeqsavebundle on obviously-invalid hex raises an RPC error.
        self.log.info("Checking decodeqsavebundle rejects invalid hex")
        # The hexstring argument is declared RPCArg::Type::STR_HEX, so non-hex
        # input is rejected by the RPC type layer before any decode runs. We pass
        # code=None / message=None so the assertion only requires *that* a JSONRPC
        # error is raised, not the exact code (avoids coupling to -3 vs -8).
        assert_raises_rpc_error(None, None, node.decodeqsavebundle, "zz")
        assert_raises_rpc_error(None, None, node.decodeqsavebundle, "nothex")

        # QSAVE: the default profile's carrier is the paired proof transaction and
        # its proof systems are the seed lanes (no registry is given here).
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal([p["proof_system_id"] for p in info["proof_systems"]], [9, 10, 11, 12])

        self.log.info("Checking decodeqsavebundle reports a chunk in an OP_RETURN output as the paired carrier's refusal")
        in_output = node.decodeqsavebundle(malformed_qsave_carrier_tx(info))
        assert_equal(in_output["carrier_kind"], "paired_proof_tx")
        assert_equal(in_output["carrier_present"], True)
        assert_equal(in_output["carrier_output_count"], 0)
        assert_equal(in_output["error"], "qsave-pair-opreturn-carrier")

        self.log.info("Checking decodeqsavebundle rejects a parser-level malformed bundle")
        # The same chunk where the paired carrier reads it: the witness of the
        # proof transaction that spends the transaction's carrier output.
        spend = CTransaction()
        spend.version = 2
        spend.vin = [CTxIn(COutPoint(0, 0))]
        spend.vout = [CTxOut(0, bytes.fromhex(info["pair_carrier_script"]))]
        # A witness chunk with an empty payload is refused by the carrier reader itself.
        proof = proof_tx_for(node, spend, [malformed_qsave_chunk(info)])
        empty = node.decodeqsavebundle(spend.serialize().hex(), proof.serialize().hex())
        assert_equal((empty["carrier_present"], empty["carrier_output_count"]), (True, 0))
        assert_equal(empty["error"], "qsave-pair-witness-noncanonical")
        proof = proof_tx_for(node, spend, [malformed_qsave_chunk(info, bytes.fromhex("deadbeef"))])
        malformed = node.decodeqsavebundle(spend.serialize().hex(), proof.serialize().hex())
        assert_equal(malformed["carrier_present"], True)
        assert_equal(malformed["carrier_output_count"], 1)
        assert_equal(malformed["chunk_count"], 1)
        assert_equal(malformed["error"], "malformed-qsave-bundle")

        # (e) A normal spend (no QSAVE carrier) still confirms in a block.
        self.log.info("Checking a normal spend still confirms pre-mandatory")
        dest = node.getnewaddress()
        txid = node.sendtoaddress(dest, 1.0)
        # Confirm in a block and assert it landed there.
        block_hashes = self.generatetoaddress(node, 1, addr)
        block = node.getblock(block_hashes[0])
        assert txid in block["tx"], "normal spend did not confirm in the block"
        # The transaction is now confirmed with positive depth.
        assert_greater_than(node.gettransaction(txid)["confirmations"], 0)


if __name__ == '__main__':
    QSAVEFeatureTest(__file__).main()
