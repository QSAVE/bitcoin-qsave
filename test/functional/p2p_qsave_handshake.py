#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE P2P handshake: NODE_QSAVE_REQUIRED advertisement + peer enforcement (regtest).

Covers:

  - A QSAVE-required node advertises NODE_QSAVE_REQUIRED in its VERSION services.
  - It disconnects an inbound peer that does not advertise the bit.
  - It disconnects a manually added (-addnode) peer that does not advertise the bit
    (the manual-connection desirability exemption must not bypass -qsavepeerrequire=1).
  - It disconnects a peer that advertises the bit but sends a mismatched qsaveprofile.
  - It disconnects a peer that advertises the bit but never sends qsaveprofile
    (negotiation timeout).
  - Two matching QSAVE-required nodes connect and both show qsave_profile_match==true
    in getpeerinfo.

The handshake uses two additions to the test framework:
NODE_QSAVE_REQUIRED and the typed msg_qsaveprofile class.
"""

import time

from test_framework.messages import (
    NODE_NETWORK,
    NODE_QSAVE_REQUIRED,
    NODE_WITNESS,
    msg_qsaveprofile,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    p2p_port,
)

QSAVE_PROFILE = "regtest-qsave-default-v01"
QSAVE_MANDATORY_HEIGHT = 120
QSAVE_OPTIONAL_HEIGHT = 1

# QSAVE: the node's qsaveprofile negotiation timeout reuses the 60 s peer-connect
# timeout. We must wait longer than that for the timeout case.
QSAVE_NEGOTIATION_TIMEOUT = 60


def qsave_required_args(mandatory_height=QSAVE_MANDATORY_HEIGHT):
    return [
        "-qsave=required",
        f"-qsaveprofile={QSAVE_PROFILE}",
        "-qsaveadvertise=1",
        "-qsavepeerrequire=1",
        f"-qsaveoptionalheight={QSAVE_OPTIONAL_HEIGHT}",
        f"-qsavemandatoryheight={mandatory_height}",
    ]


class QSAVEProfilePeer(P2PInterface):
    """A stub peer that advertises NODE_QSAVE_REQUIRED and records the node's qsaveprofile.

    If `send_profile` is provided it is sent right after VERACK to mimic a real
    QSAVE-required peer; if None, the peer stays silent (timeout case)."""

    def __init__(self, send_profile=None):
        super().__init__()
        self.send_profile = send_profile
        self.got_qsaveprofile = False

    def on_qsaveprofile(self, message):
        # Record receipt of the node's own profile (proves the node sends it to
        # bit-advertising peers).
        self.got_qsaveprofile = True

    def on_verack(self, message):
        super().on_verack(message)
        if self.send_profile is not None:
            self.send_without_ping(self.send_profile)


def approx_profile(node):
    """Build a qsaveprofile payload mirroring the node's active profile from the fields
    getqsaveinfo exposes.

    getqsaveinfo does NOT surface `profile_version` (verified at HEAD: src/rpc/qsave.cpp
    emits network_id/activation_id/carrier_format_id/cost_table_id/proof_system_id/
    verifier_id/proof_shape_id and the heights, but not profile_version). We therefore
    leave profile_version at the msg_qsaveprofile default (0) and DO NOT rely on this
    payload being byte-for-byte match-accepted by the node: the positive
    (profile_match==true) case is proved by the two-real-nodes path (test_two_matching_
    nodes), and the only stub-peer use of this builder is the MISMATCH case, which
    deliberately corrupts a field so an exact match is irrelevant.

    uint256 fields are carried as ints (the framework's ser_uint256 emits 32-byte
    little-endian, the same layout the C++ uint256 serializer uses); getqsaveinfo returns
    big-endian display hex, so the bytes are reversed before int conversion."""
    info = node.getqsaveinfo()

    def display_hex_to_int(h):
        # Display hex is big-endian; the wire/int form is little-endian, so reverse.
        return int.from_bytes(bytes.fromhex(h)[::-1], "little")

    m = msg_qsaveprofile()
    m.version = 1
    m.profile_version = 0  # not exposed by getqsaveinfo; left at the C++/wire default
    m.network_id = display_hex_to_int(info["network_id"])
    m.activation_id = display_hex_to_int(info["activation_id"])
    m.carrier_format_id = display_hex_to_int(info["carrier_format_id"])
    m.cost_table_id = display_hex_to_int(info["cost_table_id"])
    m.proof_system_id = info["proof_system_id"]
    m.verifier_id = display_hex_to_int(info["verifier_id"])
    m.proof_shape_id = display_hex_to_int(info["proof_shape_id"])
    m.optional_height = info["optional_spend_height"]
    m.mandatory_height = info["mandatory_height"]
    m.flags = 1  # bit 0 = required
    return m


class QSAVEHandshakeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        # node 0: the QSAVE-required node under test.
        # node 1: a second matching QSAVE-required node for the positive node<->node case.
        self.num_nodes = 2
        self.extra_args = [qsave_required_args(), qsave_required_args()]

    def setup_network(self):
        # Bring the nodes up WITHOUT connecting them; each case wires its own peers.
        self.setup_nodes()

    def test_advertises_bit(self):
        node = self.nodes[0]
        self.log.info("QSAVE-required node advertises NODE_QSAVE_REQUIRED in VERSION")
        # Add an inbound peer that advertises the bit but sends NO profile. The node sends
        # its own qsaveprofile right after VERACK (before evaluating the peer's profile)
        # and only disconnects a silent peer at the 60 s negotiation timeout, so within
        # the short window below we can read the node's VERSION services back and observe
        # the node's outbound qsaveprofile without depending on an exact profile match
        # (profile_version is not exposed by getqsaveinfo, so a stub cannot reconstruct a
        # byte-exact matching profile).
        peer = node.add_p2p_connection(
            QSAVEProfilePeer(send_profile=None),
            services=NODE_NETWORK | NODE_WITNESS | NODE_QSAVE_REQUIRED,
        )
        assert (peer.nServices & NODE_QSAVE_REQUIRED) != 0, (
            f"node VERSION services lack NODE_QSAVE_REQUIRED: {peer.nServices:#x}")
        # The node must send its own qsaveprofile to a bit-advertising peer (well within
        # the 60 s timeout window).
        peer.wait_until(lambda: peer.got_qsaveprofile, timeout=30)
        node.disconnect_p2ps()

    def test_disconnect_no_bit_inbound(self):
        node = self.nodes[0]
        self.log.info("QSAVE-required node disconnects an inbound peer with no service bit")
        # A peer with default services (NODE_NETWORK|NODE_WITNESS, no QSAVE bit).
        peer = node.add_p2p_connection(
            P2PInterface(),
            services=NODE_NETWORK | NODE_WITNESS,
            wait_for_verack=False,
            expect_success=False,
        )
        peer.wait_for_disconnect()
        node.disconnect_p2ps()

    def test_disconnect_no_bit_manual(self):
        node = self.nodes[0]
        self.log.info("QSAVE-required node disconnects a manual (-addnode) non-QSAVE peer")
        # node 1 advertises the bit, so to exercise the "manual non-QSAVE peer" path we
        # add a manual peer that is NOT a QSAVE node. Use a fresh non-QSAVE node.
        self.restart_node(0, extra_args=qsave_required_args())
        nonqsave = self.nodes[1]
        # Reconfigure node 1 as a plain (non-QSAVE) node for this case only.
        self.restart_node(1, extra_args=[])
        nonqsave_addr = f"127.0.0.1:{p2p_port(1)}"
        node.addnode(nonqsave_addr, "add")
        # The manual peer must be disconnected under -qsavepeerrequire=1: it never
        # advertises NODE_QSAVE_REQUIRED, and the manual desirability exemption must
        # not bypass the VERSION-time enforcement.
        self.wait_until(
            lambda: nonqsave_addr not in [p["addr"] for p in node.getpeerinfo()],
            timeout=30,
        )
        # Restore node 1 to a QSAVE-required node for later cases.
        node.addnode(nonqsave_addr, "remove")
        self.restart_node(1, extra_args=qsave_required_args())

    def test_disconnect_mismatched_profile(self):
        node = self.nodes[0]
        self.log.info("QSAVE-required node disconnects a peer with a mismatched qsaveprofile")
        bad = approx_profile(node)
        # Mutate one consensus-identity field so the profile cannot match regardless of
        # the (unexposed) profile_version field.
        bad.activation_id ^= 1
        # The peer sends the mismatched profile in on_verack, so the node disconnects it
        # immediately; do NOT let add_p2p_connection run its post-verack sync_with_ping
        # (it would race the disconnect and assert is_connected). Same pattern as the
        # no-bit cases: wait_for_verack=False + expect_success=False, then wait_for_disconnect.
        peer = node.add_p2p_connection(
            QSAVEProfilePeer(send_profile=bad),
            services=NODE_NETWORK | NODE_WITNESS | NODE_QSAVE_REQUIRED,
            wait_for_verack=False,
            expect_success=False,
        )
        peer.wait_for_disconnect(timeout=30)
        node.disconnect_p2ps()

    def test_disconnect_profile_timeout(self):
        self.log.info("QSAVE-required node disconnects a bit-advertising peer that stays silent")
        # The qsave negotiation timeout reuses -peertimeout, but the test
        # framework forces -peertimeout=999999999 (test_framework/util.py) to avoid
        # mocktime disconnects. Restart node0 with a small, controllable peertimeout and
        # drive the node clock with mocktime so the timeout fires deterministically with no
        # wall-clock wait.
        timeout = QSAVE_NEGOTIATION_TIMEOUT
        self.restart_node(0, extra_args=qsave_required_args() + [f"-peertimeout={timeout}"])
        node = self.nodes[0]
        mock = int(time.time())
        node.setmocktime(mock)
        # Advertise the bit but never send qsaveprofile.
        peer = node.add_p2p_connection(
            QSAVEProfilePeer(send_profile=None),
            services=NODE_NETWORK | NODE_WITNESS | NODE_QSAVE_REQUIRED,
            wait_for_verack=True,
        )
        # Advance mock time past the negotiation window; the node must disconnect the
        # silent peer specifically on the qsave negotiation timeout (asserted via the log).
        with node.assert_debug_log(expected_msgs=["qsaveprofile-timeout"]):
            node.setmocktime(mock + timeout + 1)
            peer.wait_for_disconnect(timeout=30)
        node.disconnect_p2ps()
        node.setmocktime(0)
        # Restore node0 to the framework default peertimeout for the positive case.
        self.restart_node(0, extra_args=qsave_required_args())

    def test_two_matching_nodes(self):
        self.log.info("Two matching QSAVE-required nodes connect and match profiles")
        self.connect_nodes(0, 1)
        # Both nodes must see each other as QSAVE-required with a matching profile.
        def both_match():
            for a, b in ((0, 1), (1, 0)):
                peers = self.nodes[a].getpeerinfo()
                if not peers:
                    return False
                entry = peers[0]
                if not (entry["qsave_required"] and entry["qsave_profile_received"]
                        and entry["qsave_profile_match"]):
                    return False
            return True
        self.wait_until(both_match, timeout=30)
        self.disconnect_nodes(0, 1)

    def run_test(self):
        self.test_advertises_bit()
        self.test_disconnect_no_bit_inbound()
        self.test_disconnect_no_bit_manual()
        self.test_disconnect_mismatched_profile()
        self.test_disconnect_profile_timeout()
        self.test_two_matching_nodes()


if __name__ == '__main__':
    QSAVEHandshakeTest(__file__).main()
