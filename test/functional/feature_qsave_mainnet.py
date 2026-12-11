#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE cannot activate on mainnet in this release.

A node on the mainnet chain parameters, with no peers and no network:

- loads no QSAVE profile, reports no stage in force and never-active
  signalling, before and after a full signalling period of blocks;
- refuses to start with any argument that selects a QSAVE profile, a height,
  a verifier or enforcement.

The blocks are the alternate low-difficulty mainnet chain of mining_mainnet.py.
No transaction is created.
"""

import json
import os

from test_framework.blocktools import DIFF_1_N_BITS, create_coinbase
from test_framework.messages import CBlock, SEQUENCE_FINAL
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal

COINBASE_SCRIPT_PUBKEY = "76a914eadbac7f36c37e39361168b7aaee3cb24a25312d88ac"
QSAVE_BIT = 27
INT_MAX = 2147483647
REFUSED = "is refused on mainnet; no QSAVE profile may be loaded on mainnet in this release"


class QSAVEMainnetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = ""  # main

    def mine(self, height, prev_hash, blocks, node, version=0x20000000):
        block = CBlock()
        block.nVersion = version
        block.hashPrevBlock = int(prev_hash, 16)
        block.nTime = blocks['timestamps'][height - 1]
        block.nBits = DIFF_1_N_BITS
        block.nNonce = blocks['nonces'][height - 1]
        block.vtx = [create_coinbase(height=height, script_pubkey=bytes.fromhex(COINBASE_SCRIPT_PUBKEY), halving_period=210000)]
        block.vtx[0].nLockTime = 0
        block.vtx[0].vin[0].nSequence = SEQUENCE_FINAL
        block.hashMerkleRoot = block.calc_merkle_root()
        assert_equal(node.submitblock(block.serialize(with_witness=False).hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        return block.hash_hex

    def assert_nothing_active(self, node):
        assert_equal(node.getblockchaininfo()["chain"], "main")
        info = node.getqsaveinfo()
        assert_equal(info["enabled"], False)
        assert_equal(info["optional_spend_active"], False)
        assert_equal(info["mandatory_active"], False)
        assert_equal(info["optional_spend_height"], INT_MAX)
        assert_equal(info["mandatory_height"], INT_MAX)
        assert_equal(info["activation"]["status"], "no_profile")
        assert_equal(info["activation"]["mode"], "flag_height")
        assert "deployment_profile" not in info
        assert "recovery_template" not in info
        # Never-active deployments are not listed at all.
        assert "qsave" not in node.getdeploymentinfo()["deployments"]

    def run_test(self):
        node = self.nodes[0]
        node.stderr.seek(0)
        node.stderr.truncate()

        self.log.info("Fresh mainnet node: no profile, nothing in force")
        self.assert_nothing_active(node)

        self.log.info("One full signalling period of blocks: still nothing")
        path = os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data/mainnet_alt.json')
        with open(path) as f:
            blocks = json.load(f)
        prev_hash = node.getbestblockhash()
        for i in range(2015):
            prev_hash = self.mine(i + 1, prev_hash, blocks, node)
        assert_equal(node.getblockcount(), 2015)
        self.assert_nothing_active(node)

        self.log.info("Every argument that selects QSAVE is refused on mainnet")
        self.stop_node(0)
        for args, msg in [
            (["-qsaveprofile=main-stk1-v06"], "-qsaveprofile " + REFUSED),
            (["-qsaveprofile=custom-stk1-v06"], "-qsaveprofile " + REFUSED),
            (["-qsaveprofile=custom-stk1-v06", "-qsaveoptionalheight=1", "-qsavemandatoryheight=2", "-qsave=on"],
             "-qsaveprofile " + REFUSED),
            (["-qsaveprofile=regtest-recovery-v01"], "-qsaveprofile " + REFUSED),
            (["-qsaveprofile=signet-qsave-devnet-v01"], "-qsaveprofile " + REFUSED),
            (["-qsaveprofile=signet-qsave-devnet-v02"], "-qsaveprofile " + REFUSED),
            (["-qsaveprofile=regtest-qsave-lanes-v01"], "-qsaveprofile " + REFUSED),
            (["-qsaveprofile=regtest-qsave-default-v01"], "-qsaveprofile " + REFUSED),
            (["-qsaveoptionalheight=1"], "-qsaveoptionalheight " + REFUSED),
            (["-qsavemandatoryheight=1"], "-qsavemandatoryheight " + REFUSED),
            (["-qsaveactivation=signalled"], "-qsaveactivation " + REFUSED),
            (["-qsavetestdoubles=1"], "-qsavetestdoubles " + REFUSED),
            (["-qsavestarkverifier=1"], "-qsavestarkverifier " + REFUSED),
            # Integration: the switches of the carrier line and the seed lane,
            # and the registered line's registry options.
            (["-qsavecarrierkind=pair"], "-qsavecarrierkind " + REFUSED),
            (["-qsavecarrierkind=opreturn"], "-qsavecarrierkind " + REFUSED),
            (["-qsavepairplacement=later"], "-qsavepairplacement " + REFUSED),
            (["-qsavetestkeylane=1"], "-qsavetestkeylane " + REFUSED),
            (["-qsaveoptionalmode=relay"], "-qsaveoptionalmode " + REFUSED),
            (["-qsaveseedlane=1"], "-qsaveseedlane " + REFUSED),
            (["-qsaveregistry=registry.bin", "-qsaveregistryhash=" + "00" * 32],
             "no registered-route registry is pinned for the main chain"),
            (["-qsave=on"], "-qsave=on was set but no QSAVE profile loads on chain 'main'"),
            (["-qsave=required"], "-qsave=required requires a finite mandatory height"),
            (["-qsaveadvertise=1"], "-qsaveadvertise=1 is only valid with -qsave=required"),
            (["-qsavepeerrequire=1"], "-qsavepeerrequire=1 is only valid with -qsave=required"),
        ]:
            node.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("-vbparams is a regtest argument: on mainnet it changes nothing")
        self.start_node(0, extra_args=["-vbparams=qsave:0:9223372036854775807"])
        self.assert_nothing_active(node)
        self.restart_node(0, extra_args=["-qsave=off"])
        self.assert_nothing_active(node)
        self.restart_node(0)
        self.assert_nothing_active(node)


if __name__ == '__main__':
    QSAVEMainnetTest(__file__).main()
