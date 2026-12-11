#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: two conditions a node must meet before release.

On signet, a chain other than regtest:

1.   The wallet has no RPC that issues a QSAVE output or a QSAVE proof, on
     any chain, with or without a profile loaded: the RPCs of the
     removed STK1 wallet are gone. getqsavewalletinfo reports whether a
     profile is loaded and whether the mandatory stage applies to the next
     block.

2.   -qsave=on and -qsave=required refuse to start when no profile loads,
     including with the custom profile and explicit heights. A node that
     passed every argument check, loaded no profile and ran under 'required'
     would advertise the QSAVE service bit while enforcing nothing.
     A node that does load a profile under -qsave=required still advertises.
"""

import os

from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, write_registry
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

CHALLENGE = "51"
DEVNET_BASE = [f"-signetchallenge={CHALLENGE}", "-qsaveprofile=signet-qsave-devnet-v02"]
REMOVED_WALLET_RPCS = (
    "getnewqsaveaddress",
    "walletcreateqsaveproof",
    "walletprocessqsavepsbt",
    "qsavebackup",
    "qsaverestore",
    "qsaverecoverrecords",
    "exportqsaverecords",
    "importqsaverecords",
    "listqsaveutxos",
)
NODE_QSAVE_REQUIRED = "QSAVE_REQUIRED"


class QSAVEStopShipTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 2
        self.setup_clean_chain = True
        # node0: a signet with no QSAVE profile. node1: the development network.
        # The devnet profile needs a registered-route registry (setup_network).

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        global DEVNET_ARGS
        DEVNET_ARGS = DEVNET_BASE + write_registry(os.path.join(self.options.tmpdir, "registry-devnet.bin"),
                                                   make_registry(110, network_id=2, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894))
        self.extra_args = [[f"-signetchallenge={CHALLENGE}"], DEVNET_ARGS]
        self.setup_nodes()

    def run_test(self):
        plain, devnet = self.nodes

        self.log.info("1: the wallet RPCs of the removed STK1 wallet do not exist, on either chain")
        assert_equal(plain.getqsaveinfo()["enabled"], False)
        assert_equal(devnet.getqsaveinfo()["enabled"], True)
        assert_equal(devnet.getqsaveinfo()["mandatory_active"], False)
        for node in (plain, devnet):
            listing = node.help()
            for name in REMOVED_WALLET_RPCS:
                assert name not in listing
                assert_raises_rpc_error(-32601, "Method not found", getattr(node, name))

        self.log.info("1: getqsavewalletinfo reports the profile and the stage, and nothing else")
        info = plain.getqsavewalletinfo()
        assert_equal(sorted(info), ["last_block_height", "mandatory_active_next_block", "qsave_profile_loaded"])
        assert_equal(info["qsave_profile_loaded"], False)
        assert_equal(info["mandatory_active_next_block"], False)
        info = devnet.getqsavewalletinfo()
        assert_equal(info["qsave_profile_loaded"], True)
        assert_equal(info["mandatory_active_next_block"], False)

        self.log.info("1: listqsavevulnerable works with no profile loaded; an empty wallet lists nothing")
        assert_equal(plain.listqsavevulnerable(), [])
        assert_equal(devnet.listqsavevulnerable(), [])

        self.log.info("2: on|required with no loadable profile refuses to start")
        self.stop_node(0)
        heights = ["-qsaveoptionalheight=1", "-qsavemandatoryheight=2"]
        base = [f"-signetchallenge={CHALLENGE}"]
        for args, msg in [
            (base + ["-qsave=on"], "-qsave=on was set but no QSAVE profile loads on chain 'signet'"),
            (base + ["-qsave=required"] + heights, "-qsaveoptionalheight/-qsavemandatoryheight may only be set on regtest"),
            # These are not profile names, with
            # or without enforcement asked for.
            (base + ["-qsave=required", "-qsaveprofile=custom-stk1-v06"], "Invalid -qsaveprofile value 'custom-stk1-v06'"),
            (base + ["-qsaveprofile=custom-stk1-v06"] + heights, "-qsaveoptionalheight/-qsavemandatoryheight may only be set on regtest"),
            (base + ["-qsaveprofile=custom-stk1-v06"], "Invalid -qsaveprofile value 'custom-stk1-v06'"),
            (base + ["-qsaveprofile=custom-stk1-v07"], "Invalid -qsaveprofile value 'custom-stk1-v07'"),
            (base + ["-qsave=on", "-qsaveprofile=signet-stk1-v06"], "Invalid -qsaveprofile value 'signet-stk1-v06'"),
            (base + ["-qsaveprofile=signet-stk1-v06"], "Invalid -qsaveprofile value 'signet-stk1-v06'"),
            (base + ["-qsaveprofile=testnet4-stk1-v06"], "Invalid -qsaveprofile value 'testnet4-stk1-v06'"),
            (base + ["-qsaveprofile=main-stk1-v06"], "Invalid -qsaveprofile value 'main-stk1-v06'"),
            (base + ["-qsave=required"], "-qsave=required requires a finite mandatory height"),
        ]:
            plain.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("2: without -qsave=on|required the same node starts, loads nothing and advertises nothing")
        self.start_node(0, extra_args=base)
        info = plain.getqsaveinfo()
        assert_equal(info["enabled"], False)
        assert_equal(info["advertise_required"], False)
        assert_equal(info["local_services_qsave_required"], False)
        assert NODE_QSAVE_REQUIRED not in plain.getnetworkinfo()["localservicesnames"]

        self.log.info("2: a node that loads a profile under -qsave=required advertises the bit")
        self.stop_node(1)
        self.start_node(1, extra_args=DEVNET_ARGS + ["-qsave=required"])
        info = devnet.getqsaveinfo()
        assert_equal(info["enabled"], True)
        assert_equal(info["advertise_required"], True)
        assert_equal(info["local_services_qsave_required"], True)
        assert NODE_QSAVE_REQUIRED in devnet.getnetworkinfo()["localservicesnames"]
        self.stop_node(1)


if __name__ == '__main__':
    QSAVEStopShipTest(__file__).main()
