#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE operational startup configuration and getqsaveinfo observability (regtest).

Covers:

  (a) `bitcoind -regtest -qsave=required -qsaveprofile=regtest-qsave-default-v01
      -qsaveadvertise=1 -qsavepeerrequire=1 -qsaveoptionalheight=1
      -qsavemandatoryheight=N` starts and reports getqsaveinfo.enabled==true and
      mode=="required".
  (b) Local services include QSAVE_REQUIRED (getqsaveinfo.local_services_qsave_required
      and getnetworkinfo localservicesnames).
  (c) getqsaveinfo exposes the new operational fields with the documented shapes.
  (d) Invalid startup combinations fail with clear errors:
        -qsave=required -qsaveadvertise=0
        -qsave=on -qsaveadvertise=1
        -qsave=on -qsavepeerrequire=1

Everything uses only documented RPCs and the framework start/stop helpers.
"""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_equal,
)

# QSAVE: the regtest operational profile name selected by -qsaveprofile.
QSAVE_PROFILE = "regtest-qsave-default-v01"
# QSAVE: pin mandatory low so getqsaveinfo can report a finite mandatory height.
QSAVE_MANDATORY_HEIGHT = 120


class QSAVEActivationConfigTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        # QSAVE: full required configuration. advertise + peerrequire are valid only
        # with -qsave=required; the node must advertise NODE_QSAVE_REQUIRED.
        self.extra_args = [[
            "-qsave=required",
            f"-qsaveprofile={QSAVE_PROFILE}",
            "-qsaveadvertise=1",
            "-qsavepeerrequire=1",
            "-qsaveoptionalheight=1",
            f"-qsavemandatoryheight={QSAVE_MANDATORY_HEIGHT}",
        ]]

    def run_test(self):
        node = self.nodes[0]

        # (a) The node started under -qsave=required and reports the required mode.
        self.log.info("Checking getqsaveinfo reports enabled+required")
        info = node.getqsaveinfo()
        assert_equal(info["enabled"], True)
        assert_equal(info["mode"], "required")
        assert_equal(info["configured"], True)
        assert_equal(info["profile_name"], QSAVE_PROFILE)
        assert_equal(info["advertise_required"], True)
        assert_equal(info["require_peers"], True)
        assert_equal(info["mandatory_height"], QSAVE_MANDATORY_HEIGHT)
        assert_equal(info["optional_spend_height"], 1)

        # (b) Local services must include QSAVE_REQUIRED.
        self.log.info("Checking local services advertise QSAVE_REQUIRED")
        assert_equal(info["local_services_qsave_required"], True)
        netinfo = node.getnetworkinfo()
        assert "QSAVE_REQUIRED" in netinfo["localservicesnames"], (
            f"QSAVE_REQUIRED missing from localservicesnames: {netinfo['localservicesnames']!r}")

        # (c) The new observability fields exist with the documented types.
        self.log.info("Checking getqsaveinfo observability field shapes")
        assert isinstance(info["supported_auth_modes"], list)
        # getqsaveinfo.supported_auth_modes reports the resolved verifiers' capability
        # set. The regtest default has the seed lanes only when no registry is given.
        assert_equal(info["supported_auth_modes"], ["HD_WALLET_ROOT"])
        # The classes with no factor path under the regtest profile
        # (recomputed, enum-ascending). From the enforcement height a spend of
        # one takes the protective-recovery path; none is frozen and none is
        # skipped (the two bare classes are in scope).
        assert "mandatory_freeze_classes" not in info
        # The seed lanes take the key-hash classes and the Taproot key path.
        # P2PK has no factor (no verifier takes it) and every script class is
        # recovery-only.
        assert_equal(info["multisig_only_classes"], [])
        assert_equal(info["recovery_only_classes"], [
            "P2PK",
            "P2SH_LEGACY_SCRIPT",
            "P2WSH",
            "BARE_MULTISIG",
            "BARE_SCRIPT",
            "UNKNOWN_STANDARD",
            "UNKNOWN_NONSTANDARD",
            "P2SH_P2WSH",
        ])
        assert isinstance(info["wallet_qsave_available"], bool)
        # disabled_reason must NOT be present when enabled.
        assert "disabled_reason" not in info, (
            f"disabled_reason present while enabled: {info.get('disabled_reason')!r}")

        # (d) Invalid startup combinations must fail with clear errors. Restart the
        # node with each bad combination and assert the exact init error text.
        self.stop_node(0)

        self.log.info("Checking -qsave=required -qsaveadvertise=0 is rejected")
        node.assert_start_raises_init_error(
            extra_args=["-qsave=required", f"-qsaveprofile={QSAVE_PROFILE}",
                        "-qsaveadvertise=0"],
            expected_msg="QSAVE: -qsave=required cannot be combined with -qsaveadvertise=0",
            match=ErrorMatch.PARTIAL_REGEX,
        )

        self.log.info("Checking -qsave=on -qsaveadvertise=1 is rejected")
        node.assert_start_raises_init_error(
            extra_args=["-qsave=on", f"-qsaveprofile={QSAVE_PROFILE}",
                        "-qsaveadvertise=1"],
            expected_msg="QSAVE: -qsaveadvertise=1 is only valid with -qsave=required",
            match=ErrorMatch.PARTIAL_REGEX,
        )

        self.log.info("Checking -qsave=on -qsavepeerrequire=1 is rejected")
        node.assert_start_raises_init_error(
            extra_args=["-qsave=on", f"-qsaveprofile={QSAVE_PROFILE}",
                        "-qsavepeerrequire=1"],
            expected_msg="QSAVE: -qsavepeerrequire=1 is only valid with -qsave=required",
            match=ErrorMatch.PARTIAL_REGEX,
        )


if __name__ == '__main__':
    QSAVEActivationConfigTest(__file__).main()
