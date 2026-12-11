#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: the rules that are fixed in the shipping profiles.

The shipping profiles are the two built on the real lanes only:
regtest-qsave-lanes-v01 and the development network's profile. In them:
  - the carrier is the paired proof transaction; the OP_RETURN
    carrier cannot be selected;
  - a malformed proof in the optional window is invalid by
    consensus; the relay-only mode cannot be selected;
  - the registry's entries are SLH-DSA-SHA2-128s;
  - the pool's veto rule is option C and no other option.
    A pool control that allows the removal of a veto holder by the others
    (option A, either variant, alone or with C), the two-holder veto (option
    B), or veto holders with no option, is refused at startup.
(The profile loader's own refusal, with no parser in front of it, is checked in
qsave_integration_lane_tests/shipping_profile_rulings and
shipping_profile_veto_option_c_only.)

The regtest default, regtest-qsave-default-v01 (a regtest node with no
-qsaveprofile), is composed as the lanes profile is and takes the same fixed
values. It differs in one thing: it loads with no registry. Then it has the
seed lanes only, and recovery route 1 is pinned to a verifier that refuses
every release. The lanes profile still refuses to load without a registry.

The test profile regtest-recovery-v01 keeps the switches.
Loopback only.
"""
import os

from feature_qsave_recovery_entry import load_generator
from test_framework.key import ECKey
from test_framework.qsave_registered import SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128S, make_registry, tagged_hash, write_registry
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal

LANES = "-qsaveprofile=regtest-qsave-lanes-v01"
RECOVERY = "-qsaveprofile=regtest-recovery-v01"
DEFAULT = "-qsaveprofile=regtest-qsave-default-v01"
OPTION_C_ONLY = "option C only"
OPTION_A = "must not allow the removal of a veto holder by the others"
OWNER_ON = "must have owner_beats_pending on"


def member(label):
    """A holder's profile entry: a classical key and a Profile S key hash (any 32 bytes: nothing is signed here)."""
    key = ECKey()
    key.generate()
    return {"classical": key.get_pubkey().get_bytes().hex(), "pq_key_hash": (label.encode() + bytes(32))[:32].hex()}


def pool_control(gen, veto_fix, *, confirm=0, floor=0, effect_delay=0, owner=1):
    """A valid pool control: two 2-of-3 groups, a delay on each level, three veto holders."""
    return gen.encode_pool_control({
        "pq_entry": gen.POOL_PQ_ENTRY,
        "groups": [{"threshold": 2, "members": [member(f"primary-{i}") for i in range(3)]},
                   {"threshold": 2, "members": [member(f"backup-{i}") for i in range(3)]}],
        "levels": [{"groups": [0], "delay_blocks": 6}, {"groups": [1], "delay_blocks": 12}],
        "veto_holders": [member(f"veto-{i}") for i in range(3)],
        "veto_fix": veto_fix, "veto_confirm_blocks": confirm, "min_veto_holders": floor,
        "removal_effect_delay_blocks": effect_delay,
        "owner_beats_pending": owner,
        "profile_change_enabled": 0, "profile_change_groups": [], "profile_change_delay_blocks": 0,
        "rate_limit_sats": 0, "rate_window_blocks": 0,
    }).hex()


class QSAVEShippingProfileTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def setup_network(self):
        d = self.options.tmpdir
        self.reg = write_registry(os.path.join(d, "registry.bin"),
                                  make_registry(112, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894))
        self.reg_f = write_registry(os.path.join(d, "registry-128f.bin"),
                                    make_registry(112, parameter_set=SLH_DSA_SHA2_128F))
        self.add_nodes(2)
        self.start_node(0, self.reg + [LANES, "-qsavemandatoryheight=120"])

    def run_test(self):
        node = self.nodes[0]
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal([p["proof_system_id"] for p in info["proof_systems"]], [8, 9, 10, 11, 12])
        self.stop_node(0)

        self.log.info("Refused with a shipping profile")
        for args, msg in [
            (self.reg + [LANES, "-qsavecarrierkind=opreturn"],
             "-qsavecarrierkind=opreturn cannot be combined with -qsaveprofile=regtest-qsave-lanes-v01"),
            (self.reg + [LANES, "-qsaveoptionalmode=relay"],
             "-qsaveoptionalmode=relay cannot be combined with -qsaveprofile=regtest-qsave-lanes-v01"),
            (self.reg + [LANES, "-qsavepairplacement=later"],
             "-qsavepairplacement=later cannot be combined with -qsaveprofile=regtest-qsave-lanes-v01: its proof transaction is immediately after its spend"),
            (self.reg_f + [LANES],
             "takes a registry of SLH-DSA-SHA2-128s entries only"),
        ]:
            node.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("The pool's veto rule in a shipping profile is option C and nothing else")
        gen = load_generator()
        height = "-qsavemandatoryheight=120"
        # (veto_fix, values, the message). Every structure is valid as a pool
        # control: the test profile starts with each of them, below.
        controls = [
            ("veto holders and no option", pool_control(gen, 0), OPTION_C_ONLY, False),
            ("A, by certificate", pool_control(gen, 1, floor=2), OPTION_A, False),
            ("A by certificate, with C", pool_control(gen, 3, confirm=6, floor=2), OPTION_A, False),
            ("B, two holders", pool_control(gen, 4), OPTION_C_ONLY, False),
            ("A, recorded", pool_control(gen, 8, floor=2, effect_delay=3), OPTION_A, False),
            ("A recorded, with C", pool_control(gen, 10, confirm=6, floor=2, effect_delay=3), OPTION_A, False),
            ("C", pool_control(gen, 2, confirm=6), None, True),
            # Owner beats pending is on in a
            # shipping profile. The rows above have it on; this one is option
            # C with the switch off.
            ("C, owner_beats_pending off", pool_control(gen, 2, confirm=6, owner=0), OWNER_ON, False),
        ]
        for what, control_hex, msg, accepted in controls:
            args = self.reg + [LANES, height, f"-qsavepoolcontrol={control_hex}"]
            if accepted:
                self.log.info(f"  {what}: starts")
                self.start_node(0, args)
                assert_equal(node.getqsaverecoveryprofile()["pool_control"]["encoding"], control_hex)
                assert_equal(node.getqsaverecoveryprofile()["pool_control"]["owner_beats_pending"], 1)
                self.stop_node(0)
            else:
                self.log.info(f"  {what}: refused at startup")
                node.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)
        node.assert_start_raises_init_error(
            extra_args=self.reg + [LANES, height, "-qsavepoolcontrol=00ff00ff"],
            expected_msg="does not decode as a pool control structure", match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("The regtest default (no -qsaveprofile): the same lanes and fixed values, and it loads with no registry")
        other = self.nodes[1]
        guard = tagged_hash("QSAVE/v1/registered-route/release-verifier-id/no-registry", bytes(32)).hex()
        self.start_node(1, [])
        info = other.getqsaveinfo()
        assert_equal(info["profile_name"], "")
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal([p["proof_system_id"] for p in info["proof_systems"]], [9, 10, 11, 12])
        routes = other.getqsaverecoveryprofile()["routes"]
        assert_equal([r["route_number"] for r in routes], [1, 2])
        # With no control structure given, a shipping profile's has owner beats pending on.
        assert_equal(other.getqsaverecoveryprofile()["pool_control"]["owner_beats_pending"], 1)
        # Route 1 with no registry: the verifier that refuses every release.
        assert_equal(routes[0]["verifier_id"], guard)
        bare_hash = info["deployment_profile"]["deployment_profile_hash"]
        self.stop_node(1)
        # Its name given: the same profile.
        self.start_node(1, [DEFAULT])
        assert_equal(other.getqsaveinfo()["deployment_profile"]["deployment_profile_hash"], bare_hash)
        self.stop_node(1)
        # With a registry: the registered lane, and route 1 on its release verifier.
        self.start_node(1, self.reg)
        info = other.getqsaveinfo()
        assert_equal([p["proof_system_id"] for p in info["proof_systems"]], [8, 9, 10, 11, 12])
        assert info["deployment_profile"]["deployment_profile_hash"] != bare_hash
        routes_reg = other.getqsaverecoveryprofile()["routes"]
        assert routes_reg[0]["verifier_id"] != guard
        assert_equal(routes_reg[1]["verifier_id"], routes[1]["verifier_id"])
        self.stop_node(1)
        # It is not the lanes profile under another name.
        self.start_node(1, self.reg + [LANES])
        assert other.getqsaveinfo()["deployment_profile"]["deployment_profile_hash"] != info["deployment_profile"]["deployment_profile_hash"]
        self.stop_node(1)
        for args, msg in [
            (["-qsavecarrierkind=opreturn"],
             "-qsavecarrierkind=opreturn cannot be combined with -qsaveprofile=regtest-qsave-default-v01"),
            ([DEFAULT, "-qsavecarrierkind=opreturn"],
             "-qsavecarrierkind=opreturn cannot be combined with -qsaveprofile=regtest-qsave-default-v01"),
            (["-qsaveoptionalmode=relay"],
             "-qsaveoptionalmode=relay cannot be combined with -qsaveprofile=regtest-qsave-default-v01"),
            (["-qsavepairplacement=later"],
             "-qsavepairplacement=later cannot be combined with -qsaveprofile=regtest-qsave-default-v01: its proof transaction is immediately after its spend"),
            ([DEFAULT, "-qsavecarrierkind=pair", "-qsavepairplacement=later"],
             "-qsavepairplacement=later cannot be combined with -qsaveprofile=regtest-qsave-default-v01: its proof transaction is immediately after its spend"),
            (self.reg + ["-qsavepairplacement=later"],
             "-qsavepairplacement=later cannot be combined with -qsaveprofile=regtest-qsave-default-v01: its proof transaction is immediately after its spend"),
            # Removed options and withdrawn profile names: refused, never a silent no-op.
            (["-qsavetestkeylane"], "-qsavetestkeylane has been removed"),
            (["-qsavestarkverifier"], "-qsavestarkverifier has been removed"),
            (["-qsavestarkverifier=0"], "-qsavestarkverifier has been removed"),
            (["-qsaveprofile=regtest-stk1-v06"], "Invalid -qsaveprofile value 'regtest-stk1-v06'"),
            (["-qsaveprofile=regtest-stk1-v07"], "Invalid -qsaveprofile value 'regtest-stk1-v07'"),
            # The test profile has no proof system without a registry or the seed lane.
            ([RECOVERY], "It needs a registered-route registry"),
            (self.reg_f, "takes a registry of SLH-DSA-SHA2-128s entries only"),
            ([height, f"-qsavepoolcontrol={controls[0][1]}"], OPTION_C_ONLY),
            ([height, f"-qsavepoolcontrol={controls[1][1]}"], OPTION_A),
            ([height, f"-qsavepoolcontrol={controls[7][1]}"], OWNER_ON),
        ]:
            other.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)
        # The lanes profile still refuses to load without a registry.
        other.assert_start_raises_init_error(
            extra_args=[LANES], expected_msg="needs a registered-route registry in force", match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("The test profile keeps the switches (the second node, with no anchor table)")
        self.start_node(1, self.reg_f + [RECOVERY, "-qsavecarrierkind=opreturn", "-qsaveoptionalmode=relay"])
        assert_equal(other.getqsaveinfo()["carrier_kind"], "op_return")
        self.stop_node(1)
        self.start_node(1, self.reg_f + [RECOVERY, "-qsavecarrierkind=pair", "-qsavepairplacement=later"])
        assert_equal(other.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        assert_equal(other.getqsaveinfo()["pair_placement"], "later")
        self.stop_node(1)
        self.start_node(1, self.reg_f + ["-qsaveprofile=regtest-recovery-v01", "-qsavemandatoryheight=120"])
        # The test profile's own control structure keeps owner beats pending off.
        assert_equal(other.getqsaverecoveryprofile()["pool_control"]["owner_beats_pending"], 0)
        self.stop_node(1)
        for what, control_hex, _, _ in controls:
            self.log.info(f"  the test profile, {what}: starts")
            self.start_node(1, self.reg_f + [RECOVERY, height, f"-qsavepoolcontrol={control_hex}"])
            assert_equal(other.getqsaverecoveryprofile()["pool_control"]["encoding"], control_hex)
            self.stop_node(1)
        # The development network takes the same checks (node::IsShippingQSAVEProfileName;
        # qsave_integration_lane_tests); it runs on a signet and is not started here.


if __name__ == '__main__':
    QSAVEShippingProfileTest(__file__).main()
