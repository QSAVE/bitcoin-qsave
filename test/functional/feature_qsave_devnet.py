#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The QSAVE development network: a custom signet with the profile
signet-qsave-devnet-v02. The profile is built on the real lanes only (the
registered route, the seed proof, the paired carrier) and needs a
registered-route registry; the first devnet profile and -qsavetestdoubles are
withdrawn.

A miner node and a second validating node, both on loopback, on a signet whose
challenge is OP_TRUE. The miner mines through signalling, lock-in, the
optional height and the mandatory height. All values are the test values of
QSAVEDevnet in src/kernel/chainparams.h; none is a proposal for mainnet.

Covered:
- startup refusals: the default signet, no registry, the withdrawn profile
  and switch, height and mode overrides;
- signalling states at the period boundaries, on both nodes;
- before enforcement, the test tool refuses to build a redirection;
- at the mandatory height an ordinary spend is refused with
  qsave-recovery-record-missing on both nodes;
- a redirection built by the test tool from the public test seed is accepted,
  relays to the second node under default relay policy, and is mined;
- a recovery output made in the optional window cannot be spent there
  without a release record (mempool on both nodes, and a block). On a chain
  that does not enforce, the property stays (documented, not fixed).
"""

import importlib.util
import os

from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, write_registry
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, assert_raises_rpc_error

CHALLENGE = "51"  # OP_TRUE: anyone can mine. For a local network only.
PROFILE = "signet-qsave-devnet-v02"
PERIOD = 20
OPTIONAL_HEIGHT = 60
MANDATORY_HEIGHT = 120
MAXTRIES = 2000000000
QSAVE_BIT = 27

CUTOFF = 110  # the height at which advance registration ends: a test value

DEVNET_BASE = [f"-signetchallenge={CHALLENGE}", f"-qsaveprofile={PROFILE}"]


def load_testtx():
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                        "..", "..", "contrib", "qsave-devnet", "qsave_testtx.py")
    spec = importlib.util.spec_from_file_location("qsave_testtx", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class QSAVEDevnetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.rpc_timeout = 600

    def setup_network(self):
        reg = write_registry(os.path.join(self.options.tmpdir, "registry-devnet.bin"),
                             make_registry(CUTOFF, network_id=2, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894))
        self.devnet_args = DEVNET_BASE + reg
        self.add_nodes(3, [self.devnet_args, self.devnet_args, []])
        self.start_node(0)
        self.start_node(1)
        self.connect_nodes(0, 1)

    def mine(self, n):
        self.generatetoaddress(self.nodes[0], n, self.addr, MAXTRIES, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))

    def mine_to(self, height):
        self.mine(height - self.nodes[0].getblockcount())
        assert_equal(self.nodes[0].getblockcount(), height)

    def coinbase_of(self, height):
        node = self.nodes[0]
        return node.getblock(node.getblockhash(height), 2)["tx"][0]["txid"]

    def assert_stage(self, *, status, optional, mandatory, bip9=None):
        for node in self.nodes[:2]:
            info = node.getqsaveinfo()
            assert_equal(info["activation"]["mode"], "signalled")
            assert_equal(info["activation"]["status"], status)
            assert_equal(info["activation"]["test_doubles"], False)
            assert_equal(info["optional_spend_active"], optional)
            assert_equal(info["mandatory_active"], mandatory)
            if bip9 is not None:
                assert_equal(node.getdeploymentinfo()["deployments"]["qsave"]["bip9"]["status_next"], bip9)

    def ordinary_spend(self, txid, key, amount):
        """An ordinary signed P2WPKH spend back to the same key: no second factor."""
        tt = self.tt
        tx = tt.build_factor_skeleton([{"txid": txid, "vout": 0}], [(amount - 1000, tt.p2wpkh_script(key))])
        tt.sign_p2wpkh(tx, 0, key, amount)
        return tx.serialize().hex()

    def run_test(self):
        node0, node1, node2 = self.nodes
        tt = self.tt = load_testtx()
        key = tt.derive_key(tt.seed_from_test_mnemonic(), 0)
        self.addr = tt.address_for(key, "tb")

        self.log.info("Startup refusals")
        for args, msg in [
            ([f"-qsaveprofile={PROFILE}"],
             "needs a custom -signetchallenge; it is refused on the default signet"),
            (DEVNET_BASE,
             f"-qsaveprofile={PROFILE} was selected but the profile did not load. It needs a registered-route registry"),
            (self.devnet_args + ["-qsavetestdoubles=1"],
             "-qsavetestdoubles has been removed"),
            (self.devnet_args + ["-qsavepairplacement=later"],
             f"-qsavepairplacement=later cannot be combined with -qsaveprofile={PROFILE}: its proof transaction is immediately after its spend"),
            ([f"-signetchallenge={CHALLENGE}", "-qsaveprofile=signet-qsave-devnet-v01"],
             "-qsaveprofile=signet-qsave-devnet-v01 has been withdrawn"),
            (self.devnet_args + ["-qsaveoptionalheight=5"],
             "-qsaveoptionalheight/-qsavemandatoryheight may only be set on regtest"),
            (self.devnet_args + ["-qsavemandatoryheight=5"],
             "-qsaveoptionalheight/-qsavemandatoryheight may only be set on regtest"),
            (self.devnet_args + ["-qsaveactivation=flag_height"],
             "-qsaveactivation may only be set on regtest"),
            ([f"-signetchallenge={CHALLENGE}", "-qsave=on"],
             "-qsave=on was set but no QSAVE profile loads on chain 'signet'"),
        ]:
            node2.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)

        self.log.info("The profile and its test values, as both nodes report them")
        for node in (node0, node1):
            info = node.getqsaveinfo()
            assert_equal(info["enabled"], True)
            # The real lanes only: registered route 8, seed families 9 to 11.
            assert_equal([p["proof_system_id"] for p in info["proof_systems"]], [8, 9, 10, 11, 12])
            assert_equal(info["carrier_kind"], "paired_proof_tx")
            assert_equal(info["optional_spend_height"], OPTIONAL_HEIGHT)
            assert_equal(info["mandatory_height"], MANDATORY_HEIGHT)
            assert_equal(info["activation"]["period"], PERIOD)
            assert_equal(info["activation"]["threshold"], 16)
            assert_equal(info["activation"]["bit"], QSAVE_BIT)
            assert_equal(info["deployment_profile"]["optional_height"], OPTIONAL_HEIGHT)
            assert_equal(info["deployment_profile"]["enforcement_height"], MANDATORY_HEIGHT)
        assert_equal(node0.getqsaveinfo()["deployment_profile"], node1.getqsaveinfo()["deployment_profile"])
        assert_equal(node0.getqsaveinfo()["recovery_template"], node1.getqsaveinfo()["recovery_template"])

        self.log.info("Signalling: defined, started, locked in")
        self.mine_to(PERIOD - 1)
        self.assert_stage(status="undecided", optional=False, mandatory=False, bip9="started")
        self.mine_to(2 * PERIOD - 1)
        assert node0.getblockheader(node0.getbestblockhash())["version"] & (1 << QSAVE_BIT)
        self.assert_stage(status="undecided", optional=False, mandatory=False, bip9="locked_in")
        self.mine_to(OPTIONAL_HEIGHT - 2)
        self.assert_stage(status="undecided", optional=False, mandatory=False, bip9="locked_in")

        self.log.info("Optional height")
        self.mine_to(OPTIONAL_HEIGHT - 1)
        self.assert_stage(status="activated", optional=True, mandatory=False, bip9="active")

        self.log.info("Before enforcement: the tool refuses to redirect")
        self.mine_to(102)
        cb1, cb2, cb3 = self.coinbase_of(1), self.coinbase_of(2), self.coinbase_of(3)
        amount = int(round(node0.gettxout(cb1, 0)["value"] * 100_000_000))
        try:
            tt.redirect_for_seed_utxo(node0, cb1, 0, 0)
            raise AssertionError("the tool built a redirection before enforcement")
        except tt.ToolError as e:
            assert "refusing to build a redirection" in str(e)
        # An ordinary spend is valid here.
        ordinary = self.ordinary_spend(cb2, key, amount)
        assert_equal(node0.testmempoolaccept([ordinary])[0]["allowed"], True)

        self.log.info("In the optional window a recovery output needs a release record")
        early = tt.redirect_for_seed_utxo(node0, cb1, 0, 0, allow_inactive=True)
        early_txid = node0.sendrawtransaction(early.serialize().hex())
        self.mine(1)
        assert early_txid in node0.getblock(node0.getbestblockhash())["tx"]
        info = node0.getqsaveinfo()
        src = {"txid": cb1, "vout": 0, "amount": amount, "spk": tt.p2wpkh_script(key), "coinbase": True,
               "base_type": tt.BASE_TYPE_P2WPKH, "path_kind": tt.PATH_MARKER, "executed_path": b""}
        _, recovery_script, _ = tt.build_redirect(info, src, fee=amount - early.vout[0].nValue)
        take = CTransaction()
        take.vin = [CTxIn(COutPoint(int(early_txid, 16), 0))]
        take.vout = [CTxOut(early.vout[0].nValue - 1000, CScript(bytes.fromhex("0014" + "11" * 20)))]
        take.wit.vtxinwit = [CTxInWitness()]
        take.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", recovery_script]
        # No key, no proof: the owner limb is a bare OP_1. The release rule
        # applies from the optional height, on both nodes and in a block.
        for node in (node0, node1):
            res = node.testmempoolaccept([take.serialize().hex()])[0]
            assert_equal((res["allowed"], res["reject-reason"]), (False, "qsave-release-record-missing"))
        tip = node0.getbestblockhash()
        assert_raises_rpc_error(-25, "qsave-release-record-missing", node0.generateblock, self.addr, [take.serialize().hex()], called_by_framework=True)
        assert_equal(node0.getbestblockhash(), tip)

        self.log.info("Mandatory height: an ordinary spend must redirect")
        self.mine_to(MANDATORY_HEIGHT - 2)
        self.assert_stage(status="activated", optional=True, mandatory=False, bip9="active")
        self.mine_to(MANDATORY_HEIGHT - 1)
        self.assert_stage(status="activated", optional=True, mandatory=True, bip9="active")
        for node in (node0, node1):
            res = node.testmempoolaccept([ordinary])[0]
            assert_equal(res["allowed"], False)
            assert_equal(res["reject-reason"], "qsave-recovery-record-missing")
        # The same take of the early recovery output, now that the rule is in
        # force: it needs a release record.
        res = node0.testmempoolaccept([take.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-release-record-missing")

        self.log.info("A redirection from the test tool is accepted, relayed and mined")
        redirect = tt.redirect_for_seed_utxo(node0, cb2, 0, 0)
        for node in (node0, node1):
            assert_equal(node.testmempoolaccept([redirect.serialize().hex()])[0]["allowed"], True)
        redirect_txid = node0.sendrawtransaction(redirect.serialize().hex())
        self.sync_mempools(self.nodes[:2])
        self.mine(1)
        assert_equal(node0.getblockcount(), MANDATORY_HEIGHT)
        for node in (node0, node1):
            assert redirect_txid in node.getblock(node.getbestblockhash())["tx"]

        self.log.info("Negative: a redirection that keeps change is refused")
        src3 = tt.p2wpkh_source_from_node(node0, cb3, 0, key)
        bad, _, _ = tt.build_redirect(node0.getqsaveinfo(), src3, fee=1000,
                                      sign=lambda tx: tt.sign_p2wpkh(tx, 0, key, src3["amount"]),
                                      extra_output=CTxOut(5000, CScript(tt.p2wpkh_script(key))))
        res = node0.testmempoolaccept([bad.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-recovery-forbidden-output")

        self.log.info("Both nodes agree on the tip past enforcement")
        self.mine(5)
        assert_equal(node0.getbestblockhash(), node1.getbestblockhash())
        assert_equal(node1.getblockcount(), MANDATORY_HEIGHT + 5)

        self.log.info("Block templates: the rule is optional for mining software")
        tmpl = node0.getblocktemplate({"rules": ["signet", "segwit"]})
        assert "qsave" in tmpl["rules"]
        assert "!qsave" not in tmpl["rules"]
        assert_equal(tmpl["height"], MANDATORY_HEIGHT + 6)
        assert_equal(node0.getblocktemplate({"rules": ["signet", "segwit", "qsave"]})["rules"], tmpl["rules"])


if __name__ == '__main__':
    QSAVEDevnetTest(__file__).main()
