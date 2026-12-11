#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: the registered route on the development network (a
custom signet with the devnet profile, signalled activation).

PROVISIONAL: the carrier is not yet fixed and may change; the two nodes run
the paired proof transaction. The parameter set (SLH-DSA-SHA2-128s) and the
height at which advance registration ends (110) are this test's values. Loopback only; the challenge is OP_TRUE.

Two connected nodes with the same registry. The chain is mined to the test
seed's first address, so every coinbase is a coin of that address.
  - the address is registered at height 105 (advance registration ends at
    110);
  - a second address is funded and registered at height 112 (after it);
  - at the mandatory height (120) a coin of the first address is spent with
    its SLH-DSA factor: the pair is admitted by one node, relayed to the
    other, mined, and both nodes are on the block;
  - negatives at the mandatory height, on both nodes: no factor; a signature
    over another transaction; the record mined after advance registration
    ends;
  - the seed lane (-qsaveseedlane=1): a coin of the first address spent with a
    seed proof, admitted, relayed and mined on both nodes; refused on both
    nodes with a proof honestly made for the same transaction from a record
    that names regtest.
Startup: the default signet, and a devnet started without its profile, still
refuse a registry; the devnet refuses a registry made for regtest.
"""
import os

from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.qsave_factor import (
    FACTOR_ID,
    FACTOR_VERSION,
    FAMILY,
    REGISTERED_LANE,
    SEED_LANE,
    attach_factors,
    derive_family_key,
    encode_factor,
    factor_messages,
    factor_tool,
    load_testtx_tool,
    proof_tx_for,
    sign_first_factor,
    spend_skeleton,
)
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, record_output, write_registry
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal

CHALLENGE = "51"
PROFILE = "signet-qsave-devnet-v02"
MANDATORY_HEIGHT = 120
CUTOFF = 110
MAXTRIES = 2000000000
FEE = 10_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
BAD = "qsave-registered-factor-invalid"
DEVNET_ARGS = [f"-signetchallenge={CHALLENGE}", f"-qsaveprofile={PROFILE}"]


class QSAVEDevnetRegisteredTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.rpc_timeout = 600

    def setup_network(self):
        d = self.options.tmpdir
        self.reg_args = write_registry(os.path.join(d, "registry-devnet.bin"),
                                       make_registry(CUTOFF, network_id=2, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894))
        self.regtest_reg_args = write_registry(os.path.join(d, "registry-regtest.bin"),
                                               make_registry(CUTOFF, network_id=3, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894))
        # The devnet profile carries the seed lanes and the paired
        # carrier by itself; no switch is given.
        self.node_args = DEVNET_ARGS + self.reg_args
        self.add_nodes(3, [self.node_args, self.node_args, []])
        self.start_node(0)
        self.start_node(1)
        self.connect_nodes(0, 1)

    def mine(self, n):
        self.generatetoaddress(self.nodes[0], n, self.addr, MAXTRIES, sync_fun=lambda: self.sync_blocks(self.nodes[:2]))

    def mine_to(self, height):
        self.mine(height - self.nodes[0].getblockcount())

    def coinbase(self, height):
        node = self.nodes[0]
        txid = node.getblock(node.getblockhash(height), 2)["tx"][0]["txid"]
        return txid, int(round(node.gettxout(txid, 0)["value"] * 100_000_000))

    def registration(self, index):
        args = dict(param_set=SLH_DSA_SHA2_128S, authority_profile=3, format=0x41, network=2,
                    family=FAMILY["p2wpkh"], account=0, change=0, index=index)
        reg = factor_tool(self, "reg-make", **args)
        reg["args"] = args
        return reg

    def factored(self, index, reg, outpoint, amount, fee=FEE, signature_for_fee=None):
        """A signed spend of one coin of address `index` with its factor, and its proof transaction.
        signature_for_fee: sign the message of the same spend with another fee instead (a negative)."""
        node = self.nodes[0]
        key = derive_family_key(self.tool, "p2wpkh", index)
        prevouts = [{"amount_sat": amount, "scriptpubkey": reg["script_pub_key"]}]
        skel = spend_skeleton("p2wpkh", key, [outpoint], amount, fee, RECIPIENT)
        signed_skel = skel if signature_for_fee is None else spend_skeleton("p2wpkh", key, [outpoint], amount, signature_for_fee, RECIPIENT)
        message = factor_messages(node, signed_skel, prevouts, REGISTERED_LANE, [reg["commitment_root"]])["messages"][0]
        sig = bytes.fromhex(factor_tool(self, "reg-sign", **reg["args"], factor_id=FACTOR_ID.hex(),
                                        factor_version=FACTOR_VERSION, message=message)["signature"])
        factor = encode_factor(bytes.fromhex(reg["record"]), bytes.fromhex(reg["commitment_blind"]),
                               bytes.fromhex(reg["source_proof"]), bytes.fromhex(reg["public_key"]), sig)
        tx, stack = attach_factors(node, skel, prevouts, REGISTERED_LANE, [reg["commitment_root"]], [factor])
        sign_first_factor(tx, "p2wpkh", key, amount)
        return tx, proof_tx_for(node, tx, stack)

    def run_test(self):
        node0, node1, node2 = self.nodes
        tool = self.tool = load_testtx_tool()
        key0 = tool.derive_key(tool.seed_from_test_mnemonic(), 0)
        self.addr = tool.address_for(key0, "tb")

        self.log.info("Startup: who may have a registry")
        for args, msg in [
            # The default signet.
            (self.reg_args, "no registered-route registry is pinned for the signet chain"),
            # A custom signet without the devnet profile.
            ([f"-signetchallenge={CHALLENGE}"] + self.reg_args, "no registered-route registry is pinned for the signet chain"),
            # The devnet with a registry made for regtest.
            (DEVNET_ARGS + self.regtest_reg_args, "the registry artifact is for another network"),
            # The pair carrier without the devnet profile.
            ([f"-signetchallenge={CHALLENGE}", "-qsavecarrierkind=pair"], "regtest and the development network only"),
        ]:
            node2.assert_start_raises_init_error(extra_args=args, expected_msg=msg, match=ErrorMatch.PARTIAL_REGEX)

        for node in (node0, node1):
            info = node.getqsaveinfo()
            assert_equal(info["carrier_kind"], "paired_proof_tx")
            assert_equal(info["activation"]["mode"], "signalled")
            assert_equal(info["deployment_profile"]["watermark_cutoff_height"], CUTOFF)
            assert_equal(node.getqsaveanchor()["registry_in_force"], True)
        assert_equal(node0.getqsaveinfo()["deployment_profile"], node1.getqsaveinfo()["deployment_profile"])

        regs = {0: self.registration(0), 1: self.registration(1)}
        assert_equal(regs[0]["script_pub_key"], tool.p2wpkh_script(key0).hex())

        self.log.info("Mine through lock-in to height 104; coinbases 1 to 4 are mature")
        self.mine_to(104)
        assert_equal(node0.getqsaveinfo()["optional_spend_active"], True)
        assert_equal(node0.getqsaveinfo()["mandatory_active"], False)

        def ordinary(cb_height, outputs):
            txid, amount = self.coinbase(cb_height)
            tx = CTransaction()
            tx.version = 2
            tx.vin = [CTxIn(COutPoint(int(txid, 16), 0), b"", 0xfffffffd)]
            tx.vout = outputs(amount)
            sign_first_factor(tx, "p2wpkh", key0, amount)
            return tx

        self.log.info("Register the first address at height 105; fund the second address")
        spk1 = bytes.fromhex(regs[1]["script_pub_key"])
        t1 = ordinary(1, lambda a: [CTxOut(a - FEE, bytes.fromhex(regs[0]["script_pub_key"])), record_output(bytes.fromhex(regs[0]["record"]))])
        t2 = ordinary(2, lambda a: [CTxOut(a - FEE, spk1)])
        for t in (t1, t2):
            node0.sendrawtransaction(t.serialize().hex())
        self.sync_mempools(self.nodes[:2])
        self.mine(1)
        assert_equal(node0.getblockcount(), 105)
        for node in (node0, node1):
            assert_equal(node.getqsaveanchor(regs[0]["record"])["height"], 105)
        fund1 = (t2.txid_hex, 0)
        fund1_amount = t2.vout[0].nValue

        self.log.info("Register the second address at height 112, after advance registration ends")
        self.mine_to(111)
        t3 = ordinary(3, lambda a: [CTxOut(a - FEE, bytes.fromhex(regs[0]["script_pub_key"])), record_output(bytes.fromhex(regs[1]["record"]))])
        node0.sendrawtransaction(t3.serialize().hex())
        self.sync_mempools(self.nodes[:2])
        self.mine(1)
        for node in (node0, node1):
            assert_equal(node.getqsaveanchor(regs[1]["record"])["anchored"], False)

        self.mine_to(MANDATORY_HEIGHT - 1)
        for node in (node0, node1):
            info = node.getqsaveinfo()
            assert_equal(info["activation"]["status"], "activated")
            assert_equal(info["mandatory_active"], True)

        cb4, amount4 = self.coinbase(4)
        cb5, amount5 = self.coinbase(5)

        self.log.info("Negatives, on both nodes")
        bare = spend_skeleton("p2wpkh", key0, [(cb4, 0)], amount4, FEE, RECIPIENT)
        sign_first_factor(bare, "p2wpkh", key0, amount4)
        wrong_tx, wrong_proof = self.factored(0, regs[0], (cb4, 0), amount4, signature_for_fee=FEE + 1)
        late_tx, late_proof = self.factored(1, regs[1], fund1, fund1_amount)
        for node in (node0, node1):
            res = node.testmempoolaccept([bare.serialize().hex()])[0]
            assert_equal((res["allowed"], res["reject-reason"]), (False, "qsave-recovery-record-missing"))
            res = node.testmempoolaccept([wrong_tx.serialize().hex(), wrong_proof.serialize().hex()])[0]
            assert_equal(res["reject-reason"], BAD)
            assert "step 6: signature" in res["reject-details"]
            res = node.testmempoolaccept([late_tx.serialize().hex(), late_proof.serialize().hex()])[0]
            assert_equal(res["reject-reason"], BAD)
            assert "step 5: record-not-anchored" in res["reject-details"]

        self.log.info("A registered coin spent with its SLH-DSA factor: admitted, relayed, mined, on both nodes")
        tx, proof = self.factored(0, regs[0], (cb4, 0), amount4)
        res = node0.submitpackage([tx.serialize().hex(), proof.serialize().hex()], 0)
        assert_equal(res["package_msg"], "success")
        self.sync_mempools(self.nodes[:2])
        assert tx.txid_hex in node1.getrawmempool()
        assert proof.txid_hex in node1.getrawmempool()
        self.mine(1)
        assert_equal(node0.getblockcount(), MANDATORY_HEIGHT)
        for node in (node0, node1):
            block = node.getblock(node.getbestblockhash())
            assert tx.txid_hex in block["tx"]
            assert proof.txid_hex in block["tx"]
            assert_equal(node.gettxout(cb4, 0), None)
        assert_equal(node0.getbestblockhash(), node1.getbestblockhash())

        self.log.info("A second one in the next block, mined by the other node's template")
        tx, proof = self.factored(0, regs[0], (cb5, 0), amount5)
        assert_equal(node1.submitpackage([tx.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        self.sync_mempools(self.nodes[:2])
        self.mine(1)
        assert tx.txid_hex in node1.getblock(node1.getbestblockhash())["tx"]
        assert_equal(node0.getbestblockhash(), node1.getbestblockhash())

        self.log.info("The seed-derivation factor on the development network: a coin spent with a seed proof (one proof, minutes)")
        cb6, amount6 = self.coinbase(6)
        seed_args = dict(family=FAMILY["p2wpkh"], network=2, account=0, change=0, index=0)
        st = factor_tool(self, "seed-info", **seed_args)
        assert_equal(st["script_pub_key"], regs[0]["script_pub_key"])
        prevouts = [{"amount_sat": amount6, "scriptpubkey": st["script_pub_key"]}]
        skel = spend_skeleton("p2wpkh", key0, [(cb6, 0)], amount6, 100_000, RECIPIENT)

        def prove_and_carry(statement, args):
            ppih = factor_messages(node0, skel, prevouts, SEED_LANE["p2wpkh"], [statement["cx"]])["proof_public_inputs_hashes"][0]
            res = factor_tool(self, "seed-prove", **args, amount=amount6, ppih=ppih)
            self.log.info(f"  proof {res['proof_bytes']} bytes, proved in {res['prove_seconds']:.1f} s")
            t, stack = attach_factors(node0, skel, prevouts, SEED_LANE["p2wpkh"], [statement["cx"]], [bytes.fromhex(res["wire"])])
            sign_first_factor(t, "p2wpkh", key0, amount6)
            return t, proof_tx_for(node0, t, stack)

        self.log.info("Negative: a record that names regtest, honestly proved for this very transaction")
        # Off mainnet the coin type is 1 on every network, so the script is the same one.
        regtest_args = dict(seed_args, network=3)
        st_regtest = factor_tool(self, "seed-info", **regtest_args)
        assert_equal(st_regtest["script_pub_key"], st["script_pub_key"])
        bad_tx, bad_proof = prove_and_carry(st_regtest, regtest_args)
        for node in (node0, node1):
            r = node.testmempoolaccept([bad_tx.serialize().hex(), bad_proof.serialize().hex()])[0]
            assert_equal((r["allowed"], r["reject-reason"]), (False, "qsave-proof-invalid"))

        self.log.info("Positive: the devnet record, proved for the same transaction")
        tx, proof = prove_and_carry(st, seed_args)
        assert_equal(node0.submitpackage([tx.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        self.sync_mempools(self.nodes[:2])
        self.mine(1)
        for node in (node0, node1):
            assert tx.txid_hex in node.getblock(node.getbestblockhash())["tx"]
            assert_equal(node.gettxout(cb6, 0), None)
        assert_equal(node0.getbestblockhash(), node1.getbestblockhash())


if __name__ == '__main__':
    QSAVEDevnetRegisteredTest(__file__).main()
