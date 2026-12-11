#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: a registered coin spent in the mandatory window with an
SLH-DSA signature as its second factor, through a block and the mempool.

PROVISIONAL: the BIP drafts do not yet fix the carrier; it may change. The node runs the paired proof
transaction (-qsavecarrierkind=pair); the factor bytes are the proof payload
of the bundle in the proof transaction's witness.

The parameter set is SLH-DSA-SHA2-128s. That is this test's choice: the
parameter set is not decided, and it is a registry value.

Every key is from the public BIP39 test mnemonic. The first factor (the ECDSA
signature) is made here in Python; the registration and the SLH-DSA signature
are made by build/bin/test_qsave_factor, the tree's own wallet-side code.

One node. Registry: advance registration ends at height 112 (inclusive), gap 6. Mandatory height 120.

Positive:
  - a P2WPKH coin whose record was mined at height 110 is spent at the
    mandatory height with its factor; the block is accepted; the same for a
    second coin through the mempool (submitpackage) and a mined template;
  - one transaction with two registered inputs, one factor each.
Negative, each through submitblock and testmempoolaccept unless said:
  - no factor at all: rejected exactly as the base rule says, and the same
    coin redirected to recovery is accepted;
  - a signature over another transaction;
  - a record mined after advance registration ends;
  - a record never mined;
  - a key that is not the registered one;
  - a registration under another parameter set (128f) than the registry's;
  - a factor made for another input of the same transaction;
  - a factor replayed in a second transaction.
"""
import os

from test_framework.qsave_factor import (
    FACTOR_ID,
    FACTOR_VERSION,
    FAMILY,
    REGISTERED_LANE,
    attach_factors,
    block_accepted,
    block_rejected,
    derive_family_key,
    encode_factor,
    factor_messages,
    factor_tool,
    family_script,
    load_testtx_tool,
    mempool_rejected,
    proof_tx_for,
    s_complemented,
    sealed,
    sign_first_factor,
    spend_skeleton,
)
from test_framework.qsave_registered import SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128S, make_registry, record_output, write_registry
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 112
MANDATORY_HEIGHT = 120
FUND = 100_000_000
FEE = 100_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
BAD = "qsave-registered-factor-invalid"


class QSAVERegisteredSpendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def add_options(self, parser):
        parser.add_argument("--lanes-profile", dest="lanes_profile", action="store_true",
                            help="run on -qsaveprofile=regtest-qsave-lanes-v01 (the same lanes as the regtest default; it refuses to load without a registry)")

    def setup_network(self):
        self.add_nodes(1)
        # 128s worst case is 3,894 compressions; the loader refuses less.
        self.art = make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894)
        self.reg_args = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), self.art)
        self.node_args = self.reg_args + ["-qsavecarrierkind=pair", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        if self.options.lanes_profile:
            self.node_args.append("-qsaveprofile=regtest-qsave-lanes-v01")
        self.start_node(0, self.node_args)

    # ---- the second factor -------------------------------------------------

    def registration(self, index, param_set=SLH_DSA_SHA2_128S, fmt=0x41, kind="p2wpkh"):
        args = dict(param_set=param_set, authority_profile=3, format=fmt, network=3,
                    family=FAMILY[kind], account=0, change=0, index=index)
        reg = factor_tool(self, "reg-make", **args)
        reg["args"] = args
        reg["kind"] = kind
        return reg

    def slh_sign(self, reg, message_hex):
        return bytes.fromhex(factor_tool(self, "reg-sign", **reg["args"], factor_id=FACTOR_ID.hex(),
                                         factor_version=FACTOR_VERSION, message=message_hex)["signature"])

    def factor(self, reg, signature, *, key_from=None):
        """The factor bytes: `reg`'s record, blind and source proof, with the
        public key of `key_from` (default: `reg` itself) and `signature`."""
        pk = bytes.fromhex((key_from or reg)["public_key"])
        return encode_factor(bytes.fromhex(reg["record"]), bytes.fromhex(reg["commitment_blind"]),
                             bytes.fromhex(reg["source_proof"]), pk, signature)

    def prevouts(self, reg, n=1):
        return [{"amount_sat": FUND, "scriptpubkey": reg["script_pub_key"]}] * n

    def honest(self, index, reg, outpoints, fee=FEE):
        """A fully signed spend of `outpoints` (all at address `index`) and its proof transaction."""
        node = self.nodes[0]
        kind = reg.get("kind", "p2wpkh")
        key = derive_family_key(self.tool, kind, index)
        skel = spend_skeleton(kind, key, outpoints, FUND, fee, RECIPIENT)
        commits = [reg["commitment_root"]] * len(outpoints)
        # The message binds the spend's txid: the factor is made over the signed spend.
        skel = sealed(node, skel, self.prevouts(reg, len(outpoints)), REGISTERED_LANE, commits, kind, key, FUND)
        msgs = factor_messages(node, skel, self.prevouts(reg, len(outpoints)), REGISTERED_LANE, commits)
        factors = [self.factor(reg, self.slh_sign(reg, m)) for m in msgs["messages"]]
        tx, stack = attach_factors(node, skel, self.prevouts(reg, len(outpoints)), REGISTERED_LANE, commits, factors)
        sign_first_factor(tx, kind, key, FUND)
        return tx, proof_tx_for(node, tx, stack), msgs, factors

    def with_factors(self, index, reg, outpoints, factors, fee=FEE, commits=None):
        """The same spend carrying `factors` as given (for negatives)."""
        node = self.nodes[0]
        key = derive_family_key(self.tool, "p2wpkh", index)
        skel = spend_skeleton("p2wpkh", key, outpoints, FUND, fee, RECIPIENT)
        commits = commits or [reg["commitment_root"]] * len(outpoints)
        tx, stack = attach_factors(node, skel, self.prevouts(reg, len(outpoints)), REGISTERED_LANE, commits, factors)
        sign_first_factor(tx, "p2wpkh", key, FUND)
        return tx, proof_tx_for(node, tx, stack)

    def refused(self, pair, detail):
        """Refused in a block and by the mempool, with the registered reason
        and the verifier's step in the debug text."""
        node = self.nodes[0]
        with node.assert_debug_log([detail]):
            block_rejected(node, list(pair), BAD)
        entry = mempool_rejected(node, list(pair), BAD)
        self.log.info(f"    {entry.get('reject-details', '')}")
        assert detail in entry.get("reject-details", ""), entry

    # ---- the test ------------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        self.tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)

        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        if self.options.lanes_profile:
            assert_equal([p["proof_system_id"] for p in node.getqsaveinfo()["proof_systems"]], [8, 9, 10, 11, 12])
        anchor_info = node.getqsaveanchor()
        assert_equal(anchor_info["registry_in_force"], True)
        assert_equal(anchor_info["cutoff_height"], CUTOFF)

        self.log.info("Registrations from the public test seed")
        # index: 0 positive (three coins); 1 record after advance registration ends; 2 record never mined;
        # 3 a key that is not registered for coin 0; 4 registered under 128f; 5 two-input.
        regs = {i: self.registration(i) for i in (0, 1, 2, 3, 5)}
        regs[4] = self.registration(4, param_set=SLH_DSA_SHA2_128F)
        # Other families and the checkable record format.
        regs[10] = self.registration(10, kind="p2pkh")
        regs[11] = self.registration(11, kind="p2sh")
        regs[12] = self.registration(12, fmt=0x43)
        assert_equal(len(regs[12]["record"]) // 2, 80)
        # The address the C++ registration derives is the one the Python tool derives.
        for i, reg in regs.items():
            assert_equal(reg["script_pub_key"], family_script(reg["kind"], derive_family_key(self.tool, reg["kind"], i)).hex())
        assert_equal(regs[0]["script_pub_key"], self.tool.p2wpkh_script(self.tool.derive_key(self.tool.seed_from_test_mnemonic(), 0)).hex())

        self.log.info("Fund the addresses")
        coins = {}
        for i, count in ((0, 6), (1, 1), (2, 1), (4, 1), (5, 2), (10, 1), (11, 1), (12, 1)):
            coins[i] = []
            for _ in range(count):
                f = wallet.send_to(from_node=node, scriptPubKey=bytes.fromhex(regs[i]["script_pub_key"]), amount=FUND)
                coins[i].append((f["txid"], f["sent_vout"]))
        self.generate(wallet, 1, sync_fun=self.no_op)

        self.log.info("Records before advance registration ends, and one after it")
        def mine_records(indexes):
            txs = []
            for i in indexes:
                tx = wallet.create_self_transfer()["tx"]
                tx.vout.append(record_output(bytes.fromhex(regs[i]["record"])))
                txs.append(tx.serialize().hex())
            self.generateblock(node, output=wallet.get_address(), transactions=txs, sync_fun=self.no_op)
        self.generate(wallet, 110 - 1 - node.getblockcount(), sync_fun=self.no_op)
        mine_records([0, 4, 5, 10, 11, 12])  # height 110
        assert_equal(node.getblockcount(), 110)
        self.generate(wallet, CUTOFF - node.getblockcount(), sync_fun=self.no_op)
        mine_records([1])  # height 113: after advance registration ends
        assert_equal(node.getblockcount(), CUTOFF + 1)
        for i, want in ((0, True), (4, True), (5, True), (1, False), (2, False)):
            assert_equal(node.getqsaveanchor(regs[i]["record"])["anchored"], want)
        assert_equal(node.getqsaveanchor(regs[0]["record"])["height"], 110)

        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getblockcount(), MANDATORY_HEIGHT - 1)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)

        self.log.info("No factor: rejected as the base rule says; redirected to recovery: accepted")
        key0 = derive_family_key(self.tool, "p2wpkh", 0)
        bare = spend_skeleton("p2wpkh", key0, [coins[0][0]], FUND, FEE, RECIPIENT)
        sign_first_factor(bare, "p2wpkh", key0, FUND)
        block_rejected(node, [bare], "qsave-recovery-record-missing")
        mempool_rejected(node, [bare], "qsave-recovery-record-missing")
        redirect = self.tool.redirect_for_seed_utxo(node, coins[0][0][0], coins[0][0][1], 0)
        block_accepted(node, [redirect])
        assert_equal(node.gettxout(coins[0][0][0], coins[0][0][1]), None)

        self.log.info("A registered coin spent with its SLH-DSA factor: block accepted")
        tx, proof, msgs, factors = self.honest(0, regs[0], [coins[0][1]])
        self.log.info(f"  factor {len(factors[0])} bytes; spend weight {tx.get_weight()}; proof transaction weight {proof.get_weight()}")
        # Without its proof transaction the spend is not valid.
        block_rejected(node, [tx], "qsave-pair-proof-tx-missing")
        block_accepted(node, [tx, proof])
        assert_equal(node.gettxout(coins[0][1][0], coins[0][1][1]), None)
        assert node.gettxout(tx.txid_hex, 0) is not None

        self.log.info("The same through the mempool: package admitted, mined from the template")
        tx_m, proof_m, _, _ = self.honest(0, regs[0], [coins[0][2]])
        res = node.testmempoolaccept([tx_m.serialize().hex(), proof_m.serialize().hex()])
        assert_equal([r["allowed"] for r in res], [True, True])
        assert_equal(node.submitpackage([tx_m.serialize().hex(), proof_m.serialize().hex()], 0)["package_msg"], "success")
        assert tx_m.txid_hex in node.getrawmempool()
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert tx_m.txid_hex in node.getblock(mined)["tx"]
        assert proof_m.txid_hex in node.getblock(mined)["tx"]

        self.log.info("Registered P2PKH and P2SH-P2WPKH coins, and a checkable (format 0x43) record")
        for i in (10, 11, 12):
            assert_equal(node.getqsaveanchor(regs[i]["record"])["anchored"], True)
            txf, prooff, _, ff = self.honest(i, regs[i], coins[i])
            self.log.info(f"  {regs[i]['kind']}, record {len(regs[i]['record']) // 2} bytes: factor {len(ff[0])} bytes, spend weight {txf.get_weight()}")
            if regs[i]["kind"] == "p2pkh":
                # The factor signs a
                # message that binds the spend's txid. A third party changes
                # the S value of the P2PKH signature (another txid).
                changed = s_complemented(txf, 0)
                block_rejected(node, [changed, prooff], "qsave-pair-proof-tx-missing")
                repaired = proof_tx_for(node, changed, list(prooff.wit.vtxinwit[0].scriptWitness.stack))
                # (Blocks only: relay policy refuses a high S on its own.)
                # The descriptor's stated public inputs hash (over the message,
                # which binds the original txid) differs from the recomputed one.
                block_rejected(node, [changed, repaired], "malformed-qsave-bundle")
                # The bundle re-encoded for the changed spend, descriptor
                # recomputed, the same factor: the SLH-DSA signature is refused.
                rebuilt, rstack = attach_factors(node, changed, self.prevouts(regs[i]), REGISTERED_LANE, [regs[i]["commitment_root"]], ff)
                assert_equal(rebuilt.txid_hex, changed.txid_hex)
                block_rejected(node, [rebuilt, proof_tx_for(node, rebuilt, rstack)], BAD)
                self.log.info("  p2pkh: S-changed spend refused with the original proof transaction and re-paired")
            block_accepted(node, [txf, prooff])
            assert_equal(node.gettxout(coins[i][0][0], coins[i][0][1]), None)

        self.log.info("Two registered inputs in one transaction, one factor each")
        tx2, proof2, msgs2, factors2 = self.honest(5, regs[5], coins[5])
        assert msgs2["messages"][0] != msgs2["messages"][1]

        self.log.info("Negative: a factor made for another input of the same transaction")
        # Both inputs pay the same address, so each factor's record opens for
        # either input; what differs is the message, which names the input.
        swapped = self.with_factors(5, regs[5], coins[5], [factors2[1], factors2[0]])
        self.refused(swapped, "step 6: signature")
        same = self.with_factors(5, regs[5], coins[5], [factors2[0], factors2[0]])
        self.refused(same, "input 1, step 6: signature")
        block_accepted(node, [tx2, proof2])

        self.log.info("Negative: a signature over another transaction")
        # The factor of a spend paying FEE, carried by a spend of the same coin paying FEE + 1.
        _, _, _, factors_a = self.honest(0, regs[0], [coins[0][3]])
        other = self.with_factors(0, regs[0], [coins[0][3]], factors_a, fee=FEE + 1)
        self.refused(other, "step 6: signature")

        self.log.info("A package: no proof is verified before Phase A of every transaction of it is done")
        # The pair above, whose factor fails in Phase B, followed by a spend
        # of another coin that carries a carrier output and has no proof
        # transaction in the package. The package is refused for the second,
        # and the factor of the first is never looked at.
        lone_tx, _, _, _ = self.honest(1, regs[1], coins[1])
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["step 6: signature"]):
            res = node.testmempoolaccept([other[0].serialize().hex(), other[1].serialize().hex(), lone_tx.serialize().hex()])
        self.log.info(f"    {res}")
        reasons = {r["txid"]: r.get("reject-reason", r.get("package-error", "")) for r in res}
        assert all(not r.get("allowed", False) for r in res), res
        assert BAD not in reasons.values(), res
        assert_equal(reasons[lone_tx.txid_hex], "qsave-pair-proof-tx-missing")

        self.log.info("Negative: a factor replayed in a second transaction")
        # The whole factor of the spend mined above (coin 1 of address 0), for another coin of that address.
        replay = self.with_factors(0, regs[0], [coins[0][3]], factors)
        self.refused(replay, "step 6: signature")

        self.log.info("Negative: a record mined after advance registration ends")
        late_tx, late_proof, _, _ = self.honest(1, regs[1], coins[1])
        self.refused((late_tx, late_proof), "step 5: record-not-anchored")

        self.log.info("Negative: a record never mined")
        never_tx, never_proof, _, _ = self.honest(2, regs[2], coins[2])
        self.refused((never_tx, never_proof), "step 5: record-not-anchored")

        self.log.info("Negative: a key that is not the registered one")
        # Coin 0's record, blind and source proof, with the SLH-DSA key of index 3 and its valid signature.
        skel = spend_skeleton("p2wpkh", key0, [coins[0][3]], FUND, FEE, RECIPIENT)
        m = factor_messages(node, skel, self.prevouts(regs[0]), REGISTERED_LANE, [regs[0]["commitment_root"]])["messages"][0]
        stranger = self.factor(regs[0], self.slh_sign(regs[3], m), key_from=regs[3])
        self.refused(self.with_factors(0, regs[0], [coins[0][3]], [stranger]), "step 3: commitment-does-not-open")
        # Index 3's whole registration (never mined) offered for coin 0.
        own = self.factor(regs[3], self.slh_sign(regs[3], m))
        self.refused(self.with_factors(0, regs[0], [coins[0][3]], [own], commits=[regs[3]["commitment_root"]]),
                     "step 3: commitment-does-not-open")

        self.log.info("Negative: a registration under another parameter set than the registry's")
        key4 = derive_family_key(self.tool, "p2wpkh", 4)
        skel4 = spend_skeleton("p2wpkh", key4, coins[4], FUND, FEE, RECIPIENT)
        m4 = factor_messages(node, skel4, self.prevouts(regs[4]), REGISTERED_LANE, [regs[4]["commitment_root"]])["messages"][0]
        f4 = self.factor(regs[4], self.slh_sign(regs[4], m4))
        assert_equal(len(self.slh_sign(regs[4], m4)), 17088)
        self.refused(self.with_factors(4, regs[4], coins[4], [f4]), "step 1: signature-length")

        self.log.info("Negative: the claim names another commitment than the record's")
        skel = spend_skeleton("p2wpkh", key0, [coins[0][3]], FUND, FEE, RECIPIENT)
        wrong_commit = regs[5]["commitment_root"]
        m = factor_messages(node, skel, self.prevouts(regs[0]), REGISTERED_LANE, [wrong_commit])["messages"][0]
        f = self.factor(regs[0], self.slh_sign(regs[0], m))
        self.refused(self.with_factors(0, regs[0], [coins[0][3]], [f], commits=[wrong_commit]),
                     "claim commitment is not the record's commitment root")

        self.log.info("Negative: truncated and empty factors")
        _, _, _, good = self.honest(0, regs[0], [coins[0][3]])
        self.refused(self.with_factors(0, regs[0], [coins[0][3]], [good[0][:-1]]), "step 0: factor-truncated")
        self.refused(self.with_factors(0, regs[0], [coins[0][3]], [good[0] + b"\x00"]), "step 0: factor-trailing-bytes")

        self.log.info("After every refusal the coin is still spendable with its own factor")
        tx3, proof3, _, _ = self.honest(0, regs[0], [coins[0][3]])
        block_accepted(node, [tx3, proof3])

        self.log.info("Restart: the registry, the lane and the index come back; a spend is still accepted")
        self.restart_node(0, self.node_args)
        node = self.nodes[0]
        assert_equal(node.getqsaveanchor(regs[0]["record"])["anchored_on_disk"], True)
        tx4, proof4, _, _ = self.honest(0, regs[0], [coins[0][4]])
        block_accepted(node, [tx4, proof4])

        self.log.info("Reorganisation: the block with a registered spend is invalidated and reconsidered")
        tip = node.getbestblockhash()
        node.invalidateblock(tip)
        # The pair goes back to the mempool; among confirmed outputs the coin is unspent again.
        assert node.gettxout(coins[0][4][0], coins[0][4][1], False) is not None
        assert tx4.txid_hex in node.getrawmempool()
        node.reconsiderblock(tip)
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("Reorganisation that removes the anchor: the registered spend leaves the mempool")
        # The pair is admitted while its record
        # is anchored (height 110); then the block that anchored it is taken
        # off the chain. The coin itself was funded below 110 and still exists.
        tx5, proof5, _, _ = self.honest(0, regs[0], [coins[0][5]])
        assert_equal(node.submitpackage([tx5.serialize().hex(), proof5.serialize().hex()], 0)["package_msg"], "success")
        tip = node.getbestblockhash()
        anchor_block = node.getblockhash(110)
        node.invalidateblock(anchor_block)
        assert_equal(node.getblockcount(), 109)
        assert_equal(node.getqsaveanchor(regs[0]["record"])["anchored"], False)
        assert node.gettxout(coins[0][5][0], coins[0][5][1], True) is not None  # the coin is there
        mempool = node.getrawmempool()
        assert tx5.txid_hex not in mempool
        assert proof5.txid_hex not in mempool
        # A block template is built and passes the node's own validity check.
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert tx5.txid_hex not in [t["txid"] for t in tmpl["transactions"]]
        # The same pair offered again is refused: its record is not anchored.
        res = node.testmempoolaccept([tx5.serialize().hex(), proof5.serialize().hex()])[0]
        assert_equal(res["reject-reason"], BAD)
        assert "step 5: record-not-anchored" in res["reject-details"], res
        node.reconsiderblock(anchor_block)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getqsaveanchor(regs[0]["record"])["anchored"], True)


if __name__ == '__main__':
    QSAVERegisteredSpendTest(__file__).main()
