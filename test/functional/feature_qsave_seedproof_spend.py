#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: a coin spent in the mandatory window with a real seed
proof as its second factor, for the three source families the seed proof
has a circuit for (P2WPKH, P2PKH, P2SH-P2WPKH).

PROVISIONAL: the BIP drafts do not yet fix the carrier; it may change. The node runs the paired proof
transaction (-qsavecarrierkind=pair) with the seed lane (-qsaveseedlane); the
proof is the proof payload of the bundle in the proof transaction's witness.

Every key is from the public BIP39 test mnemonic. The proofs are made by
build/bin/test_qsave_factor with the seed-proof prover. One proof
takes one to two minutes and about 4 GB; this test makes four.

Positive: each family's coin, spent with its proof, in an accepted block.
Negative (the P2WPKH proof unless said), through submitblock, and through
testmempoolaccept where the pair can be offered:
  - the proof of another transaction;
  - the proof of another address;
  - a proof whose record names another network (a fourth proof);
  - a proof of another family, under its own lane and under the coin's lane;
  - a truncated proof, and one with a changed byte;
  - a proof whose format byte says 8 (a relabelled format 9 proof: the tree
    has no format 8 prover);
  - the proof transaction separated from its spend.
"""
import os

from test_framework.qsave_factor import (
    FAMILY,
    SEED_LANE,
    attach_factors,
    block_accepted,
    block_rejected,
    derive_family_key,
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
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, write_registry
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

MANDATORY_HEIGHT = 120
FUND = 100_000_000
FEE = 100_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
BAD = "qsave-proof-invalid"
KINDS = ("p2wpkh", "p2pkh", "p2sh")


class QSAVESeedProofSpendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 600
        self.extra_args = [["-qsavecarrierkind=pair", "-qsaveseedlane=1", f"-qsavemandatoryheight={MANDATORY_HEIGHT}", "-debug=bench"]]

    def add_options(self, parser):
        parser.add_argument("--lanes-profile", dest="lanes_profile", action="store_true",
                            help="run on -qsaveprofile=regtest-qsave-lanes-v01 (the same lanes as the regtest default; it refuses to load without a registry)")

    def setup_network(self):
        self.add_nodes(1)
        args = list(self.extra_args[0])
        if self.options.lanes_profile:
            # The lanes-only profile needs a registry in force.
            art = make_registry(112, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894)
            args += write_registry(os.path.join(self.options.tmpdir, "registry.bin"), art) + ["-qsaveprofile=regtest-qsave-lanes-v01"]
        self.start_node(0, args)

    def statement(self, kind, index, network=3):
        args = dict(family=FAMILY[kind], network=network, account=0, change=0, index=index)
        info = factor_tool(self, "seed-info", **args)
        info["args"] = args
        return info

    def prevouts(self, st):
        return [{"amount_sat": FUND, "scriptpubkey": st["script_pub_key"]}]

    def skeleton(self, kind, index, outpoint, fee=FEE):
        return spend_skeleton(kind, derive_family_key(self.tool, kind, index), [outpoint], FUND, fee, RECIPIENT)

    def prove(self, kind, st, skel, lane=None):
        """A proof for `skel` (a spend of the statement's own coin). Returns the wire bytes."""
        node = self.nodes[0]
        lane = lane or SEED_LANE[kind]
        # The PPIH binds the spend's txid: the proof is made for the signed spend.
        skel = sealed(node, skel, self.prevouts(st), lane, [st["cx"]], kind,
                      derive_family_key(self.tool, kind, st["args"]["index"]), FUND)
        msgs = factor_messages(node, skel, self.prevouts(st), lane, [st["cx"]])
        res = factor_tool(self, "seed-prove", **st["args"], amount=FUND, ppih=msgs["proof_public_inputs_hashes"][0])
        self.log.info(f"    proof {res['proof_bytes']} bytes, wire {len(res['wire']) // 2} bytes, proved in {res['prove_seconds']:.1f} s")
        return bytes.fromhex(res["wire"])

    def carry(self, kind, index, st, skel, wire, lane=None, script=None):
        """`skel` signed, carrying `wire`, with its proof transaction."""
        node = self.nodes[0]
        prevouts = [{"amount_sat": FUND, "scriptpubkey": script or st["script_pub_key"]}]
        key = derive_family_key(self.tool, kind, index)
        # The descriptor binds the spend's txid, so the
        # bundle is made for the signed spend (signing is deterministic).
        signed = sealed(node, skel, prevouts, lane or SEED_LANE[kind], [st["cx"]], kind, key, FUND)
        tx, stack = attach_factors(node, signed, prevouts, lane or SEED_LANE[kind], [st["cx"]], [wire])
        assert_equal(tx.txid_hex, signed.txid_hex)
        return tx, proof_tx_for(node, tx, stack)

    def refused(self, pair, reason=BAD, mempool=True):
        node = self.nodes[0]
        block_rejected(node, list(pair), reason)
        if mempool:
            mempool_rejected(node, list(pair), reason)

    def run_test(self):
        node = self.nodes[0]
        self.tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        if self.options.lanes_profile:
            assert_equal([p["proof_system_id"] for p in node.getqsaveinfo()["proof_systems"]], [8, 9, 10, 11, 12])

        self.log.info("Statements from the public test seed; the scripts agree with an independent derivation")
        st = {kind: {i: self.statement(kind, i) for i in (0, 1)} for kind in KINDS}
        for kind in KINDS:
            for i in (0, 1):
                assert_equal(st[kind][i]["script_pub_key"], family_script(kind, derive_family_key(self.tool, kind, i)).hex())

        coins = {}
        for kind in KINDS:
            for i in (0, 1):
                f = wallet.send_to(from_node=node, scriptPubKey=bytes.fromhex(st[kind][i]["script_pub_key"]), amount=FUND)
                coins[(kind, i)] = (f["txid"], f["sent_vout"])
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)

        self.log.info("Without a factor each family's spend is rejected")
        for kind in KINDS:
            bare = self.skeleton(kind, 0, coins[(kind, 0)])
            sign_first_factor(bare, kind, derive_family_key(self.tool, kind, 0), FUND)
            block_rejected(node, [bare], "qsave-recovery-record-missing")

        proofs = {}
        pairs = {}
        for kind in KINDS:
            self.log.info(f"{kind}: prove")
            skel = self.skeleton(kind, 0, coins[(kind, 0)])
            proofs[kind] = self.prove(kind, st[kind][0], skel)
            pairs[kind] = self.carry(kind, 0, st[kind][0], skel, proofs[kind])
            tx, proof = pairs[kind]
            self.log.info(f"    spend weight {tx.get_weight()}, proof transaction weight {proof.get_weight()}")

        wire = proofs["p2wpkh"]
        st0 = st["p2wpkh"][0]
        skel0 = self.skeleton("p2wpkh", 0, coins[("p2wpkh", 0)])

        self.log.info("Negative: the proof of another transaction")
        other = self.skeleton("p2wpkh", 0, coins[("p2wpkh", 0)], fee=FEE + 1)
        self.refused(self.carry("p2wpkh", 0, st0, other, wire))

        self.log.info("Negative: the proof of another address")
        # Address 0's proof for address 1's coin, naming either commitment.
        skel1 = self.skeleton("p2wpkh", 1, coins[("p2wpkh", 1)])
        self.refused(self.carry("p2wpkh", 1, st["p2wpkh"][1], skel1, wire))
        self.refused(self.carry("p2wpkh", 1, st0, skel1, wire, script=st["p2wpkh"][1]["script_pub_key"]))

        self.log.info("Negative: a proof of another family")
        # The P2PKH proof for the P2WPKH coin, in the P2WPKH lane and in the P2PKH lane.
        self.refused(self.carry("p2wpkh", 0, st0, skel0, proofs["p2pkh"]))
        self.refused(self.carry("p2wpkh", 0, st0, skel0, proofs["p2pkh"], lane=SEED_LANE["p2pkh"]))
        # The P2WPKH proof for the P2PKH coin of the same index.
        skel_pkh = self.skeleton("p2pkh", 0, coins[("p2pkh", 0)])
        self.refused(self.carry("p2pkh", 0, st["p2pkh"][0], skel_pkh, wire))
        # The P2WPKH coin's own proof under the P2SH lane.
        self.refused(self.carry("p2wpkh", 0, st0, skel0, wire, lane=SEED_LANE["p2sh"]))

        self.log.info("Negative: truncated, and one byte changed")
        self.refused(self.carry("p2wpkh", 0, st0, skel0, wire[:-1]))
        self.refused(self.carry("p2wpkh", 0, st0, skel0, wire[:23]))
        self.refused(self.carry("p2wpkh", 0, st0, skel0, wire[:len(wire) // 2]))
        flipped = bytearray(wire)
        flipped[len(wire) // 2] ^= 0x01
        self.refused(self.carry("p2wpkh", 0, st0, skel0, bytes(flipped)))

        self.log.info("Negative: a proof labelled format 8")
        assert_equal(wire[20:24], b"QSP\x09")
        fmt8 = bytearray(wire)
        fmt8[23] = 0x08
        self.refused(self.carry("p2wpkh", 0, st0, skel0, bytes(fmt8)))

        self.log.info("Negative: a record that names another network (signet), proved for this transaction")
        st_signet = self.statement("p2wpkh", 0, network=2)
        # Off mainnet the coin type is 1 on every network, so the script is the same one.
        assert_equal(st_signet["script_pub_key"], st0["script_pub_key"])
        wire_signet = self.prove("p2wpkh", st_signet, skel0)
        self.refused(self.carry("p2wpkh", 0, st_signet, skel0, wire_signet))

        self.log.info("Negative: the proof transaction separated from its spend")
        tx, proof = pairs["p2wpkh"]
        block_rejected(node, [tx], "qsave-pair-proof-tx-missing")
        block_rejected(node, [proof], "bad-txns-inputs-missingorspent")
        block_rejected(node, [proof, tx], "qsave-pair-proof-tx-order")
        between_tx, between_proof = pairs["p2pkh"]
        block_rejected(node, [tx, between_tx, proof, between_proof], "qsave-pair-proof-tx-order")
        mempool_rejected(node, [tx], "qsave-pair-proof-tx-missing")

        self.log.info("Negative: the P2PKH spend with its S value changed")
        # The proof binds the spend's txid through its public inputs hash. A
        # third party changes the S value (another txid): refused with the
        # original proof transaction, and with one re-made for the new txid
        # from the same witness.
        tx, proof = pairs["p2pkh"]
        changed = s_complemented(tx, 0)
        block_rejected(node, [changed, proof], "qsave-pair-proof-tx-missing")
        block_rejected(node, [changed, proof_tx_for(node, changed, list(proof.wit.vtxinwit[0].scriptWitness.stack))], "malformed-qsave-bundle")
        # The bundle re-encoded for the changed spend (its descriptor's public
        # inputs hash recomputed, as anyone can), the same proof bytes: the
        # proof itself is refused.
        rebuilt, rstack = attach_factors(node, changed, self.prevouts(st["p2pkh"][0]), SEED_LANE["p2pkh"], [st["p2pkh"][0]["cx"]], [proofs["p2pkh"]])
        assert_equal(rebuilt.txid_hex, changed.txid_hex)
        self.refused((rebuilt, proof_tx_for(node, rebuilt, rstack)), mempool=False)

        self.log.info("Positive: each family's spend with its proof, in an accepted block")
        for kind in KINDS:
            tx, proof = pairs[kind]
            block = block_accepted(node, [tx, proof])
            assert_equal(node.gettxout(coins[(kind, 0)][0], coins[(kind, 0)][1]), None)
            assert node.gettxout(tx.txid_hex, 0) is not None
            self.log.info(f"  {kind}: block {block.hash_hex} accepted at height {node.getblockcount()}")

        self.log.info("Positive through the mempool: the pair is admitted and mined from the template")
        skel = self.skeleton("p2wpkh", 1, coins[("p2wpkh", 1)])
        w = self.prove("p2wpkh", st["p2wpkh"][1], skel)
        tx, proof = self.carry("p2wpkh", 1, st["p2wpkh"][1], skel, w)
        res = node.submitpackage([tx.serialize().hex(), proof.serialize().hex()], 0)
        self.log.info(f"  submitpackage: {res['package_msg']}")
        assert_equal(res["package_msg"], "success")
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert tx.txid_hex in node.getblock(mined)["tx"]
        assert proof.txid_hex in node.getblock(mined)["tx"]

        self.log.info("Startup: the seed lane needs the paired carrier; the old scaffold profile is withdrawn")
        self.stop_node(0)
        # (On the test profile, whose carrier is the OP_RETURN carrier unless
        # the pair is asked for. The regtest default's carrier is the pair.)
        node.assert_start_raises_init_error(extra_args=["-qsaveprofile=regtest-recovery-v01", "-qsaveseedlane=1"], expected_msg="-qsaveseedlane needs -qsavecarrierkind=pair",
                                            match=ErrorMatch.PARTIAL_REGEX)
        node.assert_start_raises_init_error(extra_args=["-qsaveprofile=regtest-seedproof-v01"], expected_msg="has been withdrawn",
                                            match=ErrorMatch.PARTIAL_REGEX)
        # The lanes-only profile without a registry in force.
        node.assert_start_raises_init_error(extra_args=["-qsaveprofile=regtest-qsave-lanes-v01"],
                                            expected_msg="regtest-qsave-lanes-v01 was selected but the profile did not load",
                                            match=ErrorMatch.PARTIAL_REGEX)


if __name__ == '__main__':
    QSAVESeedProofSpendTest(__file__).main()
