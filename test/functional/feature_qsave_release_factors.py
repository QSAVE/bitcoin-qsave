#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: an owner releases a coin from recovery with each real
factor, through a node.

PROVISIONAL: the BIP drafts do not yet fix the carrier; it may change. The node runs the paired proof
transaction; the release factor travels as a record in the proof
transaction's witness (the RELEASE_ARTIFACT record).

Route 1, the registered route: an SLH-DSA signature over the exact release
transaction; the node takes the expected commitment from its anchor index.
SLH-DSA-SHA2-128s is this test's choice; the parameter set is not decided.

Route 2, the seed proof. The proof's public script is
the source script recorded for the recovery item; no expected commitment.

Every key is from the public BIP39 test mnemonic. Three seed proofs are made.

One node. Three P2WPKH coins of the test seed are redirected to recovery by a
factorless spend in the mandatory window: address 0 (registered before
advance registration ends), address 1 and address 2 (never registered). Then:
  - the owner of address 0 releases with the SLH-DSA factor: accepted;
  - the owner of address 1 releases with a seed proof: accepted;
  - no destination proof: each release pays an address of no relation;
and, each through a block and the mempool:
  - a factor that signs another release transaction;
  - address 0's factor for the recovery output that came from address 1;
  - a registration that was never mined;
  - a seed proof made by the owner of address 1 for the release of the
    output that came from address 2;
  - address 1's own release proof moved to another release transaction;
  - a seed proof made for a direct spend, offered as a release;
  - a release with no factor.

A reorganisation that removes the anchor. A fourth coin, of
address 3, is redirected to recovery at height 108, in the optional stage, and
the registration record of address 3 is mined alone in the block at the height
at which advance registration ends, 112, four blocks above the redirection. Invalidating that one block
leaves the recovery output where it is, and old enough to be released, while
the record is no longer anchored. With the anchor present the route 1 release
pair of that output is accepted to the mempool. After the invalidation the
pair has left the mempool, testmempoolaccept refuses it, a block template
builds and a block is mined without it. The block is then reconsidered, which
brings the original chain back for the rest of the test, and the pair is
acceptable again.
"""
import hashlib
import os

from feature_qsave_recovery_release import (
    encode_release_record,
    release_message,
    release_record_binding,
    release_tx_digest,
)
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.qsave_factor import (
    FACTOR_ID,
    FACTOR_VERSION,
    FAMILY,
    block_accepted,
    block_rejected,
    derive_family_key,
    encode_factor,
    factor_tool,
    load_testtx_tool,
    mempool_rejected,
    proof_tx_for,
)
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, record_output, write_registry
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 112
MANDATORY_HEIGHT = 120
FUND = 100_000_000
RELEASE_FEE = 2_000
POOL_RELEASE_FEE = 5_000  # the mempool scenario: the pair has to reach the relay minimum
RECORD_RELEASE, RECORD_RELEASE_ARTIFACT = 2, 8
BAD = "qsave-release-proof-invalid"
DEST = bytes(CScript([0, bytes([0x44]) * 20]))  # an address of no relation to the seed


def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


class QSAVEReleaseFactorsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 600

    def add_options(self, parser):
        parser.add_argument("--lanes-profile", dest="lanes_profile", action="store_true",
                            help="run on -qsaveprofile=regtest-qsave-lanes-v01 (the same lanes as the regtest default; it refuses to load without a registry)")

    def setup_network(self):
        self.add_nodes(1)
        art = make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894)
        reg_args = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), art)
        args = reg_args + ["-qsavecarrierkind=pair", "-qsaveseedlane=1", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        if self.options.lanes_profile:
            args.append("-qsaveprofile=regtest-qsave-lanes-v01")
        self.start_node(0, args)

    # ---- entries -------------------------------------------------------

    def redirect(self, index, outpoint):
        """Redirect one coin of address `index` to recovery. Returns what a release needs."""
        node, tool = self.nodes[0], self.tool
        key = tool.derive_key(tool.seed_from_test_mnemonic(), index)
        info = tool.node_state(node)
        source = tool.p2wpkh_source_from_node(node, outpoint[0], outpoint[1], key)
        fee = 2_000

        def signer(tx):
            tool.sign_p2wpkh(tx, 0, key, source["amount"])
        tx, script, record = tool.build_redirect(info, source, fee=fee, sign=signer)
        desc = tool.encode_source_descriptor(0, source["txid"], source["vout"], source["amount"], source["spk"],
                                             source["base_type"], tool.CLASS_UNMIGRATED, source["path_kind"],
                                             source["executed_path"], source["coinbase"])
        block_accepted(node, [tx])
        return dict(txid=tx.txid_hex, vout=0, value=tx.vout[0].nValue, spk=bytes(tx.vout[0].scriptPubKey),
                    script=script, record=record, desc=desc, source_spk=source["spk"], source_amount=source["amount"])

    # ---- releases ------------------------------------------------------

    def release_parts(self, coin, route, dest_value):
        """The release transaction without its factor, and the message the factor signs."""
        info = self.info
        ledger = info["recovery_template"]
        items = [(coin["record"].recovery_nonce, [coin["desc"]], b"")]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        tx.vout = [CTxOut(dest_value, CScript(DEST))]
        for s in self.tool.record_carrier_scripts(info, encode_release_record(route, items, b""), kind=RECORD_RELEASE):
            tx.vout.append(CTxOut(0, s))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", coin["script"]]
        digest = release_tx_digest(tx, [(coin["value"], coin["spk"])], 1, release_record_binding(route, items))
        message = release_message(ledger, coin["record"], coin["txid"], coin["vout"], DEST, dest_value, digest)
        return tx, message

    def with_artifact(self, tx, artifact):
        """The release with its carrier output, and the proof transaction carrying the factor (or none)."""
        node = self.nodes[0]
        tx.vout.append(CTxOut(0, bytes.fromhex(self.info["pair_carrier_script"])))
        magic = bytes.fromhex(self.info["recovery_template"]["recovery_magic"])
        return tx, proof_tx_for(node, tx, [magic + bytes([RECORD_RELEASE_ARTIFACT]) + artifact])

    def slh_factor(self, reg, message):
        sig = bytes.fromhex(factor_tool(self, "reg-sign", **reg["args"], factor_id=FACTOR_ID.hex(),
                                        factor_version=FACTOR_VERSION, message=message.hex())["signature"])
        return encode_factor(bytes.fromhex(reg["record"]), bytes.fromhex(reg["commitment_blind"]),
                             bytes.fromhex(reg["source_proof"]), bytes.fromhex(reg["public_key"]), sig)

    def seed_artifact(self, index, source_amount, adapter_ppih):
        """Cx || wire for a proof by the owner of address `index`, bound to `adapter_ppih`."""
        args = dict(family=FAMILY["p2wpkh"], network=3, account=0, change=0, index=index)
        res = factor_tool(self, "seed-prove", **args, amount=source_amount, ppih=adapter_ppih.hex())
        self.log.info(f"    proof {res['proof_bytes']} bytes, proved in {res['prove_seconds']:.1f} s")
        return bytes.fromhex(res["cx"]) + bytes.fromhex(res["wire"])

    def refused(self, pair, reason=BAD):
        node = self.nodes[0]
        block_rejected(node, list(pair), reason)
        mempool_rejected(node, list(pair), reason)

    def anchor_removed_by_reorg(self, coin, reg, record_block):
        """A route 1 release pair leaves the mempool when its anchor's block is invalidated."""
        node = self.nodes[0]
        self.log.info("Route 1: a release pair in the mempool, and a reorganisation that removes its anchor")
        assert_equal(node.getqsaveanchor(reg["record"])["anchored"], True)
        assert_equal(node.getrawmempool(), [])
        tx, message = self.release_parts(coin, 1, coin["value"] - POOL_RELEASE_FEE)
        release, proof = self.with_artifact(tx, self.slh_factor(reg, message))
        pair_hex = [release.serialize().hex(), proof.serialize().hex()]
        pair_ids = sorted([release.txid_hex, proof.txid_hex])
        assert_equal(node.submitpackage(pair_hex, 0)["package_msg"], "success")
        assert_equal(sorted(node.getrawmempool()), pair_ids)
        tip = node.getbestblockhash()

        node.invalidateblock(record_block)
        assert_equal(node.getblockcount(), CUTOFF - 1)
        assert_equal(node.getqsaveanchor(reg["record"])["anchored"], False)
        # The recovery output is still there: its block is below the invalidated one.
        assert node.gettxout(coin["txid"], 0, False) is not None
        pool = node.getrawmempool()
        assert release.txid_hex not in pool
        assert proof.txid_hex not in pool
        mempool_rejected(node, [release, proof], BAD)
        template = node.getblocktemplate({"rules": ["segwit"]})
        assert not set(pair_ids) & {t["txid"] for t in template["transactions"]}
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert not set(pair_ids) & set(node.getblock(mined)["tx"])
        assert node.gettxout(coin["txid"], 0, False) is not None

        # Back to the original chain: the anchor is there again and the pair is acceptable.
        node.reconsiderblock(record_block)
        assert_equal(node.getbestblockhash(), tip)
        assert_equal(node.getqsaveanchor(reg["record"])["anchored"], True)
        assert_equal(node.getrawmempool(), [])
        assert_equal([r.get("allowed") for r in node.testmempoolaccept(pair_hex)], [True, True])

    def run_test(self):
        node = self.nodes[0]
        tool = self.tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        if self.options.lanes_profile:
            assert_equal([p["proof_system_id"] for p in node.getqsaveinfo()["proof_systems"]], [8, 9, 10, 11, 12])

        def registration(index):
            args = dict(param_set=SLH_DSA_SHA2_128S, authority_profile=3, format=0x41, network=3,
                        family=FAMILY["p2wpkh"], account=0, change=0, index=index)
            reg = factor_tool(self, "reg-make", **args)
            reg["args"] = args
            return reg
        regs = {i: registration(i) for i in (0, 1, 3)}

        coins = {}
        for i in (0, 1, 2, 3):
            spk = tool.p2wpkh_script(tool.derive_key(tool.seed_from_test_mnemonic(), i))
            f = wallet.send_to(from_node=node, scriptPubKey=spk, amount=FUND)
            coins[i] = (f["txid"], f["sent_vout"])
        # Address 0 is registered before advance registration ends. Address 1's registration exists and is never mined.
        tx = wallet.create_self_transfer()["tx"]
        tx.vout.append(record_output(bytes.fromhex(regs[0]["record"])))
        self.generateblock(node, output=wallet.get_address(), transactions=[tx.serialize().hex()], sync_fun=self.no_op)
        assert node.getblockcount() <= CUTOFF
        # Address 3 (the reorganisation scenario): its coin goes to recovery in
        # the optional stage, and its record is mined alone at the height at which advance registration ends.
        self.generate(wallet, 1, sync_fun=self.no_op)
        rec3 = self.redirect(3, coins[3])
        assert_equal(node.getblockcount(), 108)
        self.generate(wallet, CUTOFF - 1 - node.getblockcount(), sync_fun=self.no_op)
        tx = wallet.create_self_transfer()["tx"]
        tx.vout.append(record_output(bytes.fromhex(regs[3]["record"])))
        record3_block = self.generateblock(node, output=wallet.get_address(), transactions=[tx.serialize().hex()], sync_fun=self.no_op)["hash"]
        assert_equal(node.getblockcount(), CUTOFF)
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)
        assert_equal(node.getqsaveanchor(regs[0]["record"])["anchored"], True)

        self.log.info("Three coins are redirected to recovery by a factorless spend")
        rec = {i: self.redirect(i, coins[i]) for i in (0, 1, 2)}
        self.generate(node, 1, sync_fun=self.no_op)
        dest_value = rec[0]["value"] - RELEASE_FEE

        self.anchor_removed_by_reorg(rec3, regs[3], record3_block)

        self.log.info("A release with no factor is refused")
        bare, _ = self.release_parts(rec[0], 1, dest_value)
        block_rejected(node, [bare], BAD)

        # ---------------- route 1: the SLH-DSA factor ----------------
        self.log.info("Route 1: negatives")
        tx, message = self.release_parts(rec[0], 1, dest_value)
        good_factor = self.slh_factor(regs[0], message)
        # The factor signs another release transaction (one satoshi less to the destination).
        other_tx, other_message = self.release_parts(rec[0], 1, dest_value - 1)
        assert message != other_message
        self.refused(self.with_artifact(other_tx, good_factor))
        # Address 0's registration and key, signing the right message, for the output that came from address 1.
        tx1, message1 = self.release_parts(rec[1], 1, dest_value)
        self.refused(self.with_artifact(tx1, self.slh_factor(regs[0], message1)))
        # Address 1's own registration, never mined: the node holds no commitment for it.
        tx1, message1 = self.release_parts(rec[1], 1, dest_value)
        self.refused(self.with_artifact(tx1, self.slh_factor(regs[1], message1)))
        # One byte of the factor cut off.
        tx_cut, _ = self.release_parts(rec[0], 1, dest_value)
        self.refused(self.with_artifact(tx_cut, good_factor[:-1]))
        # One encoding of the proof transaction's witness:
        # a byte after the factor, and a second witness item of a kind a
        # release does not carry (5, the pool authorization), are refused.
        tx_long, _ = self.release_parts(rec[0], 1, dest_value)
        self.refused(self.with_artifact(tx_long, good_factor + b"\x00"))
        tx_more, _ = self.release_parts(rec[0], 1, dest_value)
        release_more, proof_more = self.with_artifact(tx_more, good_factor)
        magic = bytes.fromhex(self.info["recovery_template"]["recovery_magic"])
        proof_more.wit.vtxinwit[0].scriptWitness.stack.insert(0, magic + bytes([5]) + b"\x00")
        self.refused((release_more, proof_more), "malformed-qsave-recovery-record")

        self.log.info("Route 1: the owner of address 0 releases with the SLH-DSA factor")
        release, proof = self.with_artifact(tx, good_factor)
        self.log.info(f"  factor {len(good_factor)} bytes; release weight {release.get_weight()}; proof transaction weight {proof.get_weight()}")
        block_rejected(node, [release], "qsave-pair-proof-tx-missing")
        block_accepted(node, [release, proof])
        assert_equal(node.gettxout(rec[0]["txid"], 0), None)
        assert_equal(node.gettxout(release.txid_hex, 0)["scriptPubKey"]["hex"], DEST.hex())

        # ---------------- route 2: the seed proof ----------------
        self.log.info("Route 2: the owner of address 1 proves for the release of the output that came from address 1")
        # The release pays for its proof transaction too (about 277,000 weight
        # units for the pair). The fee has to reach the relay minimum and stay
        # under the recovery rule's fee cap, which counts both transactions.
        cap = tool.recovery_fee_cap(self.info, 277_000)
        fee2 = min(cap, 80_000)
        self.log.info(f"  recovery fee cap for the pair {cap} sat; fee used {fee2} sat")
        dest_value = rec[1]["value"] - fee2
        tx, message = self.release_parts(rec[1], 2, dest_value)
        binding = tagged("QSAVE/v1/seedproof-release", message)
        artifact = self.seed_artifact(1, rec[1]["source_amount"], binding)

        self.log.info("Route 2: negatives")
        # The same proof on another release transaction of the same output.
        other_tx, _ = self.release_parts(rec[1], 2, dest_value - 1)
        self.refused(self.with_artifact(other_tx, artifact))
        # The same proof on the release of the output that came from address 2.
        tx2, message2 = self.release_parts(rec[2], 2, dest_value)
        self.refused(self.with_artifact(tx2, artifact))
        # A proof made by the owner of address 1 FOR that release of address 2's output.
        self.log.info("  a proof by the owner of address 1, bound to the release of address 2's output")
        cross = self.seed_artifact(1, rec[2]["source_amount"], tagged("QSAVE/v1/seedproof-release", message2))
        tx2, _ = self.release_parts(rec[2], 2, dest_value)
        self.refused(self.with_artifact(tx2, cross))
        # A proof made as for a direct spend (bound to the bare 32 bytes), offered as a release.
        self.log.info("  a spend-style proof by the owner of address 1, offered as the release")
        spend_style = self.seed_artifact(1, rec[1]["source_amount"], message)
        tx_s, _ = self.release_parts(rec[1], 2, dest_value)
        self.refused(self.with_artifact(tx_s, spend_style))
        # Truncated; and the SLH-DSA route's factor under route 2.
        tx_t, _ = self.release_parts(rec[1], 2, dest_value)
        self.refused(self.with_artifact(tx_t, artifact[:-1]))
        # (a small proof transaction: the small fee, or the fee cap is what refuses it)
        tx_w, _ = self.release_parts(rec[1], 2, rec[1]["value"] - RELEASE_FEE)
        self.refused(self.with_artifact(tx_w, good_factor))

        self.log.info("Route 2: the release with its seed proof is accepted")
        release, proof = self.with_artifact(tx, artifact)
        self.log.info(f"  release weight {release.get_weight()}; proof transaction weight {proof.get_weight()}")
        res = node.testmempoolaccept([release.serialize().hex(), proof.serialize().hex()])
        self.log.info(f"  mempool: {[(r.get('allowed'), r.get('reject-reason')) for r in res]}")
        block_accepted(node, [release, proof])
        assert_equal(node.gettxout(rec[1]["txid"], 0), None)
        assert_equal(node.gettxout(release.txid_hex, 0)["scriptPubKey"]["hex"], DEST.hex())

        self.log.info("The output that came from address 2 is still in recovery")
        assert node.gettxout(rec[2]["txid"], 0) is not None


if __name__ == '__main__':
    QSAVEReleaseFactorsTest(__file__).main()
