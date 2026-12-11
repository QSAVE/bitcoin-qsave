#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: fee-only inputs in a release from recovery.

A release, by the owner or by the pool, may hold inputs AFTER its recovery
inputs that each carry a valid second factor of their own and have no output:
all of their value is fee. They are exactly the inputs that the factor bundle
in the paired proof transaction claims. The proof transaction's witness then
holds the release's records first and the bundle after them.

It is needed because the first-satoshi rule lets a recovery output be
as small as one satoshi, and a release with its proof transaction weighs
several thousand virtual bytes.

One node, the paired proof transaction, a pool of two groups (2 of 3) and
three veto holders, the registered route. The owner's coins and the fee coins
are at one registered address of the public test seed.

Accepted:
  - a coin of 1,000 satoshis goes to recovery paying 999 as fee: a recovery
    output of ONE satoshi (the lowest value the first-satoshi rule allows; mined in a block);
  - the owner releases that satoshi whole (route 1, an SLH-DSA factor), a
    fee-only input paying the fee;
  - a recovery output of 4,000 satoshis released the same way through the
    mempool, as a package of two;
  - the pool releases a recovery output of two satoshis with a fee-only
    input: the pending output holds both; the completion pays the claimant
    one and the reserve one.
Refused, each by a block and by the mempool:
  - the extra input with no bundle at all;
  - the extra input with a factor that does not verify;
  - the extra input placed before the recovery input;
  - a second extra input that the bundle does not claim;
  - a fee-only coin whose value takes the fee of the transaction over the cap;
  - a release in which the recovery coin itself pays more than the cap, with
    a fee-only input beside it;
  - a pool release whose fee-only factor does not verify, and a veto that
    carries a bundle.
"""
import hashlib

from feature_qsave_pool_walk import (
    CHALLENGE,
    DELAY_PRIMARY,
    KIND_RECOVERY,
    PURPOSE_RELEASE,
    QSAVEPoolWalkTest,
    certificate_hash,
    encode_certificate,
    encode_pool_auth,
    level_selectors,
    pending_meta,
    record_carriers,
    template_script,
)
from feature_qsave_recovery_entry import (
    MANDATORY_HEIGHT,
    assert_deployment_profile_matches,
    build_ledger_for_node,
    p2wsh,
    th,
)
from feature_qsave_recovery_release import (
    RECORD_RELEASE_ARTIFACT,
    RegisteredOwner,
    release_message,
    release_record_binding,
    release_tx,
    release_tx_digest,
)
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from test_framework.qsave_factor import REGISTERED_LANE, block_accepted, hash160, proof_tx_for, submit_block
from test_framework.script import CScript, SIGHASH_ALL, SegwitV0SignatureHash
from test_framework.script_util import keyhash_to_p2pkh_script
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

RECORD_CLAIM_CERT, RECORD_POOL_AUTH = 3, 5
FEE_COIN = 30_000
BAD_FACTOR = "qsave-registered-factor-invalid"
MALFORMED = "malformed-qsave-release-witness"
FEE_EXCEEDED = "qsave-recovery-fee-exceeded"
DEST = bytes([0x00, 0x14]) + bytes([0x99]) * 20


class QSAVEReleaseFeeInputsTest(QSAVEPoolWalkTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.set_defaults(carrier="pair")

    def set_test_params(self):
        super().set_test_params()
        self.rpc_timeout = 600

    # ---- helpers -----------------------------------------------------------

    def pool_script(self, record):
        return template_script(self.control, record, {"kind": KIND_RECOVERY})

    def enter(self, outpoint, amount, fee, salt):
        """A coin at the registered address goes to recovery with no factor."""
        self.owner.amount = amount
        tx, coin = self.owner.entry_tx(self.reg, outpoint, th("QSAVE/test/release-fee-inputs/v1", bytes([salt])),
                                       script_fn=self.pool_script, fee=fee)
        block_accepted(self.nodes[0], [tx])
        coin["meta"] = {"kind": KIND_RECOVERY}
        assert_equal(coin["value"], amount - fee)
        return coin

    def sign_fee_inputs(self, tx, fee_inputs):
        """The ordinary signature of each fee-only input (P2WPKH)."""
        pub = self.reg_key.get_pubkey().get_bytes()
        while len(tx.wit.vtxinwit) < len(tx.vin):
            tx.wit.vtxinwit.append(CTxInWitness())
        for k, value in fee_inputs:
            sighash = SegwitV0SignatureHash(keyhash_to_p2pkh_script(hash160(pub)), tx, k, SIGHASH_ALL, value)
            tx.wit.vtxinwit[k].scriptWitness.stack = [self.reg_key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub]

    def bundle_for(self, tx, spent, claims, *, spoil=False):
        """The witness items of the factor bundle that claims inputs `claims`
        of `tx` (whose outputs are final and whose last output is the pair's
        carrier output). spent: (value, scriptPubKey) of every input."""
        node = self.nodes[0]
        prevouts = [{"amount_sat": v, "scriptpubkey": s.hex()} for v, s in spent]
        commits = [self.reg["commitment_root"]] * len(claims)
        hex_ = tx.serialize().hex()
        res = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, [], claims)
        assert_equal(tx_from_hex(res["hex"]).txid_hex, tx.txid_hex)  # the carrier output was there already
        factors = [bytearray(self.rs.factor(self.reg, self.rs.slh_sign(self.reg, m))) for m in res["messages"]]
        if spoil:
            factors[0][-1] ^= 1
        res = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, [bytes(f).hex() for f in factors], claims)
        return [bytes.fromhex(x) for x in res["proof_witness"]]

    def owner_release(self, coin, dest_value, fee_coins, *, order="after", bundle=True, spoil=False, claims=None):
        """[release, proof transaction]: the owner's release of `coin` (route 1)
        with `fee_coins` ((txid, vout, value)) as inputs that pay only the fee."""
        node, ledger = self.nodes[0], self.ledger
        tx, items = release_tx(ledger, [coin], 1, [(DEST, dest_value)])
        tx.version = 2
        extra = [CTxIn(COutPoint(int(t, 16), v), b"", 0xfffffffd) for t, v, _ in fee_coins]
        reg_spk = self.rs.script(self.reg)
        if order == "after":
            tx.vin += extra
            spent = [(coin["value"], coin["spk"])] + [(value, reg_spk) for _, _, value in fee_coins]
            first_fee = 1
        else:
            tx.vin = extra + tx.vin
            tx.wit.vtxinwit = [CTxInWitness() for _ in extra] + tx.wit.vtxinwit
            spent = [(value, reg_spk) for _, _, value in fee_coins] + [(coin["value"], coin["spk"])]
            first_fee = 0
        tx.vout.append(CTxOut(0, bytes.fromhex(self.info["pair_carrier_script"])))
        fee_inputs = [(first_fee + k, value) for k, (_, _, value) in enumerate(fee_coins)]
        self.sign_fee_inputs(tx, fee_inputs)
        # The owner's factor is over the release message, whose digest holds
        # every input: the recovery input and the fee-only ones.
        digest = release_tx_digest(tx, spent, 1, release_record_binding(1, items))
        message = release_message(ledger, coin["record"], coin["txid"], coin["vout"], DEST, dest_value, digest)
        stack = [bytes.fromhex(ledger["recovery_magic"]) + bytes([RECORD_RELEASE_ARTIFACT]) + self.owner.factor(self.reg, message)]
        if bundle:
            stack += self.bundle_for(tx, spent, [k for k, _ in fee_inputs] if claims is None else claims, spoil=spoil)
        return [tx, proof_tx_for(node, tx, stack)]

    def pool_release(self, coin, fee_coin, *, spoil=False):
        """The primary group's release of the two-satoshi `coin`: one satoshi
        to the claimant, one to the reserve, nothing of the coin as fee."""
        ledger, control, record = self.ledger, self.control, coin["record"]
        holders = [self.groups[0][i] for i in (0, 1)]
        claim_hash = th("QSAVE/recovery/test/claim/v1", coin["txid"].encode())
        pmeta = pending_meta(0, DEST, 1, claim_hash, 1, 3)
        pending_script = template_script(control, record, pmeta)
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"])),
                  CTxIn(COutPoint(int(fee_coin[0], 16), fee_coin[1]), b"", 0xfffffffd)]
        tx.vout = [CTxOut(2, CScript(p2wsh(pending_script)))]
        cert = {"cert_kind": 0, "disposition": 0, "level": 0, "evidence_class": 3, "claim_hash": claim_hash,
                "claimant_amount": 1, "destination_amount": 1, "reserve_amount": 1,
                "recovery_nonce": record.recovery_nonce, "sources": [coin["desc"]], "claimant_script": DEST,
                "claimant_witness_script": b"", "excluded_veto": 0}
        cert_bytes = encode_certificate(cert)
        for s in record_carriers(ledger, RECORD_CLAIM_CERT, cert_bytes):
            tx.vout.append(CTxOut(0, s))
        tx.vout.append(CTxOut(0, bytes.fromhex(self.info["pair_carrier_script"])))
        spent = [(coin["value"], coin["spk"]), (fee_coin[2], self.rs.script(self.reg))]
        binding = th("PQRECOVERY/claim-certificate-binding/v2", cert_bytes)
        digest = release_tx_digest(tx, spent, 1, binding)
        cert_hash = certificate_hash(ledger, record, coin["meta"], coin["txid"], coin["vout"], binding,
                                     p2wsh(pending_script), 2, b"", 1, digest)
        sigs = []
        for seat, holder in zip((0, 1), holders):
            pk, sig = holder.pq_sign("sign-release", self.control_hex, cert_hash)
            sigs.append((0, seat, pk, sig))
        tx.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        stack = [b""] + [h.classical_sign(coin["script"], tx, 0, coin["value"]) for h in holders]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack + level_selectors(control, 0) + [b"", coin["script"]]
        self.sign_fee_inputs(tx, [(1, fee_coin[2])])
        items = [bytes.fromhex(ledger["recovery_magic"]) + bytes([RECORD_POOL_AUTH]) + encode_pool_auth(PURPOSE_RELEASE, sigs)]
        items += self.bundle_for(tx, spent, [1], spoil=spoil)
        self.proofs[tx.txid_hex] = proof_tx_for(self.nodes[0], tx, items)
        pending = {"value": 2, "spk": p2wsh(pending_script), "script": pending_script, "meta": pmeta, "record": record, "vout": 0,
                   "destination": DEST, "destination_amount": 1, "reserve": 1, "claim_hash": claim_hash, "origin": coin,
                   "txid": tx.txid_hex}
        return tx, pending

    def refused_both(self, txs, reason):
        """Refused by a block with `reason`, and by the mempool (reason logged)."""
        node = self.nodes[0]
        res = node.testmempoolaccept([t.serialize().hex() for t in txs])
        assert not any(r.get("allowed", False) for r in res), res
        mempool_reason = next((r.get("reject-reason") or r.get("package-error") for r in res
                               if r.get("reject-reason") or r.get("package-error")), None)
        tip = node.getbestblockhash()
        got, _ = submit_block(node, txs)
        assert_equal(got, reason)
        assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"    refused by a block: {reason}; by the mempool: {mempool_reason}")

    def run_test(self):
        node = self.nodes[0]
        assert self.pair
        wallet = self.wallet = MiniWallet(node)
        self.info = node.getqsaveinfo()
        self.ledger = build_ledger_for_node(self.gen, node, pool_control_override=self.control)
        assert_deployment_profile_matches(node, self.ledger)
        owner = self.owner = RegisteredOwner(self, node, self.ledger, wallet)
        rs = self.rs = owner.rs
        reg = self.reg = owner.registration(0)
        self.reg_key = owner.key(reg)
        self.generate(wallet, 110)

        def fund(amount):
            f = wallet.send_to(from_node=node, scriptPubKey=rs.script(reg), amount=amount)
            return f["txid"], f["sent_vout"]
        small, two, mid, rich = fund(1_000), fund(1_002), fund(5_000), fund(1_000_000)
        fee_coins = [fund(FEE_COIN) + (FEE_COIN,) for _ in range(8)]
        big_fee_coin = fund(150_000) + (150_000,)
        self.generate(wallet, 1)
        owner.anchor([reg])
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount())
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)

        self.log.info("A coin of 1,000 satoshis goes to recovery paying 999 as fee: a recovery output of one satoshi")
        one_sat = self.enter(small, 1_000, 999, 1)
        assert_equal(int(round(node.gettxout(one_sat["txid"], 0)["value"] * 100_000_000)), 1)
        two_sat = self.enter(two, 1_002, 1_000, 2)
        four_k = self.enter(mid, 5_000, 1_000, 3)
        large = self.enter(rich, 1_000_000, 1_000, 4)
        self.generate(node, CHALLENGE)

        # ---------------- the owner's route ----------------
        self.log.info("Owner release of the one-satoshi output: refused forms first")
        self.log.info("  the extra input with no bundle (no factor claims it)")
        self.refused_both(self.owner_release(one_sat, 1, fee_coins[:1], bundle=False), MALFORMED)
        self.log.info("  the extra input with a factor that does not verify")
        self.refused_both(self.owner_release(one_sat, 1, fee_coins[:1], spoil=True), BAD_FACTOR)
        self.log.info("  the extra input placed before the recovery input")
        self.refused_both(self.owner_release(one_sat, 1, fee_coins[:1], order="before"), MALFORMED)
        self.log.info("  two extra inputs, the bundle claiming one")
        self.refused_both(self.owner_release(one_sat, 1, fee_coins[:2], claims=[1]), MALFORMED)
        self.log.info("  a fee-only coin of 150,000 satoshis: the fee of the transaction is above the cap")
        self.refused_both(self.owner_release(one_sat, 1, [big_fee_coin]), FEE_EXCEEDED)
        self.log.info("  the destination paid two satoshis from a one-satoshi output")
        self.refused_both(self.owner_release(one_sat, 2, fee_coins[:1]), FEE_EXCEEDED)
        self.log.info("  the recovery coin itself paying 200,000 satoshis as fee, a fee-only input beside it")
        self.refused_both(self.owner_release(large, large["value"] - 200_000, fee_coins[:1]), FEE_EXCEEDED)

        self.log.info("Owner release of the one-satoshi output with a fee-only input: accepted in a block")
        release, proof = self.owner_release(one_sat, 1, fee_coins[:1])
        res = node.testmempoolaccept([release.serialize().hex(), proof.serialize().hex()])
        self.log.info(f"  the mempool of this node (non-standard relay policy on): "
                      f"{next((r.get('reject-reason') or r.get('package-error') for r in res if not r.get('allowed')), 'accepted')}; "
                      f"under standard policy a destination of one satoshi is below the dust limit")
        block_accepted(node, [release, proof])
        out = node.gettxout(release.txid_hex, 0)
        assert_equal((out["scriptPubKey"]["hex"], int(round(out["value"] * 100_000_000))), (DEST.hex(), 1))
        assert node.gettxout(fee_coins[0][0], fee_coins[0][1]) is None
        stack = proof.wit.vtxinwit[0].scriptWitness.stack
        self.log.info(f"  the satoshi is in the destination; fee {FEE_COIN} sat from the fee-only input; weight {release.get_weight() + proof.get_weight()}; "
                      f"proof witness: {len(stack)} items (1 record, {len(stack) - 1} bundle chunks)")

        self.log.info("Owner release of a 4,000-satoshi output with a fee-only input: through the mempool, as a package")
        release, proof = self.owner_release(four_k, 4_000, fee_coins[1:2])
        assert_equal(node.submitpackage([release.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        mined = node.getblock(self.generate(node, 1)[0])["tx"]
        assert_equal(mined.index(proof.txid_hex), mined.index(release.txid_hex) + 1)
        assert_equal(int(round(node.gettxout(release.txid_hex, 0)["value"] * 100_000_000)), 4_000)

        # ---------------- the pool's route ----------------
        self.log.info("Pool release of a two-satoshi output with a fee-only input")
        self.log.info("  the fee-only input's factor does not verify")
        bad, _ = self.pool_release(two_sat, fee_coins[2], spoil=True)
        self.refused_both(self.with_proof(bad), BAD_FACTOR)
        release, pending = self.pool_release(two_sat, fee_coins[2])
        block_accepted(node, self.with_proof(release))
        assert_equal(int(round(node.gettxout(release.txid_hex, 0)["value"] * 100_000_000)), 2)
        self.log.info(f"  released: the pending output holds both satoshis; fee {FEE_COIN} sat from the fee-only input; "
                      f"weight {self.total_weight(release)}")
        self.log.info("  a veto that carries a factor bundle")
        veto = self.build_veto(pending, 0, fee=0)
        veto_proof = self.proofs[veto.txid_hex]
        veto_proof.wit.vtxinwit[0].scriptWitness.stack = list(veto_proof.wit.vtxinwit[0].scriptWitness.stack) + list(proof.wit.vtxinwit[0].scriptWitness.stack[1:])
        self.refused_both(self.with_proof(veto), MALFORMED)
        self.generate(node, DELAY_PRIMARY - 1)
        done = self.build_completion(pending)
        block_accepted(node, [done])
        outs = [int(round(node.gettxout(done.txid_hex, v)["value"] * 100_000_000)) for v in (0, 1)]
        assert_equal(outs, [1, 1])
        assert_equal(node.gettxout(done.txid_hex, 0)["scriptPubKey"]["hex"], DEST.hex())
        self.log.info("  completed: the claimant has one satoshi (the first), the reserve one")
        self.log.info("Done")


if __name__ == '__main__':
    QSAVEReleaseFeeInputsTest(__file__).main()
