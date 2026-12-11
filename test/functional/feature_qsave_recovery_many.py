#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: several coins of ONE address go to recovery in one
factorless transaction, each to its own recovery output, and each is released
on its own.

The form: input i pays recovery output i. Output i's script names that one
source (the source-set hash of its one descriptor, and the recovery identifier
computed from it), and holds input i's value less input i's share of the fee,
which is at most 1/n of each recovery fee cap of the whole transaction. The
entry record is one record of the unchanged encoding; its own source hashes
are those of the whole source set.

Every factorless input of one transfer spends the same
scriptPubKey. A transaction that sweeps the coins of three owners is refused
(qsave-recovery-entry-mixed-scripts), and three owners make three transfers.

One node, the paired proof transaction, the registered route and the seed
lane. Every key is from the public BIP39 test mnemonic. The "owners" are its
accounts 0', 1' and 2' (hardened, so no key of one account is derived from a
key of another); the test tools accept no other seed, so three different
seeds are not exercised.

Sweep A: three coins at address 0 of owner 0, registered inside the height
at which advance registration ends. One transaction of three inputs. The
owner releases each output with its SLH-DSA factor (route 1). Owner 1's coin
at its own registered address goes in a transfer of its own.

Sweep B: three coins at address 1 of owner 0, never registered. One
transaction of three inputs. The owner releases each output with a seed
proof (route 2). Four seed proofs are made (three releases and one refusal; a second refusal uses the first release's proof).

Refused, each by the mempool and in a block:
  - coins of two owners in one transfer, in either order;
  - three inputs into one output (the first input's own script, holding all);
  - value moved from the first input's output into the third's;
  - one satoshi moved;
  - the fee loaded on one input beyond its share, the total within the caps;
  - four outputs for three inputs (one output cut in two);
  - a zero-value fourth output;
  - two outputs for three inputs;
  - the outputs out of order;
  - owner 0's factor, over the right message, for owner 1's output;
  - a seed proof by owner 1, bound to the release of one of owner 0's outputs;
  - owner 0's seed proof for one output on the release of another.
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
    encode_factor,
    factor_tool,
    load_testtx_tool,
    mempool_rejected,
    proof_tx_for,
    sign_first_factor_each,
)
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, record_output, write_registry
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

CUTOFF = 112
MANDATORY_HEIGHT = 120
OWNERS = (0, 1, 2)
FUNDS = {0: 100_000_000, 1: 40_000_000, 2: 7_000_000}  # three different amounts
RELEASE_FEE = 2_000
RECORD_RELEASE, RECORD_RELEASE_ARTIFACT = 2, 8
BAD = "qsave-release-proof-invalid"
DEST = bytes(CScript([0, bytes([0x44]) * 20]))  # an address of no relation to the seed


def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


class QSAVERecoveryManyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 600

    def setup_network(self):
        self.add_nodes(1)
        art = make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894)
        reg_args = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), art)
        self.start_node(0, reg_args + ["-qsavecarrierkind=pair", "-qsaveseedlane=1",
                                       f"-qsavemandatoryheight={MANDATORY_HEIGHT}"])

    # ---- the sweep -----------------------------------------------------

    def key(self, owner, index):
        return self.tool.derive_key(self.tool.seed_from_test_mnemonic(), index, account=owner)

    def sweep(self, index, outpoints, *, fees=None, shape=None, owners=(0, 0, 0)):
        """The redirection of three coins at address `index`, signed. `owners`:
        whose address each coin is at (one owner; another owner
        in a slot makes the transfer one that the node refuses)."""
        node, tool = self.nodes[0], self.tool
        keys = [self.key(owners[o], index) for o in OWNERS]
        sources = [tool.p2wpkh_source_from_node(node, *outpoints[o], keys[o]) for o in OWNERS]

        def signer(tx):
            sign_first_factor_each(tx, [("p2wpkh", keys[o], sources[o]["amount"], sources[o]["spk"]) for o in OWNERS])
        if fees is None:
            fees = [1_000] * len(OWNERS)
        tx, parts = tool.build_redirect_many(self.info, sources, fees=fees, sign=signer, shape=shape)
        coins = [dict(txid=tx.txid_hex, vout=o, value=tx.vout[o].nValue, spk=bytes(tx.vout[o].scriptPubKey),
                      script=parts[o]["script"], record=parts[o]["record"], desc=parts[o]["desc"],
                      source_spk=sources[o]["spk"], source_amount=sources[o]["amount"]) for o in OWNERS
                 if o < len(tx.vout)]
        return tx, coins

    def sweep_at_share(self, index, outpoints, payer, extra, others=(0, 0)):
        """A sweep in which input `payer` pays the share cap of THIS transaction
        plus `extra`. The cap follows the weight, and an ECDSA signature is 71
        or 72 bytes, so the fee is set from the weight of the transaction as
        signed, and the transaction is built again until the two agree."""
        tool = self.tool
        fee = tool.recovery_fee_share_cap(self.info, self.sweep(index, outpoints)[0].get_weight(), 3) + extra
        for _ in range(20):
            fees = list(others)
            fees.insert(payer, fee)
            tx, coins = self.sweep(index, outpoints, fees=fees)
            want = tool.recovery_fee_share_cap(self.info, tx.get_weight(), 3) + extra
            if want == fee:
                return tx, coins, fee
            fee = want
        raise AssertionError("the sweep's weight did not settle")

    def refused_entry(self, tx, reason):
        node = self.nodes[0]
        block_rejected(node, [tx], reason)
        mempool_rejected(node, [tx], reason)

    # ---- releases ------------------------------------------------------

    def release_parts(self, coin, route, dest_value):
        info = self.info
        items = [(coin["record"].recovery_nonce, [coin["desc"]], b"")]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        tx.vout = [CTxOut(dest_value, CScript(DEST))]
        for s in self.tool.record_carrier_scripts(info, encode_release_record(route, items, b""), kind=RECORD_RELEASE):
            tx.vout.append(CTxOut(0, s))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", coin["script"]]
        digest = release_tx_digest(tx, [(coin["value"], coin["spk"])], 1, release_record_binding(route, items))
        message = release_message(info["recovery_template"], coin["record"], coin["txid"], coin["vout"], DEST, dest_value, digest)
        return tx, message

    def with_artifact(self, tx, artifact):
        node = self.nodes[0]
        tx.vout.append(CTxOut(0, bytes.fromhex(self.info["pair_carrier_script"])))
        magic = bytes.fromhex(self.info["recovery_template"]["recovery_magic"])
        return tx, proof_tx_for(node, tx, [magic + bytes([RECORD_RELEASE_ARTIFACT]) + artifact])

    def slh_factor(self, reg, message):
        sig = bytes.fromhex(factor_tool(self, "reg-sign", **reg["args"], factor_id=FACTOR_ID.hex(),
                                        factor_version=FACTOR_VERSION, message=message.hex())["signature"])
        return encode_factor(bytes.fromhex(reg["record"]), bytes.fromhex(reg["commitment_blind"]),
                             bytes.fromhex(reg["source_proof"]), bytes.fromhex(reg["public_key"]), sig)

    def seed_artifact(self, owner, index, source_amount, binding):
        args = dict(family=FAMILY["p2wpkh"], network=3, account=owner, change=0, index=index)
        res = factor_tool(self, "seed-prove", **args, amount=source_amount, ppih=binding.hex())
        self.log.info(f"    proof {res['proof_bytes']} bytes, proved in {res['prove_seconds']:.1f} s")
        return bytes.fromhex(res["cx"]) + bytes.fromhex(res["wire"])

    def refused_release(self, pair, reason=BAD):
        node = self.nodes[0]
        block_rejected(node, list(pair), reason)
        mempool_rejected(node, list(pair), reason)

    def held(self, coin):
        return self.nodes[0].gettxout(coin["txid"], coin["vout"]) is not None

    def run_test(self):
        node = self.nodes[0]
        tool = self.tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)

        def registration(owner):
            args = dict(param_set=SLH_DSA_SHA2_128S, authority_profile=3, format=0x41, network=3,
                        family=FAMILY["p2wpkh"], account=owner, change=0, index=0)
            reg = factor_tool(self, "reg-make", **args)
            reg["args"] = args
            return reg
        regs = {o: registration(o) for o in OWNERS}

        # Three coins (slots 0, 1, 2, of three amounts) at address 0 and at
        # address 1 of owner 0; one coin of owner 1 at each of its addresses.
        outpoints = {0: {}, 1: {}}
        other = {}
        for index in (0, 1):
            for o in OWNERS:
                f = wallet.send_to(from_node=node, scriptPubKey=tool.p2wpkh_script(self.key(0, index)), amount=FUNDS[o])
                outpoints[index][o] = (f["txid"], f["sent_vout"])
            f = wallet.send_to(from_node=node, scriptPubKey=tool.p2wpkh_script(self.key(1, index)), amount=FUNDS[1])
            other[index] = (f["txid"], f["sent_vout"])
        self.generate(wallet, 1, sync_fun=self.no_op)
        # Address 0 of each account is registered before advance registration ends.
        txs = []
        for o in OWNERS:
            tx = wallet.create_self_transfer()["tx"]
            tx.vout.append(record_output(bytes.fromhex(regs[o]["record"])))
            txs.append(tx.serialize().hex())
        self.generateblock(node, output=wallet.get_address(), transactions=txs, sync_fun=self.no_op)
        assert node.getblockcount() <= CUTOFF
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)
        for o in OWNERS:
            assert_equal(node.getqsaveanchor(regs[o]["record"])["anchored"], True)

        # ---------------- the forms that are refused ----------------
        self.log.info("Coins of two owners in one transfer are refused")
        for owners, slots in (((0, 1, 0), "the second coin is another owner's"), ((1, 0, 0), "the first coin is another owner's")):
            mixed_points = dict(outpoints[0])
            mixed_points[owners.index(1)] = other[0]
            mixed, _ = self.sweep(0, mixed_points, owners=owners)
            self.log.info(f"  {slots}")
            self.refused_entry(mixed, "qsave-recovery-entry-mixed-scripts")

        self.log.info("Three coins of one address, the refused forms")
        good, _ = self.sweep(0, outpoints[0])
        weight = good.get_weight()
        cap = tool.recovery_fee_cap(self.info, weight)
        share_cap = tool.recovery_fee_share_cap(self.info, weight, 3)
        self.log.info(f"  sweep weight {weight}; fee cap of the transaction {cap} sat; the most one input may pay {share_cap} sat")
        assert share_cap + 1 <= cap

        def merged(outs):
            outs[0].nValue += outs[1].nValue + outs[2].nValue
            return outs[:1]

        def moved(amount):
            def f(outs):
                outs[0].nValue -= amount
                outs[2].nValue += amount
                return outs
            return f

        def cut(value):
            def f(outs):
                outs[0].nValue -= value
                return outs + [CTxOut(value, outs[0].scriptPubKey)]
            return f

        self.log.info("  three inputs into one output")
        self.refused_entry(self.sweep(0, outpoints[0], shape=merged)[0], "qsave-recovery-entry-output-count")
        self.log.info("  30,000,000 satoshis moved from owner 0's output into owner 2's")
        self.refused_entry(self.sweep(0, outpoints[0], shape=moved(30_000_000))[0], "qsave-recovery-entry-value-moved")
        self.log.info("  one satoshi moved")
        self.refused_entry(self.sweep(0, outpoints[0], fees=[1_000, 1_000, 0], shape=moved(1))[0], "qsave-recovery-entry-value-moved")
        self.log.info("  the fee loaded on owner 0's coin: one satoshi above its share, the total within the caps")
        self.refused_entry(self.sweep_at_share(0, outpoints[0], 0, 1)[0], "qsave-recovery-entry-fee-share-exceeded")
        self.log.info("  the same on owner 2's coin (the smallest)")
        self.refused_entry(self.sweep_at_share(0, outpoints[0], 2, 1)[0], "qsave-recovery-entry-fee-share-exceeded")
        self.log.info("  four outputs for three inputs: owner 0's output cut in two; and a zero-value fourth output")
        self.refused_entry(self.sweep(0, outpoints[0], shape=cut(50_000_000))[0], "qsave-recovery-entry-output-count")
        # (In a block only: the mempool's own dust rule refuses a zero-value output before the QSAVE rule is reached.)
        block_rejected(node, [self.sweep(0, outpoints[0], shape=cut(0))[0]], "qsave-recovery-entry-output-count")
        assert_equal(node.testmempoolaccept([self.sweep(0, outpoints[0], shape=cut(0))[0].serialize().hex()])[0]["allowed"], False)
        self.log.info("  two outputs for three inputs")
        self.refused_entry(self.sweep(0, outpoints[0], shape=lambda outs: outs[:2])[0], "qsave-recovery-entry-output-count")
        self.log.info("  the outputs out of order")
        self.refused_entry(self.sweep(0, outpoints[0], shape=lambda outs: [outs[1], outs[0], outs[2]])[0],
                           "qsave-recovery-entry-output-order")

        # ---------------- sweep A, and the SLH-DSA releases ----------------
        self.log.info("Sweep A: one input at its full share and the others below it is accepted")
        sweep_a, rec_a, share_cap = self.sweep_at_share(0, outpoints[0], 0, 0, others=(1_000, 0))
        assert_equal(node.testmempoolaccept([sweep_a.serialize().hex()])[0]["allowed"], True)
        assert_equal(node.sendrawtransaction(sweep_a.serialize().hex()), sweep_a.txid_hex)
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert sweep_a.txid_hex in node.getblock(mined)["tx"]
        assert_equal([o.nValue for o in sweep_a.vout[:3]], [FUNDS[0] - share_cap, FUNDS[1] - 1_000, FUNDS[2]])
        assert_equal(len({bytes(o.scriptPubKey) for o in sweep_a.vout[:3]}), 3)

        self.log.info("  the node describes each output by its own one source (getqsaverecoveryentry)")
        for o in OWNERS:
            e = node.getqsaverecoveryentry(sweep_a.txid_hex, o)
            assert_equal(e["entry_inputs"], 3)
            assert_equal(e["recovery_vouts"], [o])
            assert_equal(len(e["sources"]), 1)
            assert_equal(e["sources"][0]["input_index"], o)
            assert_equal(e["sources"][0]["scriptPubKey"], rec_a[o]["source_spk"].hex())
            assert_equal(e["sources"][0]["descriptor"], rec_a[o]["desc"].hex())
            assert_equal(e["recovery_id"], rec_a[o]["record"].recovery_id.hex())
            assert_equal(e["source_set_hash"], rec_a[o]["record"].source_set_hash.hex())
            assert_equal(e["witness_script"], rec_a[o]["script"].hex())
            assert_equal(e["amount_sat"], rec_a[o]["value"])
        # Output 3 is the record's first carrier: not in the UTXO set.
        assert_raises_rpc_error(-8, "not an unspent confirmed output", node.getqsaverecoveryentry, sweep_a.txid_hex, 3)

        self.log.info("Owner 1's coin goes to recovery in a transfer of its own")
        src1 = tool.p2wpkh_source_from_node(node, *other[0], self.key(1, 0))
        single, script1, record1 = tool.build_redirect(self.info, src1, fee=1_000,
                                                       sign=lambda t: tool.sign_p2wpkh(t, 0, self.key(1, 0), src1["amount"]))
        block_accepted(node, [single])
        rec_1 = dict(txid=single.txid_hex, vout=0, value=single.vout[0].nValue, spk=bytes(single.vout[0].scriptPubKey),
                     script=script1, record=record1, desc=tool.source_descriptor(0, src1),
                     source_spk=src1["spk"], source_amount=src1["amount"])
        self.log.info("Route 1: owner 0's factor, over the right message, for owner 1's output is refused")
        tx1, message1 = self.release_parts(rec_1, 1, rec_1["value"] - RELEASE_FEE)
        self.refused_release(self.with_artifact(tx1, self.slh_factor(regs[0], message1)))
        self.log.info("Route 1: a release of owner 1's output described by owner 0's source is refused")
        crossed = dict(rec_1, desc=rec_a[0]["desc"])
        txc, messagec = self.release_parts(crossed, 1, rec_1["value"] - RELEASE_FEE)
        self.refused_release(self.with_artifact(txc, self.slh_factor(regs[0], messagec)), "qsave-release-source-uncovered")
        self.log.info("Route 1: owner 1 releases its own output")
        tx1, message1 = self.release_parts(rec_1, 1, rec_1["value"] - RELEASE_FEE)
        block_accepted(node, list(self.with_artifact(tx1, self.slh_factor(regs[1], message1))))

        for o in OWNERS:
            self.log.info(f"Route 1: owner 0 releases output {o} with its SLH-DSA factor")
            tx, message = self.release_parts(rec_a[o], 1, rec_a[o]["value"] - RELEASE_FEE)
            release, proof = self.with_artifact(tx, self.slh_factor(regs[0], message))
            block_accepted(node, [release, proof])
            assert_equal(self.held(rec_a[o]), False)
            assert_equal(node.gettxout(release.txid_hex, 0)["scriptPubKey"]["hex"], DEST.hex())
            assert_equal(node.gettxout(release.txid_hex, 0)["value"] * 100_000_000, rec_a[o]["value"] - RELEASE_FEE)
            # The others' outputs are where they were.
            assert_equal([self.held(rec_a[p]) for p in OWNERS], [p > o for p in OWNERS])

        # ---------------- sweep B, and the seed-proof releases ----------------
        self.log.info("Sweep B: three unregistered coins of one address in one transaction")
        sweep_b, rec_b = self.sweep(1, outpoints[1])
        block_accepted(node, [sweep_b])
        self.generate(node, 1, sync_fun=self.no_op)
        fee2 = min(tool.recovery_fee_cap(self.info, 277_000), 80_000)

        self.log.info("Route 2: a proof by owner 1, bound to the release of one of owner 0's outputs, is refused")
        tx1, message1 = self.release_parts(rec_b[1], 2, rec_b[1]["value"] - fee2)
        cross = self.seed_artifact(1, 1, rec_b[1]["source_amount"], tagged("QSAVE/v1/seedproof-release", message1))
        self.refused_release(self.with_artifact(tx1, cross))

        for o in OWNERS:
            self.log.info(f"Route 2: owner 0 releases output {o} with a seed proof")
            tx, message = self.release_parts(rec_b[o], 2, rec_b[o]["value"] - fee2)
            artifact = self.seed_artifact(0, 1, rec_b[o]["source_amount"], tagged("QSAVE/v1/seedproof-release", message))
            if o == 0:
                # The owner's proof for output 0, on the release of output 1.
                tx_other, _ = self.release_parts(rec_b[1], 2, rec_b[1]["value"] - fee2)
                self.refused_release(self.with_artifact(tx_other, artifact))
            release, proof = self.with_artifact(tx, artifact)
            block_accepted(node, [release, proof])
            assert_equal(self.held(rec_b[o]), False)
            assert_equal(node.gettxout(release.txid_hex, 0)["scriptPubKey"]["hex"], DEST.hex())
            assert_equal([self.held(rec_b[p]) for p in OWNERS], [p > o for p in OWNERS])


if __name__ == '__main__':
    QSAVERecoveryManyTest(__file__).main()
