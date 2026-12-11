#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: fee-only inputs in a transfer to recovery.

A transfer to recovery may hold, beside its factorless inputs, inputs that
carry a valid second factor of their own and pay only the fee. They have no
recovery output. They are the inputs that the factor bundle in the paired
proof transaction claims. The k-th factorless input, in input order, has
recovery output k; after the recovery outputs come the entry record's
carriers and, last, the pair's carrier output.

What it is for: a lock of the StarkWare "QSB" kind holds signatures made with
SIGHASH_SINGLE over the digest Bitcoin gives when the input's index is not
below the number of outputs. With one recovery output for each input and no fee-only
inputs, a transfer to recovery has more outputs than any input's index, so such a coin could not enter recovery.

The lock here is a stand-in with that one property, in the two shapes of the
real one: "pre-fix" (both rounds end in OP_CHECKMULTISIG, the first result
left on the stack) and "fixed" (round one ends in OP_CHECKMULTISIGVERIFY).
Each round is a HASH160 preimage check and a 1-of-1 multisig over a signature
fixed in the script. It has no pinning stage and is about 200 bytes, not
9,923. A lock with a pinning stage at the real size, and its release, are in
feature_qsave_large_source_release.py.

One node, the paired proof transaction, the registered route. Fee-only inputs
are small coins at a registered address of the public test seed, each with an
SLH-DSA-SHA2-128s signature as its second factor.

Accepted (in a block; the lock's own script is not relay-standard, so a
transfer that spends it is refused by the mempool's script policy and that is
shown):
  - the pre-fix lock and the fixed lock, each behind four fee-only inputs;
  - a victim's coin between two fee-only inputs: by the mempool as a package,
    then mined.
Refused:
  - a victim's coin, four fee-only inputs and the lock in one transfer (two
    scripts);
  - the lock in a transfer of its own, and behind three fee-only inputs;
  - an input meant as fee-only that no factor claims (it has no output);
  - a second victim's coin claimed as fee-only with another address's factor;
  - fee-only factors made for another transaction;
  - a victim's coin paying one satoshi above its share of the fee;
  - a fee-only coin whose value exceeds the fee cap of the transaction;
  - two victims' outputs in the other order;
  - every input claimed (nothing to redirect).
"""
import hashlib
import os

from test_framework.key import ECKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from test_framework.qsave_factor import (
    REGISTERED_LANE,
    block_accepted,
    block_rejected,
    hash160,
    load_testtx_tool,
    mempool_rejected,
    proof_tx_for,
    submit_block,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import (
    CScript,
    OP_0,
    OP_1,
    OP_CHECKMULTISIG,
    OP_CHECKMULTISIGVERIFY,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_ROT,
    OP_SWAP,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
)
from test_framework.script_util import keyhash_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 112  # the height at which advance registration ends
MANDATORY_HEIGHT = 120
FEE_COIN = 800
BIG_FEE_COIN = 30_000
LOCK_VALUE = 50_000
VICTIM_VALUE = 5_000_000
BASE_TYPE_UNKNOWN_NONSTANDARD = 10
PATH_MARKER = 0  # a bare script has the marker path: its scriptSig is not in the descriptor
SIGHASH_SINGLE = 3
BAD_FACTOR = "qsave-registered-factor-invalid"


def qsb_lock(fixed):
    """(scriptPubKey, scriptSig) of the stand-in lock."""
    def key(tag):
        k = ECKey()
        k.set(bytes([tag]) * 32, compressed=True)
        return k
    one = (1).to_bytes(32, "little")  # the digest for SIGHASH_SINGLE with no matching output
    k1, k2 = key(0x58), key(0x59)
    sig1 = k1.sign_ecdsa(one) + bytes([SIGHASH_SINGLE])
    sig2 = k2.sign_ecdsa(one) + bytes([SIGHASH_SINGLE])
    pre1, pre2 = bytes([0x42]) * 20, bytes([0x43]) * 20
    round1 = [OP_HASH160, hash160(pre1), OP_EQUALVERIFY, sig1, OP_1, OP_ROT, OP_1]
    if fixed:
        lock = round1 + [OP_CHECKMULTISIGVERIFY,
                         OP_HASH160, hash160(pre2), OP_EQUALVERIFY, sig2, OP_1, OP_ROT, OP_1, OP_CHECKMULTISIG]
    else:
        lock = round1 + [OP_CHECKMULTISIG,
                         OP_SWAP, OP_HASH160, hash160(pre2), OP_EQUALVERIFY, OP_ROT, OP_ROT,
                         sig2, OP_1, OP_ROT, OP_1, OP_CHECKMULTISIG]
    script_sig = CScript([OP_0, k2.get_pubkey().get_bytes(), pre2, OP_0, k1.get_pubkey().get_bytes(), pre1])
    return bytes(CScript(lock)), bytes(script_sig)


class QSAVEFeeOnlyRecoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 600

    def setup_network(self):
        self.add_nodes(1)
        reg_args = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.start_node(0, reg_args + ["-qsavecarrierkind=pair", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"])

    # ---- inputs ----------------------------------------------------------

    def fee_input(self, coin):
        """A fee-only input: a coin at the registered address."""
        txid, vout, amount = coin
        src = self.tool.p2wpkh_source_from_node(self.nodes[0], txid, vout, self.reg_key)
        assert_equal(src["amount"], amount)
        return dict(source=src, fee_only=True, key=self.reg_key)

    def victim_input(self, name, fee):
        """A factorless P2WPKH input: an unregistered coin of another account."""
        txid, vout, key = self.victims[name]
        src = self.tool.p2wpkh_source_from_node(self.nodes[0], txid, vout, key)
        return dict(source=src, fee_only=False, key=key, fee=fee)

    def lock_input(self, name, fee):
        """A factorless input that spends a stand-in lock."""
        txid, vout, spk, script_sig = self.locks[name]
        src = {"txid": txid, "vout": vout, "amount": LOCK_VALUE, "spk": spk, "coinbase": False,
               "base_type": BASE_TYPE_UNKNOWN_NONSTANDARD, "path_kind": PATH_MARKER,
               "executed_path": b""}
        return dict(source=src, fee_only=False, key=None, fee=fee, script_sig=script_sig)

    # ---- the transfer ----------------------------------------------------

    def skeleton(self, inputs, *, nonce=None, shape=None):
        """The transfer without the pair's carrier output: inputs, one recovery
        output for each factorless input in input order, the record's carriers."""
        tool, info = self.tool, self.info
        th = tool.th
        if nonce is None:
            nonce = th("QSAVE/test/fee-only-nonce/v1",
                       b"".join(bytes.fromhex(i["source"]["txid"])[::-1] + i["source"]["vout"].to_bytes(4, "little") for i in inputs))
        descs = [tool.source_descriptor(k, i["source"]) for k, i in enumerate(inputs)]
        record = tool.EntryRecord(info, nonce)
        record.source_set_hash = th("PQRECOVERY/source-set/v1", b"".join(descs))
        record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([tool.CLASS_UNMIGRATED]) * len(inputs))
        record.compute_recovery_id()
        tx = CTransaction()
        tx.version = 2
        for i in inputs:
            tx.vin.append(CTxIn(COutPoint(int(i["source"]["txid"], 16), i["source"]["vout"]), i.get("script_sig", b""), 0xfffffffd))
        parts = []
        for k, i in enumerate(inputs):
            if i["fee_only"]:
                continue
            one = tool.EntryRecord(info, nonce)
            one.source_set_hash = th("PQRECOVERY/source-set/v1", descs[k])
            one.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([tool.CLASS_UNMIGRATED]))
            one.compute_recovery_id()
            script = tool.recovery_witness_script(info, one)
            spk = bytes([0x00, 0x20]) + hashlib.sha256(script).digest()
            tx.vout.append(CTxOut(i["source"]["amount"] - i["fee"], CScript(spk)))
            parts.append(dict(input_index=k, script=script, desc=descs[k], record=one, spk=spk))
        if shape is not None:
            tx.vout = list(shape(tx.vout))
        pre = b""
        for v, out in enumerate(tx.vout):
            spk = bytes(out.scriptPubKey)
            pre += v.to_bytes(4, "little") + out.nValue.to_bytes(8, "little", signed=True) + len(spk).to_bytes(4, "little") + spk
        record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", pre)
        for s in tool.record_carrier_scripts(info, record.encode()):
            tx.vout.append(CTxOut(0, s))
        return tx, parts

    def sign_inputs(self, tx, inputs):
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for k, i in enumerate(inputs):
            if i["key"] is not None:
                # Deterministic (RFC 6979), so a transaction has one weight.
                pub = i["key"].get_pubkey().get_bytes()
                sighash = SegwitV0SignatureHash(keyhash_to_p2pkh_script(hash160(pub)), tx, k, SIGHASH_ALL, i["source"]["amount"])
                tx.wit.vtxinwit[k].scriptWitness.stack = [i["key"].sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub]
        return tx

    def transfer(self, inputs, *, claims=None, nonce=None, shape=None, factors_from=None, claim_reg=None):
        """The transfer and its proof transaction. `claims`: the inputs the
        bundle claims (default: the fee-only ones). `factors_from`: use the
        factors of another transfer (made for that transaction's messages)."""
        node = self.nodes[0]
        tx, parts = self.skeleton(inputs, nonce=nonce, shape=shape)
        if claims is None:
            claims = [k for k, i in enumerate(inputs) if i["fee_only"]]
        prevouts = [{"amount_sat": i["source"]["amount"], "scriptpubkey": i["source"]["spk"].hex()} for i in inputs]
        commits = [self.reg["commitment_root"]] * len(claims)
        # The pair's carrier output is appended; the messages bind the txid of
        # the transaction as it then stands (scriptSigs in place).
        with_carrier = tx_from_hex(node.createqsavefactorspend(tx.serialize().hex(), prevouts, REGISTERED_LANE, commits, [], claims)["hex"])
        assert_equal(len(with_carrier.vout), len(tx.vout) + 1)
        self.sign_inputs(with_carrier, inputs)
        hex_ = with_carrier.serialize().hex()
        messages = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, [], claims)["messages"]
        assert_equal(len(messages), len(claims))
        if factors_from is not None:
            factors = factors_from
        else:
            factors = [self.rs.factor(self.reg, self.rs.slh_sign(self.reg, m)).hex() for m in messages]
        res = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, factors, claims)
        final = self.sign_inputs(tx_from_hex(res["hex"]), inputs)
        assert_equal(final.txid_hex, with_carrier.txid_hex)
        proof = proof_tx_for(node, final, [bytes.fromhex(x) for x in res["proof_witness"]])
        return dict(tx=final, proof=proof, parts=parts, factors=factors, inputs=inputs)

    def caps(self, t):
        """(the fee cap of the transaction, the most a factorless input may pay)."""
        cap = self.tool.recovery_fee_cap(self.info, t["tx"].get_weight())
        return cap, cap // len(t["tx"].vin)

    def refused(self, t, reason, *, mempool=True):
        node = self.nodes[0]
        block_rejected(node, [t["tx"], t["proof"]], reason)
        if mempool:
            mempool_rejected(node, [t["tx"], t["proof"]], reason)

    def check_entry(self, t, nonce=None):
        """Each recovery output is unspent and the node names its one source."""
        node = self.nodes[0]
        for v, part in enumerate(t["parts"]):
            e = node.getqsaverecoveryentry(t["tx"].txid_hex, v)
            assert_equal(e["entry_inputs"], len(t["tx"].vin))
            assert_equal(e["recovery_vouts"], [v])
            assert_equal(len(e["sources"]), 1)
            assert_equal(e["sources"][0]["input_index"], part["input_index"])
            assert_equal(e["sources"][0]["descriptor"], part["desc"].hex())
            assert_equal(e["witness_script"], part["script"].hex())
            assert_equal(e["recovery_id"], part["record"].recovery_id.hex())
            assert_equal(e["amount_sat"], t["tx"].vout[v].nValue)
            if nonce is not None:
                assert_equal(e["recovery_nonce"], nonce.hex())
        # The outputs after the recovery outputs are carriers: none is unspent.
        for v in range(len(t["parts"]), len(t["tx"].vout)):
            assert node.gettxout(t["tx"].txid_hex, v) is None

    def run_test(self):
        node = self.nodes[0]
        tool = self.tool = load_testtx_tool()
        rs = self.rs = RegisteredSpender(self, node, fund=FEE_COIN)
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)

        reg = self.reg = rs.registration(0)
        self.reg_key = tool.derive_key(tool.seed_from_test_mnemonic(), 0)
        assert_equal(tool.p2wpkh_script(self.reg_key), rs.script(reg))

        def fund(spk, amount):
            f = wallet.send_to(from_node=node, scriptPubKey=spk, amount=amount)
            return f["txid"], f["sent_vout"]

        fee_coins = [fund(rs.script(reg), FEE_COIN) + (FEE_COIN,) for _ in range(18)]
        # A coin at the registered address worth more than the fee cap of these transfers.
        big_coin = fund(rs.script(reg), BIG_FEE_COIN) + (BIG_FEE_COIN,)
        self.victims = {}
        # "b" and "c" are two coins at ONE address: the
        # factorless inputs of one transfer spend the same script.
        for name, account, value in (("a", 1, VICTIM_VALUE), ("b", 2, VICTIM_VALUE), ("c", 2, VICTIM_VALUE), ("small", 4, FEE_COIN)):
            key = tool.derive_key(tool.seed_from_test_mnemonic(), 1, account=account)
            self.victims[name] = fund(tool.p2wpkh_script(key), value) + (key,)
        self.generate(wallet, 1, sync_fun=self.no_op)
        # The locks are funded in a block: a bare script of this kind is not
        # relay-standard (the mempool answers "scriptpubkey"), as for the real one.
        self.locks = {}
        funding = []
        for name, fixed in (("prefix", False), ("fixed", True), ("fixed2", True)):
            spk, script_sig = qsb_lock(fixed)
            tx = wallet.create_self_transfer(fee_rate=0)["tx"]
            tx.vout[0].nValue -= LOCK_VALUE
            tx.vout.append(CTxOut(LOCK_VALUE, CScript(spk)))
            assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"], "scriptpubkey")
            funding.append(tx.serialize().hex())
            self.locks[name] = (tx.txid_hex, 1, spk, script_sig)
        self.generateblock(node, output=wallet.get_address(), transactions=funding, sync_fun=self.no_op)
        for name in self.locks:
            assert node.gettxout(self.locks[name][0], 1) is not None
        rs.mine_records(wallet, [reg])
        assert node.getblockcount() <= CUTOFF
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)
        fee_iter = iter(fee_coins)

        def fee_inputs(n):
            return [self.fee_input(next(fee_iter)) for _ in range(n)]

        # ---------------- the lock, without and with fee-only inputs ----------------
        self.log.info("No fee-only inputs: a transfer of the lock by itself is well formed and its script fails")
        for name in ("prefix", "fixed"):
            res, _ = submit_block(node, [self.single_lock_transfer(self.lock_input(name, 500))])
            self.log.info(f"  {name}: {res}")
            assert res is not None and "script-verify-flag-failed" in res, res

        self.log.info("The lock behind fee-only inputs")
        carriers = len(tool.record_carrier_scripts(self.info, tool.EntryRecord(self.info, bytes(32)).encode()))
        outputs = 1 + carriers + 1
        self.log.info(f"  one recovery output, {carriers} record carriers, the pair's carrier output: {outputs} outputs; "
                      f"the lock's input index must be at least {outputs}")
        mover_pk, mover_rnd = bytes([0x6d]) * 32, bytes([0x72]) * 32
        mover_nonce = hashlib.sha256(b"QSAVE/v1/mover" + bytes([0x03]) + mover_pk + mover_rnd).digest()
        for name in ("prefix", "fixed"):
            fees = fee_inputs(outputs)
            self.log.info(f"  {name}: behind {outputs - 1} fee-only inputs the lock's script fails")
            short = self.transfer(fees[:outputs - 1] + [self.lock_input(name, 500)])
            res, _ = submit_block(node, [short["tx"], short["proof"]])
            assert res is not None and "script-verify-flag-failed" in res, res
            self.log.info(f"  {name}: behind {outputs} fee-only inputs it enters recovery (in a block)")
            t = self.transfer(fees + [self.lock_input(name, 500)], nonce=mover_nonce)
            cap, share = self.caps(t)
            self.log.info(f"    weight {t['tx'].get_weight()}, fee {outputs * FEE_COIN + 500} sat, cap {cap} sat, the lock's share {share} sat")
            assert outputs * FEE_COIN + 500 <= cap and 500 <= share
            assert_equal(len(t["tx"].vout), outputs)
            entry = node.testmempoolaccept([t["tx"].serialize().hex(), t["proof"].serialize().hex()])[0]
            assert_equal(entry.get("allowed", False), False)
            self.log.info(f"    the mempool refuses it by script policy: {entry.get('reject-reason', entry.get('package-error'))}")
            block_accepted(node, [t["tx"], t["proof"]])
            assert_equal(node.gettxout(t["tx"].txid_hex, 0)["scriptPubKey"]["hex"], t["parts"][0]["spk"].hex())
            assert_equal(int(round(node.gettxout(t["tx"].txid_hex, 0)["value"] * 100_000_000)), LOCK_VALUE - 500)
            self.check_entry(t, nonce=mover_nonce)
            assert_equal(t["parts"][0]["input_index"], outputs)
        self.log.info("  the entry's nonce is the mover tag of the key that was given: read back from the node")

        self.log.info("A victim's coin, four fee-only inputs and the lock in one transfer are refused (two scripts)")
        # The lock goes behind its fee-only inputs in a transfer of its
        # own, as above, and the victim's coin in another.
        fees = fee_inputs(4)
        t = self.transfer([self.victim_input("a", 300)] + fees + [self.lock_input("fixed2", 400)])
        assert_equal(len(t["tx"].vout), 2 + carriers + 1)
        self.refused(t, "qsave-recovery-entry-mixed-scripts", mempool=False)
        t = self.transfer(fees + [self.lock_input("fixed2", 400)])
        block_accepted(node, [t["tx"], t["proof"]])
        self.check_entry(t)

        # ---------------- the rule, on standard inputs (mempool and block) ----------------
        self.log.info("The rule on standard inputs: fee-only, a victim's coin, fee-only")
        f0, f1 = fee_inputs(2)

        def base(fee=300, **kw):
            return self.transfer([f0, self.victim_input("b", fee), f1], **kw)
        good = base()
        cap, share = self.caps(good)
        self.log.info(f"  weight {good['tx'].get_weight()}, cap {cap} sat, the most the victim's coin may pay {share} sat")
        res = node.testmempoolaccept([good["tx"].serialize().hex(), good["proof"].serialize().hex()])
        assert_equal([r["allowed"] for r in res], [True, True])

        self.log.info("  refused: an input meant as fee-only that no factor claims")
        # It is then a factorless input at another address than the victim's
        # coin, which the one-script rule refuses before the output count is looked at.
        self.refused(base(claims=[0]), "qsave-recovery-entry-mixed-scripts")
        self.refused(base(claims=[2]), "qsave-recovery-entry-mixed-scripts")

        self.log.info("  refused: a second victim's coin claimed as fee-only with the registered address's factor")
        # A small coin, so that the transfer is within the fee caps and the
        # factor is what decides. (A large one is refused before that, by the
        # caps: all of a fee-only input's value is fee.)
        thief = self.transfer([f0, self.victim_input("b", 300), f1, dict(self.victim_input("small", 0), fee_only=True)])
        assert 3 * FEE_COIN + 300 <= self.caps(thief)[0]
        self.refused(thief, BAD_FACTOR)
        large = self.transfer([f0, self.victim_input("b", 300), f1, dict(self.victim_input("c", 0), fee_only=True)])
        self.refused(large, "qsave-recovery-fee-exceeded")
        self.log.info("  refused: the same coin added and not claimed (it has no recovery output)")
        self.refused(self.transfer([f0, self.victim_input("b", 300), f1, dict(self.victim_input("small", 0), fee_only=True)],
                                   claims=[0, 2]), "qsave-recovery-entry-mixed-scripts")

        self.log.info("  refused: fee-only factors made for another transaction")
        other = base(fee=301)
        assert other["tx"].txid_hex != good["tx"].txid_hex
        self.refused(base(factors_from=other["factors"]), BAD_FACTOR)

        self.log.info("  refused: the victim's coin pays one satoshi above its share; accepted at the share")

        def at_share_plus(extra):
            """The victim's coin pays the share cap of THIS transaction plus
            `extra`. The cap follows the weight and the weight the length of
            the signatures (71 or 72 bytes), which change with the fee; so the
            fees near the first transaction's share are tried until one is the
            share of its own transaction plus `extra`."""
            for fee in (share + extra, share + extra + 1, share + extra - 1, share + extra + 2, share + extra - 2):
                t = base(fee=fee)
                if self.caps(t)[1] + extra == fee:
                    return t
            raise AssertionError("no fee near the share is the share of its own transaction")
        over = at_share_plus(1)
        assert 2 * FEE_COIN + self.caps(over)[1] + 1 <= self.caps(over)[0]
        self.refused(over, "qsave-recovery-entry-fee-share-exceeded")
        # Accepted: the largest fee near that share that is within the share
        # of its own transaction (the exact boundary is in the unit case
        # fee_only_fee_rules, where the weight does not move).
        at_share = None
        for fee in range(share + 2, share - 4, -1):
            t = base(fee=fee)
            if fee <= self.caps(t)[1]:
                at_share = t
                self.log.info(f"    accepted with the victim's coin paying {fee} sat of a share of {self.caps(t)[1]} sat")
                break
        assert at_share is not None
        res = node.testmempoolaccept([at_share["tx"].serialize().hex(), at_share["proof"].serialize().hex()])
        assert_equal([r["allowed"] for r in res], [True, True])

        self.log.info("  refused: every input claimed, and an entry record")
        g0, g1 = fee_inputs(2)
        self.refused(self.transfer([g0, g1]), "qsave-recovery-bundle-invalid")

        self.log.info("  refused: two victims' outputs in the other order; accepted in order")
        two = [self.victim_input("b", 300), g0, self.victim_input("c", 200), g1]
        self.refused(self.transfer(two, shape=lambda outs: [outs[1], outs[0]]), "qsave-recovery-entry-output-order")
        ordered = self.transfer(two)
        res = node.testmempoolaccept([ordered["tx"].serialize().hex(), ordered["proof"].serialize().hex()])
        assert_equal([r["allowed"] for r in res], [True, True])

        self.log.info("  accepted by the mempool as a package, and mined")
        res = node.submitpackage([good["tx"].serialize().hex(), good["proof"].serialize().hex()], 0)
        assert_equal(res["package_msg"], "success")
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert good["tx"].txid_hex in node.getblock(mined)["tx"] and good["proof"].txid_hex in node.getblock(mined)["tx"]
        self.check_entry(good)
        assert_equal([p["input_index"] for p in good["parts"]], [1])
        assert_equal(good["tx"].vout[0].nValue, VICTIM_VALUE - 300)

        self.log.info("  refused: a fee-only coin worth more than the fee cap of the transaction")
        heavy = self.transfer([self.fee_input(big_coin), self.victim_input("c", 0)])
        cap_heavy, _ = self.caps(heavy)
        self.log.info(f"    the coin holds {BIG_FEE_COIN} sat, all of it fee; the cap is {cap_heavy} sat")
        assert BIG_FEE_COIN > cap_heavy
        self.refused(heavy, "qsave-recovery-fee-exceeded")

    def single_lock_transfer(self, lock):
        """The transfer of one lock coin by itself (one input, one recovery output)."""
        tool, info = self.tool, self.info
        src = lock["source"]
        nonce = tool.th("QSAVE/test/fee-only-nonce/v1", bytes.fromhex(src["txid"])[::-1] + src["vout"].to_bytes(4, "little"))
        record = tool.EntryRecord(info, nonce)
        desc = tool.source_descriptor(0, src)
        record.source_set_hash = tool.th("PQRECOVERY/source-set/v1", desc)
        record.source_classification_hash = tool.th("PQRECOVERY/source-classification/v1", bytes([tool.CLASS_UNMIGRATED]))
        record.compute_recovery_id()
        script = tool.recovery_witness_script(info, record)
        spk = bytes([0x00, 0x20]) + hashlib.sha256(script).digest()
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(src["txid"], 16), src["vout"]), lock["script_sig"], 0xfffffffd)]
        value = src["amount"] - lock["fee"]
        tx.vout = [CTxOut(value, CScript(spk))]
        pre = (0).to_bytes(4, "little") + value.to_bytes(8, "little", signed=True) + len(spk).to_bytes(4, "little") + spk
        record.recovery_outputs_hash = tool.th("PQRECOVERY/recovery-outputs/v1", pre)
        for s in tool.record_carrier_scripts(info, record.encode()):
            tx.vout.append(CTxOut(0, s))
        return tx


if __name__ == '__main__':
    QSAVEFeeOnlyRecoveryTest(__file__).main()
