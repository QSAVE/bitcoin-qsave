#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: large and bare scripts enter recovery and are released.

Two rules let such coins in. (1) The record of a transfer to recovery
describes a bare non-standard script without its scriptSig, so a scriptSig
that signs the outputs can be used. (2) A release record and a claim
certificate hold the whole source script; one too large for eight OP_RETURN
outputs of 400 bytes (a source of about 3 kB or more) travels in the witness
of the paired proof transaction.

One node, the paired proof transaction, a pool of two groups (2 of 3 each)
and three veto holders, real SLH-DSA-SHA2-128s signatures. Every source below
enters recovery and is released by the pool route: released by the primary
group, completed after the delay, the destination paid.

  bare        a bare script of 9,987 bytes (the size of the PQSB-legacy lock
              mined in December 2026) whose scriptSig is a signature with
              SIGHASH_ALL
  qsb-shaped  a lock of 9,923 bytes with the three properties of the mined
              StarkWare QSB lock that matter here: a pinning stage (a
              signature with SIGHASH_ALL fixed in the script, checked against
              a key recovered from the transaction's digest), two rounds
              whose signatures are SIGHASH_SINGLE over the digest one (so the
              input must sit at or above the output count), and its size.
              Behind four fee-only inputs.
  qsb-mined   only with --qsb-spend-json: the script of the lock mined at
              height 958,306 and spent at 964,199, byte for byte except
              three bytes (see MINED below), with the mined scriptSig except
              three recovered keys
  p2wsh-2700  a P2WSH source with a witness script of 2,700 bytes (the
              Espresso SegWit size). Its certificate still fits the outputs.
  p2wsh-3500  the same at 3,500 bytes. Its certificate is in the witness.
  p2tr-leaf   a Taproot script-path source with a leaf of 3,400 bytes

MINED. The mined lock cannot be spent on another chain as it is: its three
hash-to-signature puzzles each need a search of about 2^46 for the spending
transaction, and a transfer to recovery is a new transaction. So the three
OP_CHECKSIGVERIFY that check a puzzle's result (bytes 61, 4957 and 9881 of
the script) are replaced by OP_2DROP, and the three keys of the scriptSig
that are recovered from the transaction's digest are recovered again for this
transaction. Everything else runs as mined: the pinning signature, the 300
commitments, the 300 signatures with SIGHASH_SINGLE, the revealed preimages,
the selections and both ten-of-ten OP_CHECKMULTISIG. The file is the
mempool.space JSON of transaction 305a24ff...ab07; it is data from outside
the tree and is checked here before use (its txid, and that the unchanged
lock runs for the mined spend).

Refused, each by the mempool and by a block:
  - a certificate changed in the witness (a byte of the source script; a
    byte of the claim hash);
  - the certificate and signatures of another output;
  - a certificate above the ceiling of 200,000 bytes;
  - a certificate that fits its outputs, moved to the witness.
"""
import hashlib
import json

from feature_qsave_pool_walk import (
    CHALLENGE,
    DELAY_PRIMARY,
    KIND_RECOVERY,
    RECORD_CLAIM_CERT,
    QSAVEPoolWalkTest,
    template_script,
)
from feature_qsave_recovery_entry import (
    MANDATORY_HEIGHT,
    REGISTRY_CUTOFF,
    assert_deployment_profile_matches,
    build_ledger_for_node,
    p2wsh,
)
from test_framework.key import ECKey, compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from test_framework.qsave_bare_script import BareScriptRun, parse, push, solve_script_sig, with_pushes_replaced
from test_framework.qsave_factor import (
    REGISTERED_LANE,
    block_accepted,
    hash160,
    load_testtx_tool,
    proof_tx_for,
    submit_block,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import (
    CScript,
    LegacySignatureHash,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.script_util import keyhash_to_p2pkh_script
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

FEE_COIN = 800
SOURCE_VALUE = 1_000_000
ENTRY_FEE = 2_000
BASE_TYPE_P2WSH, BASE_TYPE_P2TR, BASE_TYPE_UNKNOWN_NONSTANDARD = 4, 5, 10
PATH_MARKER, PATH_EXTRACTED = 0, 1
SIGHASH_SINGLE = 3
MAX_OUTPUT_RECORD_BYTES = 3_200
MAX_WITNESS_RECORD_BYTES = 200_000
OP_0, OP_1, OP_IF, OP_ENDIF, OP_DROP, OP_2DROP = 0x00, 0x51, 0x63, 0x68, 0x75, 0x6d
OP_OVER, OP_ROT, OP_SWAP, OP_EQUALVERIFY, OP_HASH160 = 0x78, 0x7b, 0x7c, 0x88, 0xa9
OP_CHECKSIGVERIFY, OP_CHECKMULTISIG = 0xad, 0xae
MINED_TXID = "305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07"
MINED_LOCK_BYTES = 9_923
MINED_PUZZLE_CHECKS = (61, 4957, 9881)


def test_key(tag):
    k = ECKey()
    k.set(bytes([tag]) * 32, compressed=True)
    return k


def filler(n_bytes):
    """Exactly `n_bytes` of script that does nothing: data pushes inside a
    branch that is never run (OP_0 OP_IF ... OP_ENDIF)."""
    assert n_bytes >= 3 + 2
    out = bytes([OP_0, OP_IF])
    left = n_bytes - 3
    while left:
        # A push of d bytes costs d + 1 (d <= 75), d + 2 (d <= 255) or d + 3.
        take = min(left, 523)
        if take == 77 or take == 258:
            take -= 2  # leave room so that the next push is not a lone byte
        d = take - (1 if take <= 76 else 2 if take <= 257 else 3)
        if d <= 0:
            d, take = 0, 1
        chunk = push(bytes([0x51]) * d) if d else bytes([OP_0])
        assert len(chunk) == take, (take, len(chunk))
        out += chunk
        left -= take
    out += bytes([OP_ENDIF])
    assert len(out) == n_bytes
    return out


def bare_sig_lock(key, size):
    """<key> OP_CHECKSIGVERIFY, filler, OP_1: a bare script of `size` bytes."""
    head = push(key.get_pubkey().get_bytes()) + bytes([OP_CHECKSIGVERIFY])
    return head + filler(size - len(head) - 1) + bytes([OP_1])


def qsb_shaped_lock(size):
    """(scriptPubKey, scriptSig before the pinning key is recovered).

    The pinning stage of the mined lock, with its puzzle check left out:
        <sig_nonce, SIGHASH_ALL> OP_OVER OP_CHECKSIGVERIFY OP_DROP
    then filler to the size, then two rounds in the shape mined in 2026 (both
    end in OP_CHECKMULTISIG, the first result left on the stack): each a
    HASH160 preimage check and a 1-of-1 multisig over a signature fixed in the
    script with SIGHASH_SINGLE over the digest one."""
    one = (1).to_bytes(32, "little")
    k1, k2, kn = test_key(0x58), test_key(0x59), test_key(0x5a)
    sig1 = k1.sign_ecdsa(one, rfc6979=True) + bytes([SIGHASH_SINGLE])
    sig2 = k2.sign_ecdsa(one, rfc6979=True) + bytes([SIGHASH_SINGLE])
    # Any valid (r, s): the key that goes with it is recovered per transaction.
    sig_nonce = kn.sign_ecdsa(hashlib.sha256(b"QSAVE/test/sig-nonce").digest(), rfc6979=True) + bytes([SIGHASH_ALL])
    pre1, pre2 = bytes([0x42]) * 20, bytes([0x43]) * 20
    pin = push(sig_nonce) + bytes([OP_OVER, OP_CHECKSIGVERIFY, OP_DROP])
    rounds = bytes([OP_HASH160]) + push(hash160(pre1)) + bytes([OP_EQUALVERIFY]) + push(sig1) + bytes([OP_1, OP_ROT, OP_1, OP_CHECKMULTISIG])
    rounds += bytes([OP_SWAP, OP_HASH160]) + push(hash160(pre2)) + bytes([OP_EQUALVERIFY, OP_ROT, OP_ROT])
    rounds += push(sig2) + bytes([OP_1, OP_ROT, OP_1, OP_CHECKMULTISIG])
    lock = pin + filler(size - len(pin) - len(rounds)) + rounds
    assert_equal(len(lock), size)
    placeholder = bytes([0x02]) + bytes(32)  # replaced by the recovered key
    script_sig = bytes([OP_0]) + push(k2.get_pubkey().get_bytes()) + push(pre2) + bytes([OP_0]) + push(k1.get_pubkey().get_bytes()) + push(pre1) + push(placeholder)
    return lock, script_sig


def load_mined_lock(path):
    """(scriptPubKey with the three puzzle checks replaced, mined scriptSig),
    from the mempool.space JSON of the mined spend. The file is data from
    outside the tree: nothing in it is trusted before it is checked."""
    with open(path, encoding="utf8") as f:
        j = json.load(f)
    tx = CTransaction()
    tx.version, tx.nLockTime = j["version"], j["locktime"]
    for v in j["vin"]:
        tx.vin.append(CTxIn(COutPoint(int(v["txid"], 16), v["vout"]), bytes.fromhex(v.get("scriptsig", "")), v["sequence"]))
    for o in j["vout"]:
        tx.vout.append(CTxOut(o["value"], bytes.fromhex(o["scriptpubkey"])))
    assert_equal(tx.txid_hex, MINED_TXID)  # the inputs' scriptSigs and the outputs are those of the mined transaction
    lock = bytes.fromhex(j["vin"][1]["prevout"]["scriptpubkey"])
    script_sig = bytes(tx.vin[1].scriptSig)
    assert_equal(len(lock), MINED_LOCK_BYTES)
    # The unchanged lock runs for the mined spend under this file's interpreter:
    # six signature checks, all true.
    run = BareScriptRun(tx, 1, lock)
    final = run.run(script_sig)
    assert final[-1] == b"\x01"
    assert_equal([(name, pos) for name, pos, ok in run.checks if ok],
                 [("OP_CHECKSIGVERIFY", 58), ("OP_CHECKSIGVERIFY", 61), ("OP_CHECKSIGVERIFY", 4957), ("OP_CHECKMULTISIG", 4998),
                  ("OP_CHECKSIGVERIFY", 9881), ("OP_CHECKMULTISIG", 9922)])
    positions = {pos: op for op, data, pos in parse(lock) if data is None}
    patched = bytearray(lock)
    for pos in MINED_PUZZLE_CHECKS:
        assert_equal(positions[pos], OP_CHECKSIGVERIFY)
        patched[pos] = OP_2DROP
    assert_equal(sum(1 for a, b in zip(lock, patched) if a != b), 3)
    return bytes(patched), script_sig


class QSAVELargeSourceReleaseTest(QSAVEPoolWalkTest):
    def add_options(self, parser):
        super().add_options(parser)
        parser.set_defaults(carrier="pair")
        parser.add_argument("--qsb-spend-json", dest="qsb_spend_json", default=None,
                            help="the mempool.space JSON of the mined QSB spend 305a24ff...ab07 (kept outside the tree)")

    def set_test_params(self):
        super().set_test_params()
        self.rpc_timeout = 600

    # ---- sources ----------------------------------------------------------

    def fund(self, spk, amount):
        """A wallet transaction with one more output; mined later in a block
        (a bare script of this kind is not relay-standard)."""
        tx = self.wallet.create_self_transfer(fee_rate=0)["tx"]
        tx.vout[0].nValue -= amount
        tx.vout.append(CTxOut(amount, CScript(spk)))
        self.funding.append(tx.serialize().hex())
        return tx.txid_hex, 1

    def source(self, txid, vout, spk, base_type, path_kind, path, amount=SOURCE_VALUE):
        return {"txid": txid, "vout": vout, "amount": amount, "spk": bytes(spk), "coinbase": False,
                "base_type": base_type, "path_kind": path_kind, "executed_path": bytes(path)}

    def held(self, tx, vout, script, record, desc):
        """The coin in recovery, as the release builder takes it."""
        assert_equal(template_script(self.control, record, {"kind": KIND_RECOVERY}), bytes(script))
        out = self.nodes[0].gettxout(tx.txid_hex, vout)
        assert_equal(out["scriptPubKey"]["hex"], p2wsh(bytes(script)).hex())
        entry = self.nodes[0].getqsaverecoveryentry(tx.txid_hex, vout)
        assert_equal(len(entry["sources"]), 1)
        assert_equal(entry["sources"][0]["descriptor"], desc.hex())
        return {"txid": tx.txid_hex, "vout": vout, "value": tx.vout[vout].nValue, "spk": p2wsh(bytes(script)), "script": bytes(script),
                "record": record, "desc": desc, "meta": {"kind": KIND_RECOVERY}, "height": self.nodes[0].getblockcount()}

    def enter_alone(self, name, source, sign):
        """The transfer of one coin: one input, one recovery output."""
        node, tool = self.nodes[0], self.tool
        tx, script, record = tool.build_redirect(self.info, source, fee=ENTRY_FEE, sign=sign)
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        how = "mempool" if res["allowed"] else f"block only (the mempool: {res['reject-reason']})"
        block_accepted(node, [tx])
        desc = tool.source_descriptor(0, source)
        self.log.info(f"  {name}: in recovery; source script {len(source['spk']) + len(source['executed_path'])} bytes, "
                      f"transfer weight {tx.get_weight()}, {how}")
        return self.held(tx, 0, script, record, desc)

    def enter_behind_fee_inputs(self, name, lock_out, lock_spk, script_sig_template, fee_coins):
        """The transfer of a QSB-kind lock: four fee-only inputs, then the
        lock; its recovery output, the record's two carriers, the pair's
        carrier output."""
        node, tool, info, th = self.nodes[0], self.tool, self.info, self.tool.th
        fees = [tool.p2wpkh_source_from_node(node, txid, vout, self.reg_key) for txid, vout in fee_coins]
        lock_src = self.source(lock_out[0], lock_out[1], lock_spk, BASE_TYPE_UNKNOWN_NONSTANDARD, PATH_MARKER, b"")
        sources = fees + [lock_src]
        n = len(sources)
        nonce = th("QSAVE/test/large-source-nonce/v1", bytes.fromhex(lock_out[0])[::-1])
        descs = [tool.source_descriptor(k, s) for k, s in enumerate(sources)]
        record = tool.EntryRecord(info, nonce)
        record.source_set_hash = th("PQRECOVERY/source-set/v1", b"".join(descs))
        record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([tool.CLASS_UNMIGRATED]) * n)
        record.compute_recovery_id()
        one = tool.EntryRecord(info, nonce)
        one.source_set_hash = th("PQRECOVERY/source-set/v1", descs[-1])
        one.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([tool.CLASS_UNMIGRATED]))
        one.compute_recovery_id()
        script = tool.recovery_witness_script(info, one)
        spk = p2wsh(script)
        tx = CTransaction()
        tx.version = 2
        for s in sources:
            tx.vin.append(CTxIn(COutPoint(int(s["txid"], 16), s["vout"]), b"", 0xfffffffd))
        value = lock_src["amount"] - 500
        tx.vout.append(CTxOut(value, CScript(spk)))
        record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1",
                                          (0).to_bytes(4, "little") + value.to_bytes(8, "little", signed=True) + len(spk).to_bytes(4, "little") + spk)
        for s in tool.record_carrier_scripts(info, record.encode()):
            tx.vout.append(CTxOut(0, s))
        claims = list(range(n - 1))
        prevouts = [{"amount_sat": s["amount"], "scriptpubkey": s["spk"].hex()} for s in sources]
        commits = [self.reg["commitment_root"]] * len(claims)
        # The pair's carrier output is appended. From here every output is
        # final, so the lock's scriptSig can be made: its keys are recovered
        # from the digest of this transaction (the legacy digest leaves every
        # scriptSig out, so it does not depend on what is put there).
        tx = tx_from_hex(node.createqsavefactorspend(tx.serialize().hex(), prevouts, REGISTERED_LANE, commits, [], claims)["hex"])
        assert_equal(len(tx.vout), n - 1)  # the lock's index is the output count
        lock_sig, run = solve_script_sig(tx, n - 1, lock_spk, script_sig_template)
        tx.vin[n - 1].scriptSig = CScript(lock_sig)

        def sign_fee_inputs(t):
            t.wit.vtxinwit = [CTxInWitness() for _ in t.vin]
            pub = self.reg_key.get_pubkey().get_bytes()
            for k in claims:
                sighash = SegwitV0SignatureHash(keyhash_to_p2pkh_script(hash160(pub)), t, k, SIGHASH_ALL, sources[k]["amount"])
                t.wit.vtxinwit[k].scriptWitness.stack = [self.reg_key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub]
            return t
        sign_fee_inputs(tx)
        hex_ = tx.serialize().hex()
        messages = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, [], claims)["messages"]
        factors = [self.rs.factor(self.reg, self.rs.slh_sign(self.reg, m)).hex() for m in messages]
        res = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, factors, claims)
        final = sign_fee_inputs(tx_from_hex(res["hex"]))
        assert_equal(final.txid_hex, tx.txid_hex)
        assert_equal(bytes(final.vin[n - 1].scriptSig), lock_sig)
        proof = proof_tx_for(node, final, [bytes.fromhex(x) for x in res["proof_witness"]])
        cap = tool.recovery_fee_cap(info, final.get_weight())
        assert (n - 1) * FEE_COIN + 500 <= cap and 500 <= cap // n, (cap, final.get_weight())
        block_accepted(node, [final, proof])
        solved = ", ".join(f"push {k}" for k in sorted(run.solved))
        self.log.info(f"  {name}: in recovery behind {n - 1} fee-only inputs; lock {len(lock_spk)} bytes, scriptSig {len(lock_sig)} bytes, "
                      f"keys recovered for this transaction: {solved}; signature checks run: {len(run.checks)}; "
                      f"transfer weight {final.get_weight()}, fee cap {cap} sat")
        return self.held(final, 0, script, one, descs[-1])

    # ---- the release -------------------------------------------------------

    def release_and_complete(self, name, coin, destination, *, expect_witness, built=None):
        """Released by the primary group, completed after the delay. `built`:
        a release made earlier, as (release, pending, certificate)."""
        node = self.nodes[0]
        if built is None:
            release, pending = self.build_release(coin, 0, destination)
            cert_bytes = self.last_certificate
        else:
            release, pending, cert_bytes = built
        in_witness = len(cert_bytes) > MAX_OUTPUT_RECORD_BYTES
        assert_equal(in_witness, expect_witness)
        stack = self.proofs[release.txid_hex].wit.vtxinwit[0].scriptWitness.stack
        assert_equal([item[16] for item in stack], [3, 5] if in_witness else [5])
        n_outputs = 2 if in_witness else 2 + (len(cert_bytes) + 399) // 400
        assert_equal(len(release.vout), n_outputs)
        pending["txid"] = self.accept(release)
        assert self.utxo(coin["txid"], coin["vout"]) is None
        self.generate(node, DELAY_PRIMARY - 1)
        done = self.accept(self.build_completion(pending))
        assert_equal(self.utxo(done, 0)["scriptPubKey"]["hex"], destination.hex())
        assert_equal(int(round(self.utxo(done, 0)["value"] * 100_000_000)), pending["destination_amount"])
        self.log.info(f"  {name}: released and completed; certificate {len(cert_bytes)} bytes, "
                      f"{'in the witness' if in_witness else 'in ' + str(n_outputs - 2) + ' outputs'}; "
                      f"release and proof transaction {self.total_weight(release)} weight units; "
                      f"the destination received {pending['destination_amount']} sat of {coin['value']}")
        return release

    def refused_both(self, tx, reason):
        """Refused by a block with `reason`, and by the mempool (which may
        name a package-level reason of its own; it is logged)."""
        node = self.nodes[0]
        txs = self.with_proof(tx)
        res = node.testmempoolaccept([t.serialize().hex() for t in txs])
        assert not any(r.get("allowed", False) for r in res), res
        mempool_reason = next((r.get("reject-reason") or r.get("package-error") for r in res
                               if r.get("reject-reason") or r.get("package-error")), None)
        assert mempool_reason is not None, res
        tip = node.getbestblockhash()
        got, _ = submit_block(node, txs)
        assert_equal(got, reason)
        assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"    refused by a block: {reason}; by the mempool: {mempool_reason}")

    def run_test(self):
        node = self.nodes[0]
        assert self.pair, "this test is for the paired proof transaction"
        wallet = self.wallet = MiniWallet(node)
        tool = self.tool = load_testtx_tool()
        self.info = node.getqsaveinfo()
        self.ledger = build_ledger_for_node(self.gen, node, pool_control_override=self.control)
        assert_deployment_profile_matches(node, self.ledger)
        rs = self.rs = RegisteredSpender(self, node, fund=FEE_COIN)
        self.generate(wallet, 110)
        reg = self.reg = rs.registration(0)
        self.reg_key = tool.derive_key(tool.seed_from_test_mnemonic(), 0)
        assert_equal(tool.p2wpkh_script(self.reg_key), rs.script(reg))
        mined = load_mined_lock(self.options.qsb_spend_json) if self.options.qsb_spend_json else None

        # ---- funding, below the height at which advance registration ends ----
        self.funding = []
        key_a, key_c, key_d = test_key(0x61), test_key(0x63), test_key(0x64)
        bare = bare_sig_lock(key_a, 9_987)
        shaped, shaped_sig = qsb_shaped_lock(MINED_LOCK_BYTES)
        wscripts = {size: push(key_c.get_pubkey().get_bytes()) + bytes([OP_CHECKSIGVERIFY]) + filler(size - 36) + bytes([OP_1]) for size in (2_700, 3_500)}
        xonly, _ = compute_xonly_pubkey(key_d.get_bytes())
        leaf = push(xonly) + bytes([OP_CHECKSIGVERIFY]) + filler(3_400 - 35) + bytes([OP_1])
        assert_equal((len(bare), len(wscripts[2_700]), len(wscripts[3_500]), len(leaf)), (9_987, 2_700, 3_500, 3_400))
        tap = taproot_construct(xonly, [("leaf", CScript(leaf))])
        small_script = push(key_c.get_pubkey().get_bytes()) + bytes([0xac])  # <key> OP_CHECKSIG
        outs = {"bare": self.fund(bare, SOURCE_VALUE), "shaped": self.fund(shaped, SOURCE_VALUE),
                "w2700": self.fund(p2wsh(wscripts[2_700]), SOURCE_VALUE), "w3500": self.fund(p2wsh(wscripts[3_500]), SOURCE_VALUE),
                "leaf": self.fund(bytes(tap.scriptPubKey), SOURCE_VALUE), "small": self.fund(p2wsh(small_script), SOURCE_VALUE)}
        if mined:
            outs["mined"] = self.fund(mined[0], SOURCE_VALUE)
        self.generateblock(node, output=wallet.get_address(), transactions=self.funding, sync_fun=self.no_op)
        fee_coins = []
        for _ in range(8):
            f = wallet.send_to(from_node=node, scriptPubKey=rs.script(reg), amount=FEE_COIN)
            fee_coins.append((f["txid"], f["sent_vout"]))
        self.generate(wallet, 1, sync_fun=self.no_op)
        rs.mine_records(wallet, [reg])
        assert node.getblockcount() <= REGISTRY_CUTOFF
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)
        destination = bytes(CScript([0, bytes([0x99]) * 20]))

        # ---- every source enters recovery ----
        self.log.info("Every source enters recovery")

        def sign_bare(tx):
            sighash, err = LegacySignatureHash(CScript(bare), tx, 0, SIGHASH_ALL)
            assert err is None
            tx.vin[0].scriptSig = CScript([key_a.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL])])

        def sign_wsh(script):
            def sign(tx):
                sighash = SegwitV0SignatureHash(CScript(script), tx, 0, SIGHASH_ALL, SOURCE_VALUE)
                tx.wit.vtxinwit[0].scriptWitness.stack = [key_c.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), script]
            return sign

        def sign_leaf(tx):
            spent = [CTxOut(SOURCE_VALUE, tap.scriptPubKey)]
            msg = TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=CScript(leaf), codeseparator_pos=0xffffffff)
            control = bytes([tap.leaves["leaf"].version | tap.negflag]) + tap.internal_pubkey + tap.leaves["leaf"].merklebranch
            tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(key_d.get_bytes(), msg), leaf, control]

        coins = {}
        coins["bare"] = self.enter_alone("bare (9,987 bytes, SIGHASH_ALL signature in the scriptSig)",
                                         self.source(*outs["bare"], bare, BASE_TYPE_UNKNOWN_NONSTANDARD, PATH_MARKER, b""), sign_bare)
        self.log.info("  the QSB-shaped lock in a transfer of its own (no fee-only inputs): its script fails")
        alone, _, _ = tool.build_redirect(self.info, self.source(*outs["shaped"], shaped, BASE_TYPE_UNKNOWN_NONSTANDARD, PATH_MARKER, b""), fee=ENTRY_FEE)
        alone.vin[0].scriptSig = CScript(solve_script_sig_or_template(alone, 0, shaped, shaped_sig))
        res, _ = submit_block(node, [alone])
        assert res is not None and "script-verify-flag-failed" in res, res
        coins["shaped"] = self.enter_behind_fee_inputs("qsb-shaped", outs["shaped"], shaped, shaped_sig, fee_coins[:4])
        if mined:
            coins["mined"] = self.enter_behind_fee_inputs("qsb-mined (the mined script, three bytes changed)", outs["mined"], mined[0], mined[1], fee_coins[4:8])
        for size, key in ((2_700, "w2700"), (3_500, "w3500")):
            coins[key] = self.enter_alone(f"p2wsh-{size}", self.source(*outs[key], p2wsh(wscripts[size]), BASE_TYPE_P2WSH, PATH_EXTRACTED, wscripts[size]),
                                          sign_wsh(wscripts[size]))
        coins["leaf"] = self.enter_alone("p2tr-leaf (3,400 bytes)", self.source(*outs["leaf"], bytes(tap.scriptPubKey), BASE_TYPE_P2TR, PATH_EXTRACTED, leaf), sign_leaf)

        def sign_small(tx):
            sighash = SegwitV0SignatureHash(CScript(small_script), tx, 0, SIGHASH_ALL, SOURCE_VALUE)
            tx.wit.vtxinwit[0].scriptWitness.stack = [key_c.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), small_script]
        coins["small"] = self.enter_alone("a small P2WSH source, for the negatives", self.source(*outs["small"], p2wsh(small_script), BASE_TYPE_P2WSH, PATH_EXTRACTED, small_script), sign_small)
        self.generate(node, CHALLENGE)  # the challenge period of the evidence class

        # ---- refusals, on the bare source and the QSB-shaped one ----
        self.log.info("Refused: a certificate changed, swapped, too large, or moved")
        release, release_pending = self.build_release(coins["bare"], 0, destination)
        cert = self.last_certificate
        proof = self.proofs[release.txid_hex]
        good = list(proof.wit.vtxinwit[0].scriptWitness.stack)
        assert_equal(good[0][17:], cert)

        def with_stack(stack, reason):
            proof.wit.vtxinwit[0].scriptWitness.stack = stack
            self.refused_both(release, reason)
            proof.wit.vtxinwit[0].scriptWitness.stack = good
        at_script = good[0].index(bare[:40]) + 5_000
        changed = bytearray(good[0])
        changed[at_script] ^= 1
        self.log.info("  one bit of the source script changed in the witness")
        with_stack([bytes(changed), good[1]], "qsave-release-source-uncovered")
        changed = bytearray(good[0])
        changed[17 + 6] ^= 1  # the first byte of the claim hash
        self.log.info("  one bit of the claim hash changed in the witness")
        with_stack([bytes(changed), good[1]], "qsave-pending-output-invalid")
        other_release, other_pending = self.build_release(coins["shaped"], 0, destination)
        other_cert = self.last_certificate
        other = list(self.proofs[other_release.txid_hex].wit.vtxinwit[0].scriptWitness.stack)
        self.log.info("  the certificate and the signatures of another output")
        with_stack(other, "qsave-release-source-uncovered")
        self.log.info("  the certificate of another output under this release's signatures")
        with_stack([other[0], good[1]], "qsave-release-source-uncovered")
        self.log.info(f"  a certificate of {MAX_WITNESS_RECORD_BYTES + 1} bytes (one above the ceiling)")
        with_stack([good[0] + bytes(MAX_WITNESS_RECORD_BYTES + 1 - len(cert)), good[1]], "qsave-pair-witness-noncanonical")
        self.log.info("  a byte after the certificate")
        with_stack([good[0] + b"\x00", good[1]], "malformed-qsave-recovery-record")
        self.log.info("  the signatures alone (the certificate stripped)")
        with_stack([good[1]], "qsave-release-record-missing")
        self.log.info("  a certificate that fits its outputs, with a second copy in the witness")
        small_release, _ = self.build_release(coins["small"], 0, destination)
        small_cert = self.last_certificate
        assert len(small_cert) <= MAX_OUTPUT_RECORD_BYTES
        small_proof = self.proofs[small_release.txid_hex]
        small_good = list(small_proof.wit.vtxinwit[0].scriptWitness.stack)
        small_proof.wit.vtxinwit[0].scriptWitness.stack = [bytes.fromhex(self.ledger["recovery_magic"]) + bytes([RECORD_CLAIM_CERT]) + small_cert] + small_good
        self.refused_both(small_release, "qsave-pair-witness-noncanonical")
        small_proof.wit.vtxinwit[0].scriptWitness.stack = small_good

        # ---- every source is released by the pool route ----
        self.log.info("Every source is released by the pool route and completed")
        self.release_and_complete("bare", coins["bare"], destination, expect_witness=True, built=(release, release_pending, cert))
        self.release_and_complete("qsb-shaped", coins["shaped"], destination, expect_witness=True, built=(other_release, other_pending, other_cert))
        if mined:
            self.release_and_complete("qsb-mined", coins["mined"], destination, expect_witness=True)
        self.release_and_complete("p2wsh-2700", coins["w2700"], destination, expect_witness=False)
        self.release_and_complete("p2wsh-3500", coins["w3500"], destination, expect_witness=True)
        self.release_and_complete("p2tr-leaf", coins["leaf"], destination, expect_witness=True)
        self.release_and_complete("the small source", coins["small"], destination, expect_witness=False)
        self.log.info("Done" + ("" if mined else " (the mined lock was not run: no --qsb-spend-json)"))

def solve_script_sig_or_template(tx, index, script, script_sig):
    """The scriptSig with the pinning key recovered for `tx`, for a case where
    the rounds are expected to fail (the interpreter stops there)."""
    run = BareScriptRun(tx, index, script, solve=True)
    try:
        run.run(script_sig)
    except AssertionError:
        pass
    return with_pushes_replaced(script_sig, run.solved)


if __name__ == '__main__':
    QSAVELargeSourceReleaseTest(__file__).main()
