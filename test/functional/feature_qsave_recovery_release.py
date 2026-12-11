#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE protective recovery: the owner's release from recovery, by route 1.

One node on -qsaveprofile=regtest-recovery-v01 with the paired proof
transaction as carrier and a registered-route registry in force. The coins are
P2WPKH coins of the public BIP39 test mnemonic whose registration record was
mined before advance registration ends. Each is redirected to recovery by a
factorless spend at the mandatory stage, and released by its owner through
route 1 (the pre-committed route): the release carries a real SLH-DSA-SHA2-128s
signature, by the key registered for the SOURCE coin, over the release message,
which binds the exact release transaction. The factor travels as a
RELEASE_ARTIFACT record in the witness of the release's proof transaction; the
release record in the outputs has an empty artifact.

Why the paired carrier: under the OP_RETURN carrier a release record is at
most 8 chunks of 400 bytes, and the factor is over 8,000 bytes. A route
release that the node accepts therefore exists under the paired carrier only.
(feature_qsave_pool_switches.py --scenario=owner-on asserts the refusal under
the OP_RETURN carrier.)

What is tested, each refusal by the mempool and by a block:
- the exact-transaction digest: the lock time, the version or an input's
  sequence changed after the factor was made (qsave-release-proof-invalid);
- the release record split into other chunks
  (qsave-carrier-layout-noncanonical);
- one bit of the factor changed (qsave-release-proof-invalid);
- a recovery output cannot be wrapped into a new entry
  (qsave-recovery-rewrap-forbidden);
- destination rules: a release to OP_RETURN, back into the same recovery
  output (with and without the script disclosed), and into a fresh recovery
  output (qsave-release-destination-invalid). In each the factor is a valid
  signature for that very transaction, so the destination is the only fault;
- the release without its proof transaction (qsave-pair-proof-tx-missing);
- the correct release is accepted to the mempool as a package and mined;
- a release of two recovery outputs in one transaction under route 1 is
  refused (qsave-release-route-unknown): route 1 takes one item. The same
  two-item release named as route 2 and carrying the route-1 factor is
  refused (qsave-release-proof-invalid). Each output is then released alone,
  both in one block.

Not here: an accepted release by route 2 (the seed proof) is in
feature_qsave_release_factors.py; that an aggregate message binds the complete
item list is a unit test (qsave_recovery_routes_tests.cpp).

The byte constructions are the third-implementation helpers of
feature_qsave_recovery_entry.py (imported), plus the release record, the
release message and the exact-transaction digest below.
"""

from feature_qsave_recovery_entry import (
    MANDATORY_HEIGHT,
    QSAVE_COMMON_ARGS,
    REGISTRY_CUTOFF,
    EntryRecord,
    assert_deployment_profile_matches,
    carrier_scripts,
    encode_source_descriptor,
    load_ledger,
    p2wsh,
    registry_args,
    s64le,
    th,
    u16le,
    u32le,
    witness_script,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.qsave_factor import (
    block_rejected,
    derive_family_key,
    mempool_rejected,
    proof_tx_for,
    sign_first_factor,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

RECORD_RELEASE, RECORD_RELEASE_ARTIFACT = 2, 8
# Source descriptor of a P2WPKH coin spent by its key: base type P2WPKH (3),
# class UNMIGRATED (0), path MARKER (0), no executed path.
BASE_TYPE_P2WPKH, CLASS_UNMIGRATED, PATH_MARKER = 3, 0, 0
ENTRY_FEE = 2000
# A route-1 release and its proof transaction weigh about 9,700 units together
# (2,430 vB). The fee has to reach the relay floor of the package and stay
# under the recovery fee cap, which counts both transactions.
RELEASE_FEE = 4000
BAD_PROOF = "qsave-release-proof-invalid"


def release_message(ledger, record, spent_txid_hex, spent_vout, dest_spk, dest_value, tx_digest):
    from hashlib import sha256
    pre = (bytes.fromhex(ledger["network_id"]) + bytes.fromhex(ledger["activation_id"]) +
           record.recovery_id + record.source_set_hash +
           bytes.fromhex(spent_txid_hex)[::-1] + u32le(spent_vout) +
           sha256(dest_spk).digest() + s64le(dest_value) + tx_digest)
    return th("PQRECOVERY/release-message/v2", pre)


def release_tx_digest(tx, spent_outputs, n_plain_outputs, record_binding):
    """The exact-transaction digest (release.h ComputeReleaseTxDigest).
    spent_outputs: one (amount, scriptPubKey bytes) per input, in input order.
    Reads tx.version, tx.nLockTime, every input's outpoint and sequence, and
    the first n_plain_outputs outputs."""
    from hashlib import sha256
    pre = u32le(tx.version) + u32le(tx.nLockTime) + u32le(len(tx.vin))
    for txin, (amount, spk) in zip(tx.vin, spent_outputs, strict=True):
        pre += (txin.prevout.hash.to_bytes(32, "little") + u32le(txin.prevout.n) +
                u32le(txin.nSequence) + s64le(amount) + sha256(spk).digest())
    pre += u32le(n_plain_outputs)
    for out in tx.vout[:n_plain_outputs]:
        spk = bytes(out.scriptPubKey)
        pre += s64le(out.nValue) + u32le(len(spk)) + spk
    pre += record_binding
    return th("PQRECOVERY/release-tx-digest/v1", pre)


def release_record_binding(route_number, items):
    """record.h ReleaseRecordBinding: the record encoded with an empty artifact."""
    return th("PQRECOVERY/release-record-binding/v1", encode_release_record(route_number, items, b""))


def aggregate_release_message(item_messages):
    pre = u32le(len(item_messages)) + b"".join(item_messages)
    return th("PQRECOVERY/aggregate-release/v1", pre)


def encode_release_record(route_number, items, artifact):
    """items: list of (nonce, [source_descriptor_bytes]) or
    (nonce, [source_descriptor_bytes], disclosed_destination_witness_script).
    Release record version 2; route 1 = pre-committed, 2 = release-proved."""
    body = u16le(2) + bytes([route_number]) + u32le(len(items))
    for item in items:
        nonce, descs = item[0], item[1]
        disclosed = item[2] if len(item) > 2 else b""
        body += nonce + u32le(len(descs))
        for d in descs:
            body += d
        body += u32le(len(disclosed)) + disclosed
    body += u32le(len(artifact)) + artifact
    return body


def release_tx(ledger, coins, route_number, destinations, *, artifact=b"", disclosed=None, chunk_size=400):
    """A release of `coins` (recovery outputs, one input each) paying
    destinations[k] = (scriptPubKey, value) for coin k, with its RELEASE record
    in OP_RETURN outputs. Returns (tx, items); items is the record's item list.
    `artifact` is the route artifact inside the record (empty under the paired
    carrier, where the factor travels in the proof transaction)."""
    disclosed = disclosed or [b""] * len(coins)
    items = [(c["record"].recovery_nonce, [c["desc"]], d) for c, d in zip(coins, disclosed, strict=True)]
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), c["vout"])) for c in coins]
    tx.vout = [CTxOut(value, CScript(spk)) for spk, value in destinations]
    for s in carrier_scripts(ledger, encode_release_record(route_number, items, artifact), chunk_size=chunk_size, kind=RECORD_RELEASE):
        tx.vout.append(CTxOut(0, s))
    tx.wit.vtxinwit = [CTxInWitness() for _ in coins]
    for i, c in enumerate(coins):
        tx.wit.vtxinwit[i].scriptWitness.stack = [b"\x01", c["script"]]
    return tx, items


def release_item_messages(ledger, coins, route_number, destinations, tx, items):
    """The release message of each item of `tx` (release.h ComputeReleaseMessage)."""
    digest = release_tx_digest(tx, [(c["value"], c["spk"]) for c in coins], len(coins),
                               release_record_binding(route_number, items))
    return [release_message(ledger, c["record"], c["txid"], c["vout"], spk, value, digest)
            for c, (spk, value) in zip(coins, destinations, strict=True)]


def with_release_artifact(node, ledger, tx, artifact):
    """Paired carrier: the release with the reserved carrier output last, and
    the proof transaction whose witness is the RELEASE_ARTIFACT record. Call it
    when nothing else of `tx` will change: the proof transaction spends it."""
    tx.vout.append(CTxOut(0, bytes.fromhex(node.getqsaveinfo()["pair_carrier_script"])))
    magic = bytes.fromhex(ledger["recovery_magic"])
    return [tx, proof_tx_for(node, tx, [magic + bytes([RECORD_RELEASE_ARTIFACT]) + artifact])]


class RegisteredOwner:
    """The owner of registered coins: P2WPKH addresses of the public BIP39
    test mnemonic, each with a registration (an SLH-DSA-SHA2-128s key) made by
    build/bin/test_qsave_factor.

        owner = RegisteredOwner(test, node, ledger, wallet)
        reg = owner.registration(0)
        outpoints = owner.fund(reg, 2)       # unconfirmed; mine a block
        owner.anchor([reg])                  # a block at or below the height at which advance registration ends
        ... reach the mandatory stage ...
        coin = owner.redirect(reg, outpoints[0], nonce)   # mine a block
        txs = owner.release(coin, destination, value)     # [release, proof]

    The node needs the registry of feature_qsave_recovery_entry.registry_args."""

    def __init__(self, test, node, ledger, wallet):
        self.test, self.node, self.ledger, self.wallet = test, node, ledger, wallet
        self.rs = RegisteredSpender(test, node)
        self.amount = self.rs.fund_amount

    def registration(self, index):
        return self.rs.registration(index, "p2wpkh")

    def fund(self, reg, count=1):
        return self.rs.fund(self.wallet, reg, count)

    def anchor(self, regs):
        """Mine the registration records, at or below the height at which advance registration ends."""
        self.rs.mine_records(self.wallet, regs)
        assert self.node.getblockcount() <= REGISTRY_CUTOFF

    def key(self, reg):
        return derive_family_key(self.rs.tool, "p2wpkh", reg["index"])

    def entry_tx(self, reg, outpoint, nonce, *, script_fn=None, fee=ENTRY_FEE):
        """The protective redirection of one coin of `reg`'s address: a spend
        with the ordinary signature and no second factor, all value to the
        recovery output, and the ENTRY record. `script_fn(record)` gives the
        recovery witness script (default: the profile's default pool).
        Returns (tx, coin): coin is the recovery output it makes."""
        ledger = self.ledger
        spk = self.rs.script(reg)
        desc = encode_source_descriptor(0, outpoint[0], outpoint[1], self.amount, spk,
                                        BASE_TYPE_P2WPKH, CLASS_UNMIGRATED, PATH_MARKER, b"", coinbase=False)
        record = EntryRecord(ledger)
        record.recovery_nonce = nonce
        record.source_set_hash = th("PQRECOVERY/source-set/v1", desc)
        record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([CLASS_UNMIGRATED]))
        record.compute_recovery_id()
        script = script_fn(record) if script_fn is not None else witness_script(ledger, record)
        recovery_spk = p2wsh(script)
        value = self.amount - fee
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(outpoint[0], 16), outpoint[1]))]
        tx.vout = [CTxOut(value, CScript(recovery_spk))]
        record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1",
                                          u32le(0) + s64le(value) + u32le(len(recovery_spk)) + recovery_spk)
        for s in carrier_scripts(ledger, record.encode()):
            tx.vout.append(CTxOut(0, s))
        sign_first_factor(tx, "p2wpkh", self.key(reg), self.amount)
        coin = {"txid": tx.txid_hex, "vout": 0, "value": value, "spk": recovery_spk, "script": script,
                "record": record, "desc": desc, "reg": reg}
        return tx, coin

    def redirect(self, reg, outpoint, nonce, **kwargs):
        """entry_tx, sent to the mempool. Returns the coin; mine a block."""
        tx, coin = self.entry_tx(reg, outpoint, nonce, **kwargs)
        assert_equal(self.node.sendrawtransaction(tx.serialize().hex()), coin["txid"])
        return coin

    def factor(self, reg, message):
        """The route-1 artifact: `reg`'s record, the opening of its commitment,
        its public key and its SLH-DSA signature over `message`."""
        return self.rs.factor(reg, self.rs.slh_sign(reg, message.hex()))

    def release(self, coin, destination, value, *, route=1, reg=None, factor=None, disclosed=b"", chunk_size=400,
                change=None):
        """A one-item release of `coin` under the paired carrier: [release,
        proof transaction]. By default the factor is made by the key
        registered for the coin's source, over this transaction's release
        message. `reg` signs with another registration; `factor` supplies the
        artifact bytes; `change(tx)` alters the transaction AFTER the factor
        was made (and before the proof transaction is built)."""
        tx, items = release_tx(self.ledger, [coin], route, [(destination, value)], disclosed=[disclosed], chunk_size=chunk_size)
        if factor is None:
            message = release_item_messages(self.ledger, [coin], route, [(destination, value)], tx, items)[0]
            factor = self.factor(reg or coin["reg"], message)
        if change is not None:
            change(tx)
        return with_release_artifact(self.node, self.ledger, tx, factor)


def refused_everywhere(node, txs, reason):
    """Refused by the mempool AND in a block, both with `reason`; the tip does not move."""
    mempool_rejected(node, txs, reason)
    block_rejected(node, txs, reason)


def accept_package(test, node, txs):
    """Accepted to the mempool (alone, or as the package of a transaction and
    its proof transaction) and mined in the next block."""
    res = node.testmempoolaccept([t.serialize().hex() for t in txs])
    assert all(r["allowed"] for r in res), res
    if len(txs) == 1:
        node.sendrawtransaction(txs[0].serialize().hex())
    else:
        assert_equal(node.submitpackage([t.serialize().hex() for t in txs], 0)["package_msg"], "success")
    test.generate(node, 1)
    mined = node.getblock(node.getbestblockhash())["tx"]
    for t in txs:
        assert t.txid_hex in mined
    return txs[0].txid_hex


class QSAVERecoveryReleaseTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 600

    def setup_network(self):
        self.extra_args = [QSAVE_COMMON_ARGS + registry_args(self) +
                           ["-qsaveprofile=regtest-recovery-v01", "-qsavecarrierkind=pair"]]
        super().setup_network()

    def run_test(self):
        node = self.nodes[0]
        ledger = load_ledger(node)
        assert_deployment_profile_matches(node, ledger)
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        wallet = MiniWallet(node)
        owner = RegisteredOwner(self, node, ledger, wallet)

        self.log.info("Three coins of test address 0; its registration is mined before advance registration ends")
        self.generate(wallet, 20)
        self.generate(node, 101)
        reg = owner.registration(0)
        outpoints = owner.fund(reg, 3)
        owner.anchor([reg])
        self.generate(node, MANDATORY_HEIGHT + 40 - node.getblockcount())
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)

        self.log.info("Protective redirection of the first coin: build, submit, mine")
        coin = owner.redirect(reg, outpoints[0], th("QSAVE/recovery/test/functional-nonce/v1", b""))
        self.generate(node, 1)
        assert coin["txid"] in node.getblock(node.getbestblockhash())["tx"]
        script, recovery_spk, sweep = coin["script"], coin["spk"], coin["value"]

        self.log.info("Owner release by route 1, valid in the very next block")
        dest_spk = bytes([0x00, 0x14]) + bytes(20)  # an address of no relation to the seed
        dest_value = sweep - RELEASE_FEE
        release = owner.release(coin, dest_spk, dest_value)
        self.log.info(f"  release weight {release[0].get_weight()}, proof transaction weight {release[1].get_weight()}")

        self.log.info("The release without its proof transaction")
        mempool_rejected(node, release[:1], "qsave-pair-proof-tx-missing")
        block_rejected(node, release[:1], "qsave-pair-proof-tx-missing")

        self.log.info("Locktime, version or sequence changed after the factor was made")
        for field, value in (("nLockTime", 7), ("version", 1)):
            refused_everywhere(node, owner.release(coin, dest_spk, dest_value, change=lambda tx: setattr(tx, field, value)),
                               BAD_PROOF)

        def other_sequence(tx):
            tx.vin[0].nSequence = 0xfffffffe
        refused_everywhere(node, owner.release(coin, dest_spk, dest_value, change=other_sequence), BAD_PROOF)

        self.log.info("The same record split into different chunks")
        refused_everywhere(node, owner.release(coin, dest_spk, dest_value, chunk_size=100),
                           "qsave-carrier-layout-noncanonical")

        self.log.info("One bit of the factor changed (the last byte of the SLH-DSA signature)")
        factor = release[1].wit.vtxinwit[0].scriptWitness.stack[0][len(bytes.fromhex(ledger["recovery_magic"])) + 1:]
        refused_everywhere(node, owner.release(coin, dest_spk, dest_value, factor=factor[:-1] + bytes([factor[-1] ^ 1])),
                           BAD_PROOF)
        self.log.info("The factor moved to a release that pays one satoshi less")
        refused_everywhere(node, owner.release(coin, dest_spk, dest_value - 1, factor=factor), BAD_PROOF)

        self.log.info("[0x01, script] plus an ENTRY record cannot re-wrap a recovery output")
        # A fully formed entry over the recovery coin itself (new nonce, new
        # identifier, fresh recovery output).
        rewrap_record = EntryRecord(ledger)
        rewrap_record.recovery_nonce = th("QSAVE/recovery/test/rewrap-nonce/v1", b"")
        rewrap_desc = encode_source_descriptor(0, coin["txid"], 0, sweep, recovery_spk,
                                               4, 0, 1, script, coinbase=False)  # P2WSH, EXTRACTED
        rewrap_record.source_set_hash = th("PQRECOVERY/source-set/v1", rewrap_desc)
        rewrap_record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([0]))
        rewrap_record.compute_recovery_id()
        rewrap_script = witness_script(ledger, rewrap_record)
        rewrap_spk = p2wsh(rewrap_script)
        rewrap = CTransaction()
        rewrap.vin = [CTxIn(COutPoint(int(coin["txid"], 16), 0))]
        rewrap_value = sweep - 800
        rewrap.vout = [CTxOut(rewrap_value, CScript(rewrap_spk))]
        rewrap_record.recovery_outputs_hash = th(
            "PQRECOVERY/recovery-outputs/v1",
            u32le(0) + s64le(rewrap_value) + u32le(len(rewrap_spk)) + rewrap_spk)
        for s in carrier_scripts(ledger, rewrap_record.encode()):
            rewrap.vout.append(CTxOut(0, s))
        rewrap.wit.vtxinwit = [CTxInWitness()]
        rewrap.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", script]
        refused_everywhere(node, [rewrap], "qsave-recovery-rewrap-forbidden")

        # In each destination case the factor is a valid signature for the
        # transaction presented: the destination is the only fault.
        self.log.info("A release to OP_RETURN is rejected")
        op_return_dest = bytes(CScript([OP_RETURN, b"\x01" * 20]))
        refused_everywhere(node, owner.release(coin, op_return_dest, dest_value), "qsave-release-destination-invalid")

        self.log.info("A release back into a recovery output is rejected")
        refused_everywhere(node, owner.release(coin, recovery_spk, dest_value, disclosed=script),
                           "qsave-release-destination-invalid")
        # Not disclosing the script does not hide the template.
        refused_everywhere(node, owner.release(coin, recovery_spk, dest_value), "qsave-release-destination-invalid")
        # A fresh template instance is rejected the same way.
        refused_everywhere(node, owner.release(coin, rewrap_spk, dest_value, disclosed=rewrap_script),
                           "qsave-release-destination-invalid")

        self.log.info("The correct owner release is accepted and mined")
        accept_package(self, node, release)
        assert_equal(node.gettxout(coin["txid"], 0), None)
        assert_equal(node.gettxout(release[0].txid_hex, 0)["scriptPubKey"]["hex"], dest_spk.hex())

        self.run_two_item_case(node, owner, reg, outpoints[1:])

    def run_two_item_case(self, node, owner, reg, outpoints):
        self.log.info("Two recovery outputs in one release")
        ledger = owner.ledger
        e0 = owner.redirect(reg, outpoints[0], th("QSAVE/recovery/test/agg-nonce/v1", b"\x00"))
        e1 = owner.redirect(reg, outpoints[1], th("QSAVE/recovery/test/agg-nonce/v1", b"\x01"))
        self.generate(node, 1)
        coins = [e0, e1]
        dests = [(bytes([0x00, 0x14]) + bytes([0xA0]) * 20, e0["value"] - RELEASE_FEE),
                 (bytes([0x00, 0x14]) + bytes([0xA1]) * 20, e1["value"] - RELEASE_FEE)]

        def two_items(route):
            """The two-item release named as `route`; its artifact is the
            registered owner's signature over that release's aggregate message."""
            tx, items = release_tx(ledger, coins, route, dests)
            aggregate = aggregate_release_message(release_item_messages(ledger, coins, route, dests, tx, items))
            return with_release_artifact(node, ledger, tx, owner.factor(reg, aggregate))

        self.log.info("  under route 1, signed over the aggregate message: route 1 takes one item")
        refused_everywhere(node, two_items(1), "qsave-release-route-unknown")
        self.log.info("  named as route 2, carrying the route-1 factor")
        refused_everywhere(node, two_items(2), BAD_PROOF)

        self.log.info("Each output released alone, both in one block")
        r0 = owner.release(e0, *dests[0])
        r1 = owner.release(e1, *dests[1])
        for r in (r0, r1):
            res = node.testmempoolaccept([t.serialize().hex() for t in r])
            assert all(x["allowed"] for x in res), res
            assert_equal(node.submitpackage([t.serialize().hex() for t in r], 0)["package_msg"], "success")
        self.generate(node, 1)
        mined = node.getblock(node.getbestblockhash())["tx"]
        for t in r0 + r1:
            assert t.txid_hex in mined
        for e in coins:
            assert_equal(node.gettxout(e["txid"], 0), None)


if __name__ == "__main__":
    QSAVERecoveryReleaseTest(__file__).main()
