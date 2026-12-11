#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE recovery pool on regtest: set a pool up and walk three claims through.

PROVISIONAL. Nothing in the control structure used here is fixed and it may change: the
thresholds, the delays, the number of veto holders and the SLH-DSA parameter
set (SLH-DSA-SHA2-128s) are test choices.

The pool: a primary group and a backup group, 2 of 3 each, and three veto
holders. Nine people, nine seeds. Every seed is the public BIP39 test mnemonic
("abandon" x23, "art") with its own passphrase; none is a real wallet. Keys are
derived, and Profile S signatures made, by the test tool qsave-keyholder.

  claim 1  released by the primary group, waits out the short delay, completed
  claim 2  released by the primary group, vetoed by one veto holder, back in
           the recovery output it came from
  claim 3  released by the backup group, waits out the long delay, completed

Everything else in this file is a second implementation, in Python, of the
encodings and hashes of src/consensus/qsave/recovery/{pool,template,record,
release}.cpp: the control structure, the template scripts of the four kinds,
the certificate, the exact-transaction digest, the certificate hash, the veto
message and the carriers. The node accepts what this file builds only if the
two implementations agree byte for byte.

Each refusal below is checked twice: by the mempool and by a block.

--carrier=opreturn (default) carries the Profile S signatures in OP_RETURN
outputs of the pool transaction. --carrier=pair carries them as the witness of
a paired proof transaction (the provisional witness carrier): the pool
transaction then has the reserved carrier output last, and travels to the
mempool as a package of two.

The node runs -qsaveprofile=regtest-recovery-v01 with a registered-route
registry in force (that profile does not load without one). No registered
spend is made here: the coins that enter recovery are MiniWallet coins, and
the releases are the pool's. With a registry the profile hashes are those of
feature_qsave_recovery_entry.build_ledger_for_node: the route 2 verifier id
(and under the pair the carrier format id) are read from the node, and the
recovery-profile hash and the deployment-profile hash are recomputed from
them, from the registry artifact and from the control structure this script
encoded.
"""

import hashlib
import json
import os
import subprocess

from feature_qsave_recovery_entry import (
    QSAVE_COMMON_ARGS,
    MANDATORY_HEIGHT,
    EntryRecord,
    assert_deployment_profile_matches,
    build_ledger_for_node,
    carrier_scripts,
    encode_source_descriptor,
    load_generator,
    p2wsh,
    registry_args,
    s64le,
    th,
    u16le,
    u32le,
)
from feature_qsave_recovery_release import release_tx_digest
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.key import ECKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import CScript, OP_RETURN, SIGHASH_ALL, SegwitV0SignatureHash
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

MNEMONIC = ("abandon " * 23 + "art").encode()
DELAY_PRIMARY = 4
DELAY_BACKUP = 9
CHALLENGE = 18  # evidence class 3 of the regtest policy table
RESERVE_BPS = 1000
RELEASE_FEE = 20000  # sat; a 2-signature release is about 17.7 kvB
VETO_FEE = 10000     # sat; a veto is about 9.5 kvB

KIND_RECOVERY, KIND_PENDING, KIND_VETOED, KIND_RESERVE = 0, 1, 2, 3
STATE_PENDING_LIST, STATE_VETOED_LIST = 4, 5
RECORD_CLAIM_CERT, RECORD_POOL_AUTH, RECORD_VETO = 3, 5, 6
MAX_OUTPUT_RECORD_BYTES = 3200  # record.h: what eight carriers of 400 bytes hold
ROLE_VETO = 0xFF
PURPOSE_RELEASE, PURPOSE_VETO = 1, 2


def test_seed(passphrase):
    return hashlib.pbkdf2_hmac("sha512", MNEMONIC, b"mnemonic" + passphrase.encode(), 2048)


def push(data):
    """A minimal script push."""
    if len(data) <= 75:
        return bytes([len(data)]) + data
    assert len(data) <= 255
    return bytes([0x4C, len(data)]) + data


def op_n(n):
    assert 1 <= n <= 16
    return bytes([0x50 + n])


def threshold_script(threshold, members, verify):
    out = op_n(threshold)
    for m in members:
        out += push(bytes.fromhex(m["classical"]))
    return out + op_n(len(members)) + bytes([0xAF if verify else 0xAE])


def governance_limb(control):
    """pool.cpp AppendGovernanceLimb: the levels as nested alternatives."""
    def body(level):
        out = b""
        for k, g in enumerate(level["groups"]):
            group = control["groups"][g]
            out += threshold_script(group["threshold"], group["members"], k + 1 < len(level["groups"]))
        return out

    def from_level(i):
        if i + 1 == len(control["levels"]):
            return body(control["levels"][i])
        return bytes([0x63]) + body(control["levels"][i]) + bytes([0x67]) + from_level(i + 1) + bytes([0x68])
    return from_level(0)


def veto_limb(control, excluded=0):
    remaining = [m for i, m in enumerate(control["veto_holders"]) if not (excluded >> i) & 1]
    if not remaining:
        return bytes([0x00])
    # Option B (veto_fix bit 2): two holders.
    return threshold_script(min(2 if control.get("veto_fix", 0) & 4 else 1, len(remaining)), remaining, False)


def template_state(meta):
    """template.cpp EncodeTemplateState."""
    kind = meta["kind"]
    if kind == KIND_RECOVERY:
        return b""
    if kind == KIND_RESERVE:
        return bytes([KIND_RESERVE, meta["evidence_class"]]) + meta["claim_hash"]
    # A release that pays a destination list: 04 and 05 in place of 01 and 02.
    first = {KIND_PENDING: STATE_PENDING_LIST, KIND_VETOED: STATE_VETOED_LIST}[kind] if meta.get("list") else kind
    out = bytes([first, meta["level"], meta["origin_kind"], meta["origin_evidence_class"]])
    out += meta["origin_claim_hash"] + meta["destination_hash"] + s64le(meta["destination_amount"])
    out += meta["claim_hash"] + u16le(meta["excluded_veto"]) + s64le(meta["reserve_amount"]) + bytes([meta["reserve_class"]])
    if kind == KIND_VETOED:
        out += u32le(meta["pending_height"]) + bytes([meta["veto_holder"]])
    return out


def template_script(control, record, meta):
    """template.cpp BuildRecoveryWitnessScript for any kind."""
    s = push(u16le(2)) + push(record.network_id) + bytes([0x6D])
    s += push(record.activation_id) + push(record.recovery_profile_id) + bytes([0x6D])
    s += push(record.recovery_policy_id) + push(record.recovery_id) + bytes([0x6D])
    s += push(record.source_set_hash)
    state = template_state(meta)
    s += bytes([0x75]) if not state else push(state) + bytes([0x6D])
    s += bytes([0x63, 0x51, 0x67])
    s += veto_limb(control, meta.get("excluded_veto", 0)) if meta["kind"] in (KIND_PENDING, KIND_VETOED) else governance_limb(control)
    return s + bytes([0x68])


def pending_meta(level, destination, destination_amount, claim_hash, reserve_amount, reserve_class):
    return {"kind": KIND_PENDING, "level": level, "origin_kind": KIND_RECOVERY, "origin_evidence_class": 0,
            "origin_claim_hash": bytes(32), "destination_hash": hashlib.sha256(destination).digest(),
            "destination_amount": destination_amount, "claim_hash": claim_hash, "excluded_veto": 0,
            "reserve_amount": reserve_amount, "reserve_class": reserve_class}


def level_selectors(control, level):
    """pool.cpp LevelSelectors, bottom first."""
    out = []
    if level + 1 < len(control["levels"]):
        out.append(b"\x01")
    out += [b""] * level
    return out


def encode_certificate(cert):
    """record.cpp EncodeClaimCertificate: version 3 (one destination), or
    version 4 when the certificate has a "destinations" list of (amount, script)."""
    destinations = cert.get("destinations")
    out = u16le(4 if destinations is not None else 3)
    out += bytes([cert["cert_kind"], cert["disposition"], cert["level"], cert["evidence_class"]])
    out += cert["claim_hash"] + s64le(cert["claimant_amount"]) + s64le(cert["destination_amount"]) + s64le(cert["reserve_amount"])
    out += cert["recovery_nonce"] + u32le(len(cert["sources"])) + b"".join(cert["sources"])
    if destinations is not None:
        out += bytes([len(destinations)])
        for amount, script in destinations:
            out += s64le(amount) + u32le(len(script)) + script + u32le(0)
    else:
        out += u32le(len(cert["claimant_script"])) + cert["claimant_script"]
        out += u32le(len(cert["claimant_witness_script"])) + cert["claimant_witness_script"]
    return out + u16le(cert["excluded_veto"])


def destination_list_hash(destinations):
    """release.cpp ComputeDestinationListHash: the count, every script, and
    every amount but the last. destinations: (amount, script) in order."""
    pre = bytes([len(destinations)])
    for i, (amount, script) in enumerate(destinations):
        if i + 1 < len(destinations):
            pre += s64le(amount)
        pre += u32le(len(script)) + script
    return th("PQRECOVERY/destination-list/v1", pre)


def certificate_hash(ledger, record, meta, spent_txid_hex, spent_vout, binding, first_spk, first_amount,
                     reserve_spk, reserve_amount, digest):
    """release.cpp ComputeCertificateHash, tag v3."""
    def vec(b):
        return u32le(len(b)) + b
    pre = bytes.fromhex(ledger["network_id"]) + bytes.fromhex(ledger["activation_id"]) + bytes.fromhex(ledger["recovery_profile_hash"])
    pre += record.recovery_id + record.source_set_hash + bytes([meta["kind"]]) + vec(template_state(meta))
    pre += bytes.fromhex(spent_txid_hex)[::-1] + u32le(spent_vout) + binding
    pre += vec(first_spk) + s64le(first_amount) + vec(reserve_spk) + s64le(reserve_amount) + digest
    return th("PQRECOVERY/claim-certificate/v3", pre)


def encode_pool_auth(purpose, signatures):
    """pool.cpp EncodePoolAuth. signatures: (group, member, public key, signature), ascending."""
    out = bytes([1, purpose, len(signatures)])
    for group, member, pk, sig in signatures:
        out += bytes([group, member]) + u16le(len(pk)) + pk + u32le(len(sig)) + sig
    return out


def record_carriers(ledger, kind, payload):
    """record.cpp BuildRecoveryCarrierScripts at 400 bytes a chunk; up to 255 chunks."""
    magic = bytes.fromhex(ledger["recovery_magic"])
    chunks = [payload[i:i + 400] for i in range(0, len(payload), 400)]
    assert 1 <= len(chunks) <= 255
    return [CScript([OP_RETURN, magic + bytes([kind, i, len(chunks)]) + c]) for i, c in enumerate(chunks)]


class Holder:
    """One person: a seed, and what the tool derives from it."""

    def __init__(self, tool, role, index, passphrase):
        self.tool = tool
        self.role = role
        self.index = index
        self.seed_hex = test_seed(passphrase).hex()
        d = json.loads(subprocess.check_output([tool, "derive", self.seed_hex, role, str(index)]))
        self.classical = d["classical_public_key"]
        self.pq_key_hash = d["pq_key_hash"]
        self.key = ECKey()
        self.key.set(bytes.fromhex(d["classical_private_key"]), compressed=True)
        assert_equal(self.key.get_pubkey().get_bytes().hex(), self.classical)
        assert_equal(d["profile_entry"], self.classical + self.pq_key_hash)

    def member(self):
        return {"classical": self.classical, "pq_key_hash": self.pq_key_hash}

    def pq_sign(self, command, control_hex, message):
        out = json.loads(subprocess.check_output(
            [self.tool, command, self.seed_hex, self.role, str(self.index), control_hex, message.hex()]))
        assert_equal(out["pq_key_hash"], self.pq_key_hash)
        return bytes.fromhex(out["pq_public_key"]), bytes.fromhex(out["signature"])

    def classical_sign(self, script, tx, n_in, amount):
        sighash = SegwitV0SignatureHash(CScript(script), tx, n_in, SIGHASH_ALL, amount)
        return self.key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])


class QSAVEPoolWalkTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--carrier", dest="carrier", default="opreturn", choices=["opreturn", "pair"],
                            help="where the Profile S signatures travel (default: opreturn)")
        parser.add_argument("--default-policy", dest="default_policy", action="store_true",
                            help="run the node with its default relay policy (no -acceptnonstdtxn, no raised -datacarriersize)")
        parser.add_argument("--keyholder-tool", dest="keyholder_tool", default=None,
                            help="path to the qsave-keyholder test tool (default: bin/qsave-keyholder in the build directory)")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[]]

    def build_control(self, tool):
        """The holders and the control structure of this run (a subclass sets its own)."""
        self.log.info("Nine holders from nine seeds (the public BIP39 test mnemonic, nine passphrases)")
        self.primary = [Holder(tool, "keyholder", i, f"qsave-pool-primary-{i}") for i in range(3)]
        self.backup = [Holder(tool, "keyholder", i, f"qsave-pool-backup-{i}") for i in range(3)]
        self.veto = [Holder(tool, "veto", i, f"qsave-pool-veto-{i}") for i in range(3)]
        self.control = {
            "pq_entry": self.gen.POOL_PQ_ENTRY,
            "groups": [{"threshold": 2, "members": [h.member() for h in self.primary]},
                       {"threshold": 2, "members": [h.member() for h in self.backup]}],
            "levels": [{"groups": [0], "delay_blocks": DELAY_PRIMARY}, {"groups": [1], "delay_blocks": DELAY_BACKUP}],
            "veto_holders": [h.member() for h in self.veto],
            "veto_fix": 0, "veto_confirm_blocks": 0, "min_veto_holders": 0, "removal_effect_delay_blocks": 0,
            "owner_beats_pending": 0,
            "profile_change_enabled": 0, "profile_change_groups": [], "profile_change_delay_blocks": 0,
            "rate_limit_sats": 0, "rate_window_blocks": 0,
        }

    def setup_network(self):
        tool = self.options.keyholder_tool or os.path.join(self.config["environment"]["BUILDDIR"], "bin", "qsave-keyholder")
        assert os.path.exists(tool), f"the test tool is not built: {tool}"
        self.gen = load_generator()
        self.build_control(tool)
        self.control_hex = self.gen.encode_pool_control(self.control).hex()
        summary = json.loads(subprocess.check_output([tool, "control-hash", self.control_hex]))
        assert_equal(summary["pool_control_hash"], th("QSAVE/recovery/pool-control/v1", bytes.fromhex(self.control_hex)).hex())
        assert_equal((summary["groups"], summary["levels"], summary["veto_holders"]),
                     (len(self.control["groups"]), len(self.control["levels"]), len(self.control["veto_holders"])))
        common = list(QSAVE_COMMON_ARGS)
        if self.options.default_policy:
            common = [a for a in common if not a.startswith("-acceptnonstdtxn") and not a.startswith("-datacarriersize")]
            common.append("-acceptnonstdtxn=0")
        self.pair = self.options.carrier == "pair"
        self.extra_args = [common + registry_args(self) +
                           [f"-qsaveprofile={getattr(self, 'profile_name', 'regtest-recovery-v01')}", f"-qsavepoolcontrol={self.control_hex}"] +
                           (["-qsavecarrierkind=pair"] if self.pair else [])]
        self.proofs = {}  # txid -> proof transaction, under the pair
        self.pending_witness = {}
        self.witness_certificate = {}
        self.groups = [self.primary, self.backup]
        super().setup_network()

    # ---- building blocks -------------------------------------------------

    def make_entry(self, salt):
        """A protective redirection of one wallet coin; returns the coin in recovery."""
        node, wallet, ledger = self.nodes[0], self.wallet, self.ledger
        utxo = wallet.get_utxo()
        amount = int(round(utxo["value"] * 100_000_000))
        spk = bytes(wallet._scriptPubKey)
        leaf = list(wallet._taproot_info.leaves.values())[0]
        desc = encode_source_descriptor(0, utxo["txid"], utxo["vout"], amount, spk, 5, 0, 1, bytes(leaf.script),
                                        coinbase=utxo["coinbase"])
        record = EntryRecord(ledger)
        record.recovery_nonce = th("QSAVE/recovery/test/pool-walk-nonce/v1", bytes([salt]))
        record.source_set_hash = th("PQRECOVERY/source-set/v1", desc)
        record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([0]))
        record.compute_recovery_id()
        script = template_script(self.control, record, {"kind": KIND_RECOVERY})
        rspk = p2wsh(script)
        entry = CTransaction()
        entry.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]))]
        value = amount - 2000
        entry.vout = [CTxOut(value, CScript(rspk))]
        record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", u32le(0) + s64le(value) + u32le(len(rspk)) + rspk)
        for s in carrier_scripts(ledger, record.encode()):
            entry.vout.append(CTxOut(0, s))
        entry.wit.vtxinwit = [CTxInWitness()]
        entry.wit.vtxinwit[0].scriptWitness.stack = [leaf.script, bytes([leaf.version | wallet._taproot_info.negflag]) + wallet._taproot_info.internal_pubkey]
        txid = node.sendrawtransaction(entry.serialize().hex())
        self.generate(node, 1)
        return {"txid": txid, "vout": 0, "value": value, "spk": rspk, "script": script, "record": record, "desc": desc,
                "meta": {"kind": KIND_RECOVERY}, "height": node.getblockcount()}

    def build_release(self, coin, level, destination, *, signers=(0, 1), with_auth=True, pay_directly=False):
        """A release on evidence of `coin` at `level`, signed by two holders of that level's group."""
        ledger, control, record = self.ledger, self.control, coin["record"]
        group_index = control["levels"][level]["groups"][0]
        holders = [self.groups[group_index][i] for i in signers]
        value = coin["value"]
        reserve = value * RESERVE_BPS // 10000
        # The release carries its two SLH-DSA signatures in OP_RETURN outputs and
        # is about 17.7 kvB: at 1 sat/vB the relay floor alone is 17,700 sat,
        # paid out of the coin.
        claimant = value - reserve - RELEASE_FEE
        destination_amount = claimant - 400        # the completing transaction pays 400
        claim_hash = th("QSAVE/recovery/test/claim/v1", coin["txid"].encode())
        pmeta = pending_meta(level, destination, destination_amount, claim_hash, reserve, 3)
        pending_script = template_script(control, record, pmeta)
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        first_spk = destination if pay_directly else p2wsh(pending_script)
        tx.vout = [CTxOut(claimant + reserve, CScript(first_spk))]
        cert = {"cert_kind": 0, "disposition": 0, "level": level, "evidence_class": 3, "claim_hash": claim_hash,
                "claimant_amount": claimant, "destination_amount": destination_amount, "reserve_amount": reserve,
                "recovery_nonce": record.recovery_nonce, "sources": [coin["desc"]], "claimant_script": destination,
                "claimant_witness_script": b"", "excluded_veto": 0}
        cert_bytes = encode_certificate(cert)
        self.last_certificate = cert_bytes
        self.carry_certificate(tx, cert_bytes)
        # Profile S first: over the certificate hash.
        binding = th("PQRECOVERY/claim-certificate-binding/v2", cert_bytes)
        digest = release_tx_digest(tx, [(value, coin["spk"])], 1, binding)
        cert_hash = certificate_hash(ledger, record, coin["meta"], coin["txid"], coin["vout"], binding,
                                     first_spk, claimant + reserve, b"", reserve, digest)
        if with_auth:
            sigs = []
            for seat, holder in zip(signers, holders):
                pk, sig = holder.pq_sign("sign-release", self.control_hex, cert_hash)
                sigs.append((group_index, seat, pk, sig))
            self.carry_auth(tx, encode_pool_auth(PURPOSE_RELEASE, sigs))
        # Classical signatures last, over the finished transaction.
        stack = [b""] + [h.classical_sign(coin["script"], tx, 0, value) for h in holders]
        stack += level_selectors(control, level) + [b"", coin["script"]]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        self.finish_pair(tx)
        pending = {"value": claimant + reserve, "spk": p2wsh(pending_script), "script": pending_script, "meta": pmeta,
                   "record": record, "vout": 0, "destination": destination, "destination_amount": destination_amount,
                   "reserve": reserve, "claim_hash": claim_hash, "origin": coin}
        return tx, pending

    def build_completion(self, pending, *, destination=None, drop_reserve=False):
        """Anyone can build this: no key and no signature."""
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(pending["txid"], 16), pending["vout"]))]
        tx.vout = [CTxOut(pending["destination_amount"], CScript(destination or pending["destination"]))]
        if not drop_reserve:
            reserve_script = template_script(self.control, pending["record"],
                                             {"kind": KIND_RESERVE, "evidence_class": 3, "claim_hash": pending["claim_hash"]})
            tx.vout.append(CTxOut(pending["reserve"], CScript(p2wsh(reserve_script))))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", pending["script"]]
        return tx

    def build_veto(self, pending, holder_index, *, with_auth=True, pay_to=None, fee=VETO_FEE):
        ledger = self.ledger
        holder = self.veto[holder_index]
        origin = pending["origin"]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(pending["txid"], 16), pending["vout"]))]
        tx.vout = [CTxOut(pending["value"] - fee, CScript(pay_to or origin["spk"]))]
        veto_record = bytes([1, 1, holder_index])
        for s in record_carriers(ledger, RECORD_VETO, veto_record):
            tx.vout.append(CTxOut(0, s))
        digest = release_tx_digest(tx, [(pending["value"], pending["spk"])], 1, th("PQRECOVERY/veto-record-binding/v1", veto_record))
        message = th("PQRECOVERY/veto/v1", bytes.fromhex(ledger["network_id"]) + bytes.fromhex(ledger["activation_id"]) +
                     bytes.fromhex(ledger["recovery_profile_hash"]) + bytes([PURPOSE_VETO, holder_index]) + digest)
        if with_auth:
            pk, sig = holder.pq_sign("sign-veto", self.control_hex, message)
            self.carry_auth(tx, encode_pool_auth(PURPOSE_VETO, [(ROLE_VETO, holder_index, pk, sig)]))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"", holder.classical_sign(pending["script"], tx, 0, pending["value"]), b"", pending["script"]]
        self.finish_pair(tx)
        return tx

    def carry_certificate(self, tx, cert_bytes):
        """The certificate: OP_RETURN outputs when it fits them (eight of 400
        bytes). Under the pair, one that does not fit travels in the proof
        transaction's witness, before the authorization."""
        if self.pair and len(cert_bytes) > MAX_OUTPUT_RECORD_BYTES:
            self.witness_certificate[id(tx)] = bytes.fromhex(self.ledger["recovery_magic"]) + bytes([RECORD_CLAIM_CERT]) + cert_bytes
            return
        for s in record_carriers(self.ledger, RECORD_CLAIM_CERT, cert_bytes):
            tx.vout.append(CTxOut(0, s))

    def carry_auth(self, tx, auth_bytes):
        """The authorization record: OP_RETURN outputs, or (pair) the reserved
        carrier output now and the proof transaction's witness later."""
        if not self.pair:
            for s in record_carriers(self.ledger, RECORD_POOL_AUTH, auth_bytes):
                tx.vout.append(CTxOut(0, s))
            return
        tx.vout.append(CTxOut(0, bytes.fromhex(self.info["pair_carrier_script"])))
        cert_item = self.witness_certificate.pop(id(tx), None)
        self.pending_witness[id(tx)] = ([cert_item] if cert_item is not None else []) + [
            bytes.fromhex(self.ledger["recovery_magic"]) + bytes([RECORD_POOL_AUTH]) + auth_bytes]

    def finish_pair(self, tx):
        """Once the transaction's id is final: its proof transaction (pair.h rule 3)."""
        stack = self.pending_witness.pop(id(tx), None)
        if stack is None:
            return
        proof = CTransaction()
        proof.version = 2
        proof.nLockTime = 0
        proof.vin = [CTxIn(COutPoint(tx.txid_int, len(tx.vout) - 1), b"", 0xffffffff)]
        proof.vout = [CTxOut(0, bytes.fromhex(self.info["pair_proof_output_script"]))]
        proof.wit.vtxinwit = [CTxInWitness()]
        proof.wit.vtxinwit[0].scriptWitness.stack = stack
        self.proofs[tx.txid_hex] = proof

    def with_proof(self, tx):
        proof = self.proofs.get(tx.txid_hex)
        return [tx] if proof is None else [tx, proof]

    def total_weight(self, tx):
        return sum(t.get_weight() for t in self.with_proof(tx))

    def refused(self, tx, reason):
        """Refused by the mempool AND by a block, with `reason`; the tip does not move."""
        node = self.nodes[0]
        txs = self.with_proof(tx)
        res = node.testmempoolaccept([t.serialize().hex() for t in txs])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblockheader(tip)["mediantime"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), reason)
        assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"    refused by mempool and by block: {reason}")

    def accept(self, tx):
        node = self.nodes[0]
        txs = self.with_proof(tx)
        res = node.testmempoolaccept([t.serialize().hex() for t in txs])
        assert all(r["allowed"] for r in res), res
        if len(txs) == 1:
            txid = node.sendrawtransaction(tx.serialize().hex())
        else:
            assert_equal(node.submitpackage([t.serialize().hex() for t in txs], 0)["package_msg"], "success")
            txid = tx.txid_hex
        self.generate(node, 1)
        assert txid in node.getblock(node.getbestblockhash())["tx"]
        return txid

    def utxo(self, txid, vout):
        return self.nodes[0].gettxout(txid, vout)

    def check_profile_rpc(self, coin):
        """getqsaverecoveryprofile: everything a wallet needs to compute a recovery
        address, and the address itself, against what this script computed."""
        node, ledger, record = self.nodes[0], self.ledger, coin["record"]
        self.log.info("getqsaverecoveryprofile returns the profile in full and derives the same recovery address")
        prof = node.getqsaverecoveryprofile()
        assert "derived" not in prof
        assert_equal(prof["pool_control"]["encoding"], self.control_hex)
        assert_equal(prof["pool_control"]["pool_control_hash"], th("QSAVE/recovery/pool-control/v1", bytes.fromhex(self.control_hex)).hex())
        assert_equal(prof["recovery_profile_hash"], ledger["recovery_profile_hash"])
        assert_equal(prof["recovery_magic"], ledger["recovery_magic"])
        assert_equal(prof["network_id"], ledger["network_id"])
        assert_equal(prof["activation_id"], ledger["activation_id"])
        assert_equal(prof["recovery_profile_id"], record.recovery_profile_id.hex())
        assert_equal(prof["recovery_policy_id"], record.recovery_policy_id.hex())
        assert_equal(prof["conditional_profile_hash"], record.conditional_profile_hash.hex())
        assert_equal([m["classical_key"] for m in prof["pool_control"]["groups"][0]["members"]], [h.classical for h in self.groups[0]])
        assert_equal([m["pq_key_hash"] for m in prof["pool_control"]["veto_holders"]], [h.pq_key_hash for h in self.veto])
        assert_equal([lv["delay_blocks"] for lv in prof["pool_control"]["levels"]], [lv["delay_blocks"] for lv in self.control["levels"]])
        derived = node.getqsaverecoveryprofile(record.source_set_hash.hex(), record.source_classification_hash.hex(),
                                               record.recovery_nonce.hex())["derived"]
        assert_equal(derived["recovery_id"], record.recovery_id.hex())
        assert_equal(derived["witness_script"], coin["script"].hex())
        assert_equal(derived["scriptPubKey"], coin["spk"].hex())
        other = node.getqsaverecoveryprofile(record.source_set_hash.hex(), record.source_classification_hash.hex(), (b"\x07" * 32).hex())["derived"]
        assert other["scriptPubKey"] != coin["spk"].hex()
        assert_raises_rpc_error(-8, "recovery_nonce must be 32 bytes", node.getqsaverecoveryprofile,
                                record.source_set_hash.hex(), record.source_classification_hash.hex(), "00" * 31)
        assert_raises_rpc_error(-8, "source_set_hash must be hexadecimal string", node.getqsaverecoveryprofile,
                                "", record.source_classification_hash.hex(), record.recovery_nonce.hex())
        assert_raises_rpc_error(-8, "source_set_hash must be 32 bytes", node.getqsaverecoveryprofile,
                                "00" * 33, record.source_classification_hash.hex(), record.recovery_nonce.hex())

    # ---- the walk ---------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.log.info("The node runs the control structure this script encoded: the profile hashes agree")
        self.info = node.getqsaveinfo()
        # Under the pair the carrier format id is taken from the node (this
        # script does not rederive it), and so is the route 2 verifier id
        # (build_ledger_for_node); every hash built on them is recomputed here.
        self.ledger = build_ledger_for_node(self.gen, node, pool_control_override=self.control)
        assert_deployment_profile_matches(node, self.ledger)
        assert_equal(self.info["carrier_kind"], "paired_proof_tx" if self.pair else "op_return")
        default = build_ledger_for_node(self.gen, node)
        assert self.ledger["recovery_profile_hash"] != default["recovery_profile_hash"]

        self.generate(self.wallet, 20)
        self.generate(node, MANDATORY_HEIGHT + 40 - node.getblockcount())
        destination = bytes(CScript([0, bytes([0x99]) * 20]))

        self.log.info("Three coins enter recovery")
        coins = [self.make_entry(salt) for salt in (1, 2, 3)]
        self.check_profile_rpc(coins[0])
        self.generate(node, CHALLENGE)  # the challenge period of the evidence class

        # ---- claim 1: the primary group releases; the delay runs; anyone completes.
        self.log.info("Claim 1: released by the primary group (2 of 3)")
        coin = coins[0]
        self.log.info("  the cracked-key case: both classical signatures, no Profile S signature")
        cracked, _ = self.build_release(coin, 0, destination, with_auth=False)
        self.refused(cracked, "qsave-pool-auth-missing")
        self.log.info("  a release at a level with a delay that pays the destination directly")
        direct, _ = self.build_release(coin, 0, destination, pay_directly=True)
        self.refused(direct, "qsave-pending-output-invalid")
        release, pending = self.build_release(coin, 0, destination)
        w = self.total_weight(release)
        self.log.info(f"  the release: {w} weight units ({(w + 3) // 4} vB), relay floor at 1 sat/vB {(w + 3) // 4} sat")
        if self.pair:
            self.log.info("  the release without its proof transaction")
            res = node.testmempoolaccept([release.serialize().hex()])[0]
            assert_equal(res["reject-reason"], "qsave-pair-proof-tx-missing")
            self.log.info("    refused by the mempool: qsave-pair-proof-tx-missing")
            bad = self.proofs[release.txid_hex]
            good_stack = list(bad.wit.vtxinwit[0].scriptWitness.stack)
            flipped = bytearray(good_stack[0]); flipped[-1] ^= 1
            bad.wit.vtxinwit[0].scriptWitness.stack = [bytes(flipped)]
            self.log.info("  one bit of a Profile S signature changed in the proof transaction")
            self.refused(release, "qsave-claim-pq-quorum-missing")
            bad.wit.vtxinwit[0].scriptWitness.stack = good_stack
        pending["txid"] = self.accept(release)
        release_height = node.getblockcount()
        assert_equal(self.utxo(pending["txid"], 0)["scriptPubKey"]["hex"], pending["spk"].hex())
        self.log.info("  completing it before the delay ends")
        done = self.build_completion(pending)
        self.refused(done, "qsave-release-timelock")
        self.log.info("  completing it to another address, and without the reserve")
        self.generate(node, DELAY_PRIMARY - 1)
        assert_equal(node.getblockcount() + 1, release_height + DELAY_PRIMARY)
        self.refused(self.build_completion(pending, destination=bytes(CScript([0, bytes([0x66]) * 20]))), "qsave-pending-output-invalid")
        self.refused(self.build_completion(pending, drop_reserve=True), "qsave-pending-output-invalid")
        self.log.info("  a veto now is too late")
        self.refused(self.build_veto(pending, 0), "qsave-veto-too-late")
        done_txid = self.accept(done)
        assert_equal(self.utxo(done_txid, 0)["scriptPubKey"]["hex"], destination.hex())
        assert_equal(int(round(self.utxo(done_txid, 0)["value"] * 100_000_000)), pending["destination_amount"])
        assert self.utxo(done_txid, 1) is not None  # the reserve, still held
        assert self.utxo(pending["txid"], 0) is None
        self.log.info("  claim 1 paid to the destination; the reserve stays held")

        # ---- claim 2: the primary group releases; one veto holder sends it back.
        self.log.info("Claim 2: released by the primary group, vetoed by veto holder 2")
        coin = coins[1]
        release, pending = self.build_release(coin, 0, destination, signers=(1, 2))
        pending["txid"] = self.accept(release)
        assert self.utxo(coin["txid"], 0) is None
        self.log.info("  a veto with the classical signature and no Profile S signature (a cracked veto key)")
        self.refused(self.build_veto(pending, 2, with_auth=False), "qsave-pool-auth-missing")
        self.log.info("  a veto that pays somewhere other than the recovery output the coin came from")
        self.refused(self.build_veto(pending, 2, pay_to=bytes(CScript([0, bytes([0x66]) * 20]))), "qsave-veto-output-not-recovery")
        self.refused(self.build_veto(pending, 2, pay_to=coins[2]["spk"]), "qsave-veto-output-not-recovery")
        veto = self.build_veto(pending, 2)
        w = self.total_weight(veto)
        self.log.info(f"  the veto: {w} weight units ({(w + 3) // 4} vB), relay floor at 1 sat/vB {(w + 3) // 4} sat")
        veto_txid = self.accept(veto)
        back = self.utxo(veto_txid, 0)
        assert_equal(back["scriptPubKey"]["hex"], coin["spk"].hex())  # the same recovery output script: the same terms
        assert self.utxo(pending["txid"], 0) is None
        self.log.info("  the claimant's spend after the veto has nothing to spend, and the returned coin needs a release")
        self.generate(node, DELAY_PRIMARY)
        res = node.testmempoolaccept([self.build_completion(pending).serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "missing-inputs")
        returned = dict(coin, txid=veto_txid, value=pending["value"] - VETO_FEE, height=node.getblockcount())
        as_pending = dict(pending, txid=veto_txid, script=coin["script"], destination_amount=1000, reserve=0)
        self.refused(self.build_completion(as_pending, drop_reserve=True), "qsave-release-record-missing")
        self.log.info("  claim 2 is back in recovery")

        # ---- claim 3: the backup group releases; the long delay runs.
        self.log.info("Claim 3: released by the backup group (2 of 3), the long delay")
        coin = coins[2]
        self.log.info("  the backup group's level signed by primary keyholders")
        saved = self.groups
        self.groups = [self.backup, self.primary]  # sign level 1 with the primary group's keys
        wrong_group, _ = self.build_release(coin, 1, destination)
        self.groups = saved
        res = node.testmempoolaccept([wrong_group.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        self.log.info(f"    refused by the mempool: {res['reject-reason']}")
        release, pending = self.build_release(coin, 1, destination, signers=(0, 2))
        pending["txid"] = self.accept(release)
        release_height = node.getblockcount()
        self.generate(node, DELAY_PRIMARY)  # the short delay is not enough for the backup route
        self.refused(self.build_completion(pending), "qsave-release-timelock")
        self.generate(node, DELAY_BACKUP - DELAY_PRIMARY - 1)
        assert_equal(node.getblockcount() + 1, release_height + DELAY_BACKUP)
        done_txid = self.accept(self.build_completion(pending))
        assert_equal(self.utxo(done_txid, 0)["scriptPubKey"]["hex"], destination.hex())
        self.log.info("  claim 3 paid to the destination by the backup route")

        self.log.info("The returned coin of claim 2 can be released again")
        self.generate(node, CHALLENGE)
        release, pending = self.build_release(returned, 1, destination)
        pending["txid"] = self.accept(release)
        self.log.info("Done: one claim released, one vetoed, one by the backup route")


if __name__ == '__main__':
    QSAVEPoolWalkTest(__file__).main()
