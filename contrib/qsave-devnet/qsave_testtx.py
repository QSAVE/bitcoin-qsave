#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE test transactions. TEST CODE ONLY.

Builds, against a running QSAVE node on a test network:

  redirect          a redirect-to-recovery transaction for an unprotected
                    spend: the ordinary signature alone, every satoshi (less
                    the fee) to the protective-recovery output, and the entry
                    record.
  factor-skeleton   the skeleton of a second-factor spend: the ordinary
                    transaction, signed, plus the second factor read from a
                    file and attached through a carrier interface.
  address           the test address for a key index.

What this tool refuses to do:

  - It never talks to a mainnet node (chain "main" is refused).
  - It accepts one seed only: the public BIP39 test mnemonic ("abandon" x11,
    "about"), which is printed in the BIP39 specification and protects nothing.
    Any other mnemonic is refused. No seed is read from the environment.
  - It builds a redirection only when the node reports the mandatory stage in
    force for the next block. A recovery output's owner branch is a bare OP_1:
    on a chain where the rule is not in force anyone can spend it. Override
    with --allow-inactive, for negative tests on a test network only.

Everything the transaction needs about the recovery profile is read from the
node (getqsaveinfo): this tool hard-codes no identifier, hash, key or height.

Pieces that live outside this tool, behind interfaces here with test doubles:

  FactorSource   where the second-factor bytes come from. Real: the
                 seed-derivation prover, or the registered route's SLH-DSA
                 signer. Here: FileFactorSource reads a file.
  FactorCarrier  how the factor travels in the transaction. Real: the carrier
                 of the base rule, whose format is not yet fixed. Here:
                 OutputScriptCarrier appends carrier outputs that were already
                 framed by whoever produced the factor, as the final zero-value
                 outputs of the transaction.

Requires the test framework of this repository (test/functional).
"""

import argparse
import hashlib
import hmac
import io
import json
import os
import struct
import sys

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", ".."))
sys.path.insert(0, os.path.join(_REPO, "test", "functional"))

from test_framework.authproxy import AuthServiceProxy  # noqa: E402
from test_framework.crypto.secp256k1 import GE  # noqa: E402
from test_framework.key import ECKey  # noqa: E402
from test_framework.messages import (  # noqa: E402
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (  # noqa: E402
    CScript,
    OP_RETURN,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
    hash160,
)
from test_framework.script_util import keyhash_to_p2pkh_script  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

# The public BIP39 test mnemonic. It is in the BIP39 test vectors.
PUBLIC_TEST_MNEMONIC = ("abandon abandon abandon abandon abandon abandon "
                        "abandon abandon abandon abandon abandon about")

# PrevoutScriptType (src/consensus/qsave/bundle.h) and ExecutedPathKind
# (src/consensus/qsave/recovery/source.h), as the source descriptor encodes them.
BASE_TYPE_P2WPKH = 3
BASE_TYPE_P2TR = 5
CLASS_UNMIGRATED = 0
PATH_MARKER = 0
PATH_EXTRACTED = 1

OP_DROP, OP_2DROP, OP_IF, OP_1, OP_ELSE, OP_3, OP_5 = 0x75, 0x6D, 0x63, 0x51, 0x67, 0x53, 0x55
OP_CHECKMULTISIGVERIFY, OP_CHECKMULTISIG, OP_ENDIF = 0xAF, 0xAE, 0x68

HARDENED = 0x80000000


class ToolError(Exception):
    """A refusal or a failed precondition. The message is for the user."""


# --------------------------------------------------------------------------
# Seed and keys (BIP39, BIP32, BIP84 with coin type 1)
# --------------------------------------------------------------------------

def seed_from_test_mnemonic(mnemonic=PUBLIC_TEST_MNEMONIC):
    if " ".join(mnemonic.split()) != PUBLIC_TEST_MNEMONIC:
        raise ToolError("test seeds only: this tool accepts the public BIP39 test mnemonic and nothing else")
    return hashlib.pbkdf2_hmac("sha512", PUBLIC_TEST_MNEMONIC.encode(), b"mnemonic", 2048)


def _pubkey33(secret_int):
    key = ECKey()
    key.set(secret_int.to_bytes(32, "big"), compressed=True)
    return key.get_pubkey().get_bytes()


def _ckd_priv(k, c, index):
    if index & HARDENED:
        data = b"\x00" + k.to_bytes(32, "big") + struct.pack(">I", index)
    else:
        data = _pubkey33(k) + struct.pack(">I", index)
    digest = hmac.new(c, data, hashlib.sha512).digest()
    tweak = int.from_bytes(digest[:32], "big")
    child = (tweak + k) % GE.ORDER
    if tweak >= GE.ORDER or child == 0:
        raise ToolError("BIP32: invalid child key (try the next index)")
    return child, digest[32:]


def derive_key(seed, index, account=0, change=0):
    """The key at m/84'/1'/account'/change/index (BIP84, coin type 1: test networks)."""
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = int.from_bytes(digest[:32], "big"), digest[32:]
    for step in (84 | HARDENED, 1 | HARDENED, account | HARDENED, change, index):
        k, c = _ckd_priv(k, c, step)
    key = ECKey()
    key.set(k.to_bytes(32, "big"), compressed=True)
    return key


def p2wpkh_script(key):
    return bytes([0x00, 0x14]) + hash160(key.get_pubkey().get_bytes())


def address_for(key, hrp):
    return encode_segwit_address(hrp, 0, hash160(key.get_pubkey().get_bytes()))


HRP_BY_CHAIN = {"signet": "tb", "regtest": "bcrt"}


# --------------------------------------------------------------------------
# Node state
# --------------------------------------------------------------------------

def th(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def _u16(v):
    return struct.pack("<H", v)


def _u32(v):
    return struct.pack("<I", v)


def _i64(v):
    return struct.pack("<q", v)


def _push(data):
    if not 0 < len(data) <= 75:
        raise ToolError("internal: push length out of range")
    return bytes([len(data)]) + data


def require_test_chain(rpc):
    chain = rpc.getblockchaininfo()["chain"]
    if chain not in HRP_BY_CHAIN:
        raise ToolError(f"refusing to run against chain '{chain}': this tool is for a QSAVE test network "
                        f"(a custom signet, or regtest) only")
    return chain


def node_state(rpc):
    """Everything the builders need, read from the node. Raises if the node has
    no QSAVE profile with a recovery extension."""
    info = rpc.getqsaveinfo()
    if not info.get("enabled") or "recovery_template" not in info or "deployment_profile" not in info:
        raise ToolError("the node has no QSAVE profile with protective recovery loaded")
    return info


# --------------------------------------------------------------------------
# Redirect to recovery
# --------------------------------------------------------------------------

def encode_source_descriptor(index, txid_hex, vout, amount, spk, base_type, classification,
                             path_kind, executed_path, coinbase):
    out = _u32(index)
    out += bytes.fromhex(txid_hex)[::-1]
    out += _u32(vout)
    out += _i64(amount)
    out += bytes([1 if coinbase else 0])
    out += bytes([base_type, classification, path_kind])
    out += _u32(len(spk)) + spk
    out += _u32(len(executed_path)) + executed_path
    return out


class EntryRecord:
    """The recovery-entry record, from the node's profile (getqsaveinfo)."""

    def __init__(self, info, nonce):
        rt, dp = info["recovery_template"], info["deployment_profile"]
        self.version = rt["record_version"]
        self.network_id = bytes.fromhex(rt["network_id"])
        self.activation_id = bytes.fromhex(rt["activation_id"])
        self.conditional_profile_hash = bytes.fromhex(dp["deployment_profile_hash"])
        self.automatic_factor_registry_hash = bytes.fromhex(dp["automatic_factor_registry_hash"])
        self.post_quantum_native_registry_hash = bytes.fromhex(dp["post_quantum_native_registry_hash"])
        self.recovery_profile_id = bytes.fromhex(rt["recovery_profile_id"])
        self.recovery_profile_hash = bytes.fromhex(dp["recovery_profile_hash"])
        self.recovery_policy_id = bytes.fromhex(rt["recovery_policy_id"])
        self.recovery_nonce = nonce
        self.source_set_hash = bytes(32)
        self.source_classification_hash = bytes(32)
        self.recovery_id = bytes(32)
        self.recovery_outputs_hash = bytes(32)
        self.watermark = bytes(32)

    def compute_recovery_id(self):
        pre = (self.network_id + self.activation_id + self.recovery_profile_id +
               self.recovery_policy_id + self.conditional_profile_hash +
               self.source_set_hash + self.source_classification_hash + self.recovery_nonce)
        self.recovery_id = th("PQRECOVERY/recovery-id/v1", pre)

    def encode(self):
        body = (_u16(self.version) + self.network_id + self.activation_id +
                self.conditional_profile_hash + self.automatic_factor_registry_hash +
                self.post_quantum_native_registry_hash + self.recovery_profile_id +
                self.recovery_profile_hash + self.recovery_policy_id +
                self.recovery_nonce + self.recovery_id + self.source_set_hash +
                self.source_classification_hash + self.recovery_outputs_hash +
                self.watermark)
        return body + th("PQRECOVERY/record-hash/v1", body)


def recovery_witness_script(info, record):
    rt = info["recovery_template"]
    if "governance_limb" not in rt:
        raise ToolError("the node does not report the governance limb of its recovery template")
    script = b""
    script += _push(_u16(record.version)) + _push(record.network_id) + bytes([OP_2DROP])
    script += _push(record.activation_id) + _push(record.recovery_profile_id) + bytes([OP_2DROP])
    script += _push(record.recovery_policy_id) + _push(record.recovery_id) + bytes([OP_2DROP])
    script += _push(record.source_set_hash) + bytes([OP_DROP])
    # Integration (pool line merged): the governance limb comes from the pool
    # control structure; the node reports its bytes.
    script += bytes([OP_IF, OP_1, OP_ELSE]) + bytes.fromhex(rt["governance_limb"]) + bytes([OP_ENDIF])
    return script


def record_carrier_scripts(info, payload, chunk_size=400, kind=1):
    magic = bytes.fromhex(info["recovery_template"]["recovery_magic"])
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)]
    if not 1 <= len(chunks) <= 8:
        raise ToolError("internal: entry record does not fit the record carrier")
    return [CScript([OP_RETURN, magic + bytes([kind, i, len(chunks)]) + c]) for i, c in enumerate(chunks)]


def recovery_fee_cap(info, weight):
    """The largest fee the recovery rule allows for a transaction of `weight`."""
    dp = info["deployment_profile"]
    by_rate = (weight * dp["maximum_recovery_fee_rate"] + 999) // 1000
    return min(dp["maximum_recovery_absolute_fee"], by_rate)


# --------------------------------------------------------------------------
# The lock time of a transfer to recovery
# --------------------------------------------------------------------------
#
# A recovery output's owner branch is a bare OP_1. It is protected only where
# the node requires a release record of whoever spends it: from the optional
# height when the profile enforces the optional stage by consensus, from the
# mandatory height when it enforces that stage by relay only. A transfer mined
# below that height lands in an output anyone can take.
#
# This matters most for a transfer that is signed ahead of time and held, as
# two Lightning channel partners do with their funding output:
# either partner, or anyone who obtains the signed transaction, could
# broadcast it early. So every transfer built here carries a lock time under
# which no block below the protected height can include it, and a sequence
# number that makes the lock time effective. The node's old rules enforce it
# (a non-final transaction is refused by every node, upgraded or not).
#
# The lock time does NOT help on a chain where activation fails: there the
# rule never comes into force and a recovery output can be taken at every
# height. So a transfer is signed ahead of time only once the node reports the
# deployment locked in (presigned_lock), and PARTNERS EXCHANGE TRANSFERS ONLY
# AFTER LOCK-IN. This is a wallet rule, not a consensus rule.

#: The sequence number that makes a lock time effective without opting in to
#: replacement or to a relative lock time.
SEQUENCE_LOCKTIME_EFFECTIVE = 0xfffffffe


def recovery_protected_from(info):
    """The first height at which a block that spends a recovery output must
    carry a release record, as the node reports its profile."""
    relay_only = "relay" in (info.get("optional_stage_mode"), info.get("deployment_profile", {}).get("optional_stage_mode"))
    return int(info["mandatory_height"] if relay_only else info["optional_spend_height"])


def transfer_lock(info):
    """(lock_time, sequence) of a transfer to recovery: no block below the
    protected height can include it. None when that height is the first block
    or below, where a lock time would say nothing."""
    height = recovery_protected_from(info)
    if height <= 1:
        return None
    # nLockTime = h - 1 is final in a block at height h and in none below it.
    return height - 1, SEQUENCE_LOCKTIME_EFFECTIVE


def deployment_locked_in(rpc, info=None):
    """(True, None) when the node reports that the QSAVE deployment is locked
    in on its chain, so that the two heights will apply; else (False, why)."""
    info = info or rpc.getqsaveinfo()
    act = info.get("activation", {})
    status = act.get("status")
    if status in ("flag_height", "activated"):
        return True, None
    if status == "failed":
        return False, ("activation failed on this chain: the rule is not in force, and a recovery output "
                       "can be taken by anyone at every height")
    if status != "undecided":
        return False, f"the node reports activation status {status!r}"
    # Signalled, below the optional height. The rule applies only if signalling
    # is ACTIVE for the block at the optional height.
    bip9 = rpc.getdeploymentinfo()["deployments"].get("qsave", {}).get("bip9", {})
    state = bip9.get("status")
    optional = int(info["optional_spend_height"])
    if state == "active":
        return True, None
    if state == "locked_in":
        period = int(act["period"])
        floor = int(bip9.get("min_activation_height", 0))
        active_from = max(int(bip9["since"]) + period, -(-floor // period) * period)
        if active_from <= optional:
            return True, None
        return False, (f"signalling is locked in but becomes active at height {active_from}, after the optional "
                       f"height {optional}: activation fails on this chain")
    return False, f"signalling for the deployment is {state!r}: it is not locked in"


def presigned_lock(rpc, info=None):
    """The lock of a transfer to recovery that is signed now and held for
    later: (lock_time, sequence, not_before_height); lock_time 0 when the
    protected height is the first block. Refuses unless the deployment is
    locked in: partners exchange transfers only after lock-in."""
    info = info or rpc.getqsaveinfo()
    locked, why = deployment_locked_in(rpc, info)
    if not locked:
        raise ToolError("no transfer to recovery is signed ahead of time before the deployment is locked in "
                        f"({why}); on a chain where activation fails a recovery output can be taken by anyone "
                        "at every height, and a lock time does not help there")
    lock_time, sequence = transfer_lock(info) or (0, SEQUENCE_LOCKTIME_EFFECTIVE)
    return lock_time, sequence, recovery_protected_from(info)


def recovery_output_protected(info):
    """(True, None) when the node requires a release record of a spend of a
    recovery output in the NEXT block; else (False, why)."""
    if info.get("mandatory_active"):
        return True, None
    relay_only = "relay" in (info.get("optional_stage_mode"), info.get("deployment_profile", {}).get("optional_stage_mode"))
    if info.get("optional_spend_active") and not relay_only:
        return True, None
    status = info.get("activation", {}).get("status", "?")
    return False, ("the node does not require a release record of a spend of a recovery output in the next block "
                   f"(activation status: {status}): a recovery output made now could be taken by anyone")


def send_presigned(rpc, tx):
    """Broadcast a transfer to recovery that was signed ahead of time. A
    partner does not broadcast at a height where the node reports that a spend
    of a recovery output does not yet require a release record."""
    ok, why = recovery_output_protected(rpc.getqsaveinfo())
    if not ok:
        raise ToolError(f"{why}; nothing is sent")
    return rpc.sendrawtransaction(tx.serialize().hex())


def build_redirect(info, source, *, fee, nonce=None, sign=None, extra_output=None, lock=None):
    """A protective redirection of ONE source output.

    lock: (lock_time, sequence) from transfer_lock or presigned_lock; None
    leaves the lock time 0 (a transaction made to be mined at once on a chain
    where the rule is in force, and negative tests).

    source: dict(txid, vout, amount (sat), spk (bytes), coinbase (bool),
                 base_type, path_kind, executed_path (bytes)).
    sign:   callable(tx) that fills the first-factor witness of input 0 (the
            ordinary signature). The record does not depend on it.
    extra_output: for negative tests, a CTxOut placed after the recovery output.
    Returns (tx, recovery_script, record)."""
    if nonce is None:
        nonce = th("QSAVE/test-tool/redirect-nonce/v1",
                   bytes.fromhex(source["txid"])[::-1] + _u32(source["vout"]))
    record = EntryRecord(info, nonce)
    desc = encode_source_descriptor(0, source["txid"], source["vout"], source["amount"], source["spk"],
                                    source["base_type"], CLASS_UNMIGRATED, source["path_kind"],
                                    source["executed_path"], source["coinbase"])
    record.source_set_hash = th("PQRECOVERY/source-set/v1", desc)
    record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([CLASS_UNMIGRATED]))
    record.compute_recovery_id()

    script = recovery_witness_script(info, record)
    recovery_spk = bytes([0x00, 0x20]) + hashlib.sha256(script).digest()

    sweep = source["amount"] - fee
    if extra_output is not None:
        sweep -= extra_output.nValue
    if sweep <= 0:
        raise ToolError("the fee is not less than the amount being redirected")

    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(source["txid"], 16), source["vout"]))]
    if lock is not None:
        tx.nLockTime, tx.vin[0].nSequence = lock[0], lock[1]
    tx.vout = [CTxOut(sweep, CScript(recovery_spk))]
    if extra_output is not None:
        tx.vout.append(extra_output)
    pre = _u32(0) + _i64(sweep) + _u32(len(recovery_spk)) + recovery_spk
    record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", pre)
    for s in record_carrier_scripts(info, record.encode()):
        tx.vout.append(CTxOut(0, s))
    tx.wit.vtxinwit = [CTxInWitness()]
    if sign is not None:
        sign(tx)
    return tx, script, record


def source_descriptor(index, source):
    """The canonical descriptor of `source` as input `index` of a redirection."""
    return encode_source_descriptor(index, source["txid"], source["vout"], source["amount"], source["spk"],
                                    source["base_type"], CLASS_UNMIGRATED, source["path_kind"],
                                    source["executed_path"], source["coinbase"])


def build_redirect_many(info, sources, *, fees, nonce=None, sign=None, shape=None, lock=None):
    """A protective redirection of SEVERAL source outputs:
    input i pays recovery output i, which holds that input's value less
    fees[i]. Each output's script names its one source: the source-set hash of
    that one descriptor and the recovery identifier computed from it, under
    the record's nonce. The record itself commits to the whole source set.

    sources: as for build_redirect. fees: one per source. sign: callable(tx)
    that fills every input's first-factor witness. shape: for negative tests,
    callable(outputs) -> outputs over the list of recovery outputs (CTxOut),
    applied before the record's outputs hash is taken over them.
    Returns (tx, parts): parts[i] is dict(script, desc, nonce, recovery_id,
    source_set_hash) for output i, which is what a release of it needs."""
    if len(sources) < 2 or len(fees) != len(sources):
        raise ToolError("internal: build_redirect_many takes two or more sources and one fee for each")
    if nonce is None:
        nonce = th("QSAVE/test-tool/redirect-nonce/v1",
                   b"".join(bytes.fromhex(s["txid"])[::-1] + _u32(s["vout"]) for s in sources))
    descs = [source_descriptor(i, s) for i, s in enumerate(sources)]
    record = EntryRecord(info, nonce)
    record.source_set_hash = th("PQRECOVERY/source-set/v1", b"".join(descs))
    record.source_classification_hash = th("PQRECOVERY/source-classification/v1",
                                           bytes([CLASS_UNMIGRATED]) * len(sources))
    record.compute_recovery_id()

    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(s["txid"], 16), s["vout"])) for s in sources]
    if lock is not None:  # as for build_redirect; every input carries the sequence
        tx.nLockTime = lock[0]
        for txin in tx.vin:
            txin.nSequence = lock[1]
    parts, pre = [], b""
    for i, (s, desc, fee) in enumerate(zip(sources, descs, fees)):
        one = EntryRecord(info, nonce)
        one.source_set_hash = th("PQRECOVERY/source-set/v1", desc)
        one.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([CLASS_UNMIGRATED]))
        one.compute_recovery_id()
        script = recovery_witness_script(info, one)
        spk = bytes([0x00, 0x20]) + hashlib.sha256(script).digest()
        value = s["amount"] - fee
        if fee < 0 or value <= 0:
            raise ToolError(f"input {i}: its share of the fee is not less than its amount")
        tx.vout.append(CTxOut(value, CScript(spk)))
        parts.append(dict(script=script, desc=desc, nonce=nonce, recovery_id=one.recovery_id,
                          source_set_hash=one.source_set_hash, record=one))
    if shape is not None:
        tx.vout = list(shape(tx.vout))
    for i, out in enumerate(tx.vout):
        spk = bytes(out.scriptPubKey)
        pre += _u32(i) + _i64(out.nValue) + _u32(len(spk)) + spk
    record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", pre)
    for s in record_carrier_scripts(info, record.encode()):
        tx.vout.append(CTxOut(0, s))
    tx.wit.vtxinwit = [CTxInWitness() for _ in sources]
    if sign is not None:
        sign(tx)
    return tx, parts


def recovery_fee_share_cap(info, weight, n_inputs):
    """The most one input of a redirection of `n_inputs` inputs may pay."""
    return recovery_fee_cap(info, weight) // n_inputs


def sign_p2wpkh(tx, in_index, key, amount):
    """The ordinary signature (the first factor) of a P2WPKH input."""
    pub = key.get_pubkey().get_bytes()
    script_code = keyhash_to_p2pkh_script(hash160(pub))
    sighash = SegwitV0SignatureHash(script_code, tx, in_index, SIGHASH_ALL, amount)
    sig = key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
    while len(tx.wit.vtxinwit) <= in_index:
        tx.wit.vtxinwit.append(CTxInWitness())
    tx.wit.vtxinwit[in_index].scriptWitness.stack = [sig, pub]


def p2wpkh_source_from_node(rpc, txid, vout, key):
    """Read the unspent output from the node and check it is the key's P2WPKH."""
    out = rpc.gettxout(txid, vout, True)
    if out is None:
        raise ToolError(f"{txid}:{vout} is not an unspent output on the node")
    spk = bytes.fromhex(out["scriptPubKey"]["hex"])
    if spk != p2wpkh_script(key):
        raise ToolError("that output does not pay the selected test key")
    return {
        "txid": txid, "vout": vout, "amount": int(round(out["value"] * 100_000_000)), "spk": spk,
        "coinbase": bool(out["coinbase"]), "base_type": BASE_TYPE_P2WPKH,
        "path_kind": PATH_MARKER, "executed_path": b"",
    }


def require_mandatory_active(info, allow_inactive=False):
    """Refuse a redirection on a chain where the rule is not in force. With
    allow_inactive, returns the warning to show instead of raising. Returns
    None when the stage is in force."""
    if info["mandatory_active"]:
        return None
    msg = ("the node reports the mandatory stage NOT in force for the next block "
           f"(activation status: {info['activation']['status']}). A recovery output is spendable by "
           "anyone until it is")
    if not allow_inactive:
        raise ToolError(msg + "; refusing to build a redirection")
    return "WARNING: " + msg + ". Built because --allow-inactive was given."


def redirect_for_seed_utxo(rpc, txid, vout, index, *, fee=None, allow_inactive=False, warn=None):
    """The whole of command (a): returns the signed transaction. `warn` is
    called with the warning text when allow_inactive let a build through."""
    require_test_chain(rpc)
    info = node_state(rpc)
    warning = require_mandatory_active(info, allow_inactive)
    if warning is not None and warn is not None:
        warn(warning)
    key = derive_key(seed_from_test_mnemonic(), index)
    source = p2wpkh_source_from_node(rpc, txid, vout, key)

    def signer(tx):
        sign_p2wpkh(tx, 0, key, source["amount"])

    if fee is None:
        # Size the transaction with a placeholder fee, then pay 1 sat/vB
        # (4 sat per 1000 weight units is below every cap a profile can set
        # above the relay floor), limited by the rule's cap.
        probe, _, _ = build_redirect(info, source, fee=1, sign=signer)
        weight = probe.get_weight()
        fee = min((weight + 3) // 4, recovery_fee_cap(info, weight))
    tx, _, _ = build_redirect(info, source, fee=fee, sign=signer)
    cap = recovery_fee_cap(info, tx.get_weight())
    if fee > cap:
        raise ToolError(f"fee {fee} exceeds the recovery fee cap {cap} for this transaction")
    return tx


# --------------------------------------------------------------------------
# Second-factor spend skeleton
# --------------------------------------------------------------------------

class FactorSource:
    """Where the second factor comes from: the seed proof or the registered
    route."""

    def factor_bytes(self, skeleton_tx):
        raise NotImplementedError


class FileFactorSource(FactorSource):
    """TEST DOUBLE: the factor is whatever is in a file. The file is produced
    out of band for the skeleton that was printed."""

    def __init__(self, path):
        self.path = path

    def factor_bytes(self, skeleton_tx):
        with open(self.path, "rb") as f:
            return f.read()


class FactorCarrier:
    """How the factor travels. The base rule's carrier format is not yet fixed."""

    def attach(self, skeleton_tx, factor):
        raise NotImplementedError


class OutputScriptCarrier(FactorCarrier):
    """TEST DOUBLE. The factor file holds carrier output scripts that the
    factor's producer has already framed: one hex scriptPubKey per line. They
    are appended, in file order, as the final outputs with value zero, which is
    the placement the in-tree output carrier requires. This class frames
    nothing and checks nothing about the factor."""

    def attach(self, skeleton_tx, factor):
        tx = CTransaction()
        tx.deserialize(io.BytesIO(skeleton_tx.serialize()))
        scripts = [bytes.fromhex(line) for line in factor.decode().split() if line]
        if not scripts:
            raise ToolError("the factor file holds no carrier output")
        for s in scripts:
            if not s or s[0] != 0x6A:
                raise ToolError("a carrier output in the factor file is not an OP_RETURN script")
            tx.vout.append(CTxOut(0, CScript(s)))
        return tx


CARRIERS = {"output-scripts": OutputScriptCarrier}


def build_factor_skeleton(inputs, outputs):
    """The ordinary transaction of a second-factor spend, before the factor.

    inputs:  list of dict(txid, vout, sequence (optional)).
    outputs: list of (amount_sat, scriptPubKey bytes), the payment and change
             the owner chooses. No carrier output."""
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(int(i["txid"], 16), i["vout"]), nSequence=i.get("sequence", 0xFFFFFFFD))
              for i in inputs]
    tx.vout = [CTxOut(amount, CScript(spk)) for amount, spk in outputs]
    tx.wit.vtxinwit = [CTxInWitness() for _ in inputs]
    return tx


def factor_spend(skeleton_tx, source, carrier):
    """Skeleton plus factor, through the two interfaces."""
    return carrier.attach(skeleton_tx, source.factor_bytes(skeleton_tx))


def skeleton_for_seed_utxo(rpc, txid, vout, index, to_spk, amount, fee):
    """Command (b) for a seed-derived P2WPKH coin: payment, change back to the
    same test key, the ordinary signature in place."""
    require_test_chain(rpc)
    key = derive_key(seed_from_test_mnemonic(), index)
    source = p2wpkh_source_from_node(rpc, txid, vout, key)
    change = source["amount"] - amount - fee
    if change < 0:
        raise ToolError("amount plus fee exceeds the output being spent")
    outputs = [(amount, to_spk)]
    if change > 0:
        outputs.append((change, p2wpkh_script(key)))
    tx = build_factor_skeleton([{"txid": txid, "vout": vout}], outputs)
    # Returned unsigned. The in-tree output carrier appends outputs, and the
    # ordinary signature (SIGHASH_ALL) covers them, so the signature is made
    # after the factor is attached: see sign_after().
    return tx, key, source


def sign_after(tx, key, source):
    """Sign input 0 (P2WPKH, SIGHASH_ALL) over the transaction as it stands."""
    sign_p2wpkh(tx, 0, key, source["amount"])
    return tx


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def _rpc_from_args(args):
    if args.rpcurl:
        return AuthServiceProxy(args.rpcurl)
    if not args.cookie_file:
        raise ToolError("give --rpcurl, or --cookie-file with --rpcport")
    with open(args.cookie_file) as f:
        userpass = f.read().strip()
    return AuthServiceProxy(f"http://{userpass}@127.0.0.1:{args.rpcport}")


def _report(rpc, tx, broadcast):
    hexed = tx.serialize().hex()
    res = rpc.testmempoolaccept([hexed])[0]
    out = {"txid": tx.txid_hex, "weight": tx.get_weight(), "hex": hexed,
           "testmempoolaccept": {"allowed": res["allowed"], "reject-reason": res.get("reject-reason")}}
    if broadcast:
        if not res["allowed"]:
            raise ToolError(f"the node refuses the transaction: {res.get('reject-reason')}")
        out["broadcast_txid"] = rpc.sendrawtransaction(hexed)
    print(json.dumps(out, indent=2))


def main(argv=None):
    parser = argparse.ArgumentParser(description="QSAVE test transactions (test code only; test networks only).")
    parser.add_argument("--rpcurl", help="http://user:password@127.0.0.1:port of a QSAVE test-network node")
    parser.add_argument("--cookie-file", help="the node's .cookie file (used with --rpcport, host 127.0.0.1)")
    parser.add_argument("--rpcport", type=int, help="RPC port, with --cookie-file")
    parser.add_argument("--index", type=int, default=0, help="key index i of m/84'/1'/0'/0/i (default 0)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("address", help="print the test address and scriptPubKey for --index")

    p_red = sub.add_parser("redirect", help="redirect-to-recovery transaction for an unprotected spend")
    p_red.add_argument("--txid", required=True)
    p_red.add_argument("--vout", type=int, required=True)
    p_red.add_argument("--fee", type=int, help="fee in satoshis (default: 1 sat/vB, within the recovery cap)")
    p_red.add_argument("--broadcast", action="store_true")
    p_red.add_argument("--allow-inactive", action="store_true",
                       help="build even though the rule is not in force (the recovery output is then spendable by anyone)")

    p_sk = sub.add_parser("factor-skeleton", help="second-factor spend skeleton; attaches a factor file if given")
    p_sk.add_argument("--txid", required=True)
    p_sk.add_argument("--vout", type=int, required=True)
    p_sk.add_argument("--to-spk", required=True, help="destination scriptPubKey, hex")
    p_sk.add_argument("--amount", type=int, required=True, help="satoshis to the destination")
    p_sk.add_argument("--fee", type=int, required=True, help="fee in satoshis")
    p_sk.add_argument("--factor-file", help="file holding the second factor, in the carrier's format")
    p_sk.add_argument("--carrier", choices=sorted(CARRIERS), default="output-scripts")
    p_sk.add_argument("--broadcast", action="store_true")

    args = parser.parse_args(argv)
    try:
        rpc = _rpc_from_args(args)
        chain = require_test_chain(rpc)
        if args.command == "address":
            key = derive_key(seed_from_test_mnemonic(), args.index)
            print(json.dumps({"path": f"m/84'/1'/0'/0/{args.index}", "address": address_for(key, HRP_BY_CHAIN[chain]),
                              "scriptPubKey": p2wpkh_script(key).hex()}, indent=2))
        elif args.command == "redirect":
            tx = redirect_for_seed_utxo(rpc, args.txid, args.vout, args.index, fee=args.fee,
                                        allow_inactive=args.allow_inactive,
                                        warn=lambda text: print(text, file=sys.stderr))
            _report(rpc, tx, args.broadcast)
        elif args.command == "factor-skeleton":
            tx, key, source = skeleton_for_seed_utxo(rpc, args.txid, args.vout, args.index,
                                                     bytes.fromhex(args.to_spk), args.amount, args.fee)
            if args.factor_file:
                tx = factor_spend(tx, FileFactorSource(args.factor_file), CARRIERS[args.carrier]())
                sign_after(tx, key, source)
                _report(rpc, tx, args.broadcast)
            else:
                # No factor yet: print the unsigned skeleton for the factor's producer.
                print(json.dumps({"skeleton_hex": tx.serialize().hex(), "inputs": 1,
                                  "note": "unsigned; attach the factor, then the ordinary signature is added"},
                                 indent=2))
    except ToolError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
