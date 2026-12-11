#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for the QSAVE integration tests: a spend that carries a real second
factor (a registered-route SLH-DSA signature or a seed proof).

PROVISIONAL: the BIP drafts do not yet fix the carrier; it may change. These helpers build the paired proof
transaction when the node's profile uses that carrier.

Test seeds only. Every key here comes from the public BIP39 test mnemonic,
through contrib/qsave-devnet/qsave_testtx.py (the first factor, in Python) and
build/bin/test_qsave_factor (the second factor, the tree's own C++ signer and
prover). Neither takes another seed.

The factor layout written by encode_factor is an independent Python encoding
of src/consensus/qsave/registered/spend_verifier.h.
"""
import hashlib
import hmac
import importlib.util
import json
import os
import struct
import subprocess

from .blocktools import add_witness_commitment, create_block, create_coinbase
from .crypto.ripemd160 import ripemd160
from .key import ECKey, TaggedHash, compute_xonly_pubkey, sign_schnorr, tweak_add_privkey, tweak_add_pubkey
from .messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from .script import CScript, LegacySignatureHash, OP_0, OP_EQUAL, OP_HASH160, SIGHASH_ALL, SIGHASH_DEFAULT, SegwitV0SignatureHash, TaprootSignatureHash
from .script_util import keyhash_to_p2pkh_script
from .util import assert_equal

REGISTERED_LANE = 8
SEED_LANE = {"p2wpkh": 9, "p2pkh": 10, "p2sh": 11, "p2tr": 12}
# The proof systems of a profile with the registered lane and the seed lanes.
LANE_IDS = [REGISTERED_LANE, 9, 10, 11, 12]
# The QD4 record format: source family and BIP purpose.
FAMILY = {"p2pkh": 0, "p2sh": 1, "p2wpkh": 2, "p2tr": 3}
PURPOSE = {"p2pkh": 44, "p2sh": 49, "p2wpkh": 84, "p2tr": 86}
FACTOR_ID = b"QD4-SIG-SLHDSA-v1"
FACTOR_VERSION = 1
HARDENED = 0x80000000


def load_testtx_tool():
    """contrib/qsave-devnet/qsave_testtx.py as a module."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "..", "contrib", "qsave-devnet", "qsave_testtx.py")
    spec = importlib.util.spec_from_file_location("qsave_testtx", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def hash160(b):
    return ripemd160(hashlib.sha256(b).digest())


def factor_tool(test, command, **kwargs):
    """Run build/bin/test_qsave_factor and return its JSON object."""
    exe = os.path.join(test.config["environment"]["BUILDDIR"], "bin", "test_qsave_factor")
    argv = [exe, command] + [f"{k}={v}" for k, v in kwargs.items()]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=3600)
    if p.returncode != 0:
        raise AssertionError(f"test_qsave_factor {command} failed: {p.stderr.strip()}")
    return json.loads(p.stdout)


def factor_tool_fails(test, command, **kwargs):
    """Run the tool expecting a refusal; return its stderr."""
    exe = os.path.join(test.config["environment"]["BUILDDIR"], "bin", "test_qsave_factor")
    argv = [exe, command] + [f"{k}={v}" for k, v in kwargs.items()]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=3600)
    assert p.returncode != 0, p.stdout
    return p.stderr


def derive_family_key(tool, kind, index, account=0, change=0):
    """The test seed's key at m/purpose'/1'/account'/change/index (coin type 1: test networks)."""
    seed = tool.seed_from_test_mnemonic()
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    k, c = int.from_bytes(digest[:32], "big"), digest[32:]
    for step in (PURPOSE[kind] | HARDENED, 1 | HARDENED, account | HARDENED, change, index):
        k, c = tool._ckd_priv(k, c, step)
    key = ECKey()
    key.set(k.to_bytes(32, "big"), compressed=True)
    return key


def taproot_tweak(key, merkle_root=b""):
    """BIP341: the tweak of the internal key of `key`. An empty `merkle_root`
    is the BIP86 output (no script tree)."""
    xonly, _ = compute_xonly_pubkey(key.get_bytes())
    return TaggedHash("TapTweak", xonly + merkle_root)


def taproot_script(key, merkle_root=b""):
    """OP_1 <x of the output key> for the internal key of `key`."""
    xonly, _ = compute_xonly_pubkey(key.get_bytes())
    out, _ = tweak_add_pubkey(xonly, taproot_tweak(key, merkle_root))
    return bytes([0x51, 0x20]) + out


def family_script(kind, key):
    if kind == "p2tr":
        return taproot_script(key)
    keyhash = hash160(key.get_pubkey().get_bytes())
    if kind == "p2wpkh":
        return bytes([0x00, 0x14]) + keyhash
    if kind == "p2pkh":
        return bytes(keyhash_to_p2pkh_script(keyhash))
    redeem = bytes(CScript([OP_0, keyhash]))
    return bytes(CScript([OP_HASH160, hash160(redeem), OP_EQUAL]))


def spend_skeleton(kind, key, outpoints, amount_each, fee, recipient):
    """An unsigned spend of `outpoints` (all of one address). A P2SH-P2WPKH
    input carries its redeem script already: that is how the node sees its type."""
    tx = CTransaction()
    tx.version = 2
    for txid, vout in outpoints:
        txin = CTxIn(COutPoint(int(txid, 16), vout), b"", 0xfffffffd)
        if kind == "p2sh":
            txin.scriptSig = CScript([bytes(CScript([OP_0, hash160(key.get_pubkey().get_bytes())]))])
        tx.vin.append(txin)
    tx.vout = [CTxOut(amount_each * len(outpoints) - fee, recipient)]
    return tx


def sign_first_factor(tx, kind, key, amount_each, merkle_root=b""):
    """The ordinary signature of every input (all inputs are `kind`, one key).
    Deterministic (RFC 6979): signing the same transaction twice gives the same
    txid, which the per-input message binds under the paired carrier.
    P2TR: the key-path signature (BIP340, SIGHASH_DEFAULT, auxiliary input of
    zeros) under the output key for `merkle_root` (empty: BIP86)."""
    if kind == "p2tr":
        spent = [CTxOut(amount_each, taproot_script(key, merkle_root)) for _ in tx.vin]
        secret = tweak_add_privkey(key.get_bytes(), taproot_tweak(key, merkle_root))
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for i in range(len(tx.vin)):
            sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, i)
            tx.wit.vtxinwit[i].scriptWitness.stack = [sign_schnorr(secret, sighash)]
        return tx
    pub = key.get_pubkey().get_bytes()
    p2pkh = keyhash_to_p2pkh_script(hash160(pub))
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    for i in range(len(tx.vin)):
        if kind == "p2pkh":
            sighash, err = LegacySignatureHash(p2pkh, tx, i, SIGHASH_ALL)
            assert err is None
            tx.vin[i].scriptSig = CScript([key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub])
        else:
            sighash = SegwitV0SignatureHash(p2pkh, tx, i, SIGHASH_ALL, amount_each)
            tx.wit.vtxinwit[i].scriptWitness.stack = [key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub]
    return tx


def sign_first_factor_each(tx, coins):
    """The ordinary signature of every input, where the inputs differ:
    `coins[i]` is (kind, key, amount, script_pub_key) of input i. As
    sign_first_factor otherwise (deterministic; P2TR is the BIP86 key path).
    The caller sets the scriptSig of a P2SH-P2WPKH input (its redeem script)."""
    assert len(coins) == len(tx.vin)
    spent = [CTxOut(amount, spk) for _, _, amount, spk in coins]
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    for i, (kind, key, amount, _) in enumerate(coins):
        if kind == "p2tr":
            secret = tweak_add_privkey(key.get_bytes(), taproot_tweak(key))
            sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, i)
            tx.wit.vtxinwit[i].scriptWitness.stack = [sign_schnorr(secret, sighash)]
            continue
        pub = key.get_pubkey().get_bytes()
        p2pkh = keyhash_to_p2pkh_script(hash160(pub))
        if kind == "p2pkh":
            sighash, err = LegacySignatureHash(p2pkh, tx, i, SIGHASH_ALL)
            assert err is None
            tx.vin[i].scriptSig = CScript([key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub])
        else:
            sighash = SegwitV0SignatureHash(p2pkh, tx, i, SIGHASH_ALL, amount)
            tx.wit.vtxinwit[i].scriptWitness.stack = [key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub]
    return tx


SECP256K1_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def s_complemented(tx, index):
    """A copy of `tx` whose P2PKH input `index` has its ECDSA S value replaced
    by the group order minus S: valid by consensus, another txid. Any third
    party can make it."""
    import copy
    items = list(CScript(tx.vin[index].scriptSig))
    sig, pub = items[0], items[1]
    der, hashtype = sig[:-1], sig[-1:]
    rlen = der[3]
    r = int.from_bytes(der[4:4 + rlen], "big")
    slen = der[5 + rlen]
    s = int.from_bytes(der[6 + rlen:6 + rlen + slen], "big")

    def enc(v):
        b = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b
    body = enc(r) + enc(SECP256K1_ORDER - s)
    changed = copy.deepcopy(tx)
    changed.vin[index].scriptSig = CScript([b"\x30" + bytes([len(body)]) + body + hashtype, pub])
    assert changed.txid_hex != tx.txid_hex
    return changed


def encode_factor(record, blind, source_proof, public_key, signature, *, leaf_index=None, merkle_path=b""):
    """record_len(1) record blind(32) proof_len(2) proof pk_len(2) pk sig_len(4) sig, little-endian.
    For a batch record (format 0x42), after the record: leaf_index(1), path_count(1) = 6, six sibling hashes."""
    assert len(blind) == 32
    batch = b""
    if leaf_index is not None:
        assert len(merkle_path) % 32 == 0
        batch = bytes([leaf_index, len(merkle_path) // 32]) + merkle_path
    return (bytes([len(record)]) + record + batch + blind + struct.pack("<H", len(source_proof)) + source_proof +
            struct.pack("<H", len(public_key)) + public_key + struct.pack("<I", len(signature)) + signature)


def proof_tx_for(node, spend, stack):
    """The paired proof transaction of `spend` with `stack` as its witness."""
    proof = CTransaction()
    proof.version = 2
    proof.vin = [CTxIn(COutPoint(spend.txid_int, len(spend.vout) - 1), b"", 0xffffffff)]
    proof.vout = [CTxOut(0, bytes.fromhex(node.getqsaveinfo()["pair_proof_output_script"]))]
    proof.wit.vtxinwit = [CTxInWitness()]
    proof.wit.vtxinwit[0].scriptWitness.stack = list(stack)
    return proof


def sealed(node, tx, prevouts, lane, commitments, kind, key, amount_each, merkle_root=b""):
    """The spend with its carrier output, signed: under the paired carrier the
    per-input message binds the spend's txid, so a
    factor of a legacy (scriptSig) spend is made over the signed transaction.
    Pass the result to factor_messages and attach_factors."""
    res = node.createqsavefactorspend(tx.serialize().hex(), prevouts, lane, commitments)
    out = tx_from_hex(res["hex"]) if "hex" in res else tx
    return sign_first_factor(out, kind, key, amount_each, merkle_root)


def factor_messages(node, tx, prevouts, lane, commitments):
    """What the factor of each input must be made over."""
    return node.createqsavefactorspend(tx.serialize().hex(), prevouts, lane, commitments)


def attach_factors(node, tx, prevouts, lane, commitments, factors):
    """The spend with its carrier, and the proof transaction's witness stack (or None)."""
    res = node.createqsavefactorspend(tx.serialize().hex(), prevouts, lane, commitments, [f.hex() for f in factors])
    out = tx_from_hex(res["hex"])
    stack = [bytes.fromhex(x) for x in res["proof_witness"]] if "proof_witness" in res else None
    return out, stack


def block_with(node, txs):
    tip = node.getbestblockhash()
    height = node.getblockcount() + 1
    ntime = node.getblockheader(tip)["mediantime"] + 1
    block = create_block(int(tip, 16), create_coinbase(height), ntime=ntime, txlist=txs)
    add_witness_commitment(block)
    block.solve()
    return block


def submit_block(node, txs):
    block = block_with(node, txs)
    return node.submitblock(block.serialize().hex()), block


def block_rejected(node, txs, reason):
    tip = node.getbestblockhash()
    res, _ = submit_block(node, txs)
    assert_equal(res, reason)
    assert_equal(node.getbestblockhash(), tip)


def block_accepted(node, txs):
    res, block = submit_block(node, txs)
    assert_equal(res, None)
    assert_equal(node.getbestblockhash(), block.hash_hex)
    return block


def mempool_rejected(node, txs, reason):
    """testmempoolaccept on the spend (and its proof transaction): the first
    transaction is refused with `reason`. Returns the result entry."""
    res = node.testmempoolaccept([t.serialize().hex() for t in txs])
    entry = res[0]
    assert_equal(entry.get("allowed", False), False)
    got = entry.get("reject-reason", entry.get("package-error"))
    assert_equal(got, reason)
    return entry
