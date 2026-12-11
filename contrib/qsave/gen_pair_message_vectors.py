#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test vectors for the message a QSAVE second factor signs under the paired
carrier. TEST CODE ONLY. Python standard library only; it starts no node and
imports nothing from this repository.

  gen_pair_message_vectors.py --check FILE   recompute every message and hash
        of FILE from the field-by-field inputs in FILE, and verify the two
        SLH-DSA signatures with the verifier below. Exit 1 on any difference.
  gen_pair_message_vectors.py --write FILE   build the inputs, compute, write.
        Signatures already in FILE are kept when their message is unchanged
        (this script verifies signatures; it does not sign).

The node is the other implementation: src/test/qsave_pair_message_vector_tests.cpp
reads the same file and checks src/consensus/qsave/message.cpp and
recovery/release.cpp against it. The two share no code, so the vectors are
not circular.

WHAT THE DRAFT GIVES, AND WHAT IT DOES NOT
------------------------------------------
This script was written from the proposed drafts first:

  bip-qsave-conditional-spending, "Transaction binding" and "Reference
  message". The draft lists WHAT the message of an input binds, and says where
  the transaction identifier stands (after the outputs, before the fields of
  the claimed input). It gives no tag, no byte order, no field width and no
  grouping. A hash cannot be computed from it. Everything marked [code] in
  spend_message() below was therefore taken from message.cpp.

  bip-qsave-protective-recovery, "Exact-transaction digest". The draft gives
  the tag and every field with its width: release_tx_digest() below is
  written from that text alone and agrees with release.cpp. The release
  MESSAGE around the digest is described by its contents only:
  [code] in release_message().

  bip-qsave-watermarks: the registered route signs
  TH("QD4/v1/authorization", cbor{factor_id, factor_version, message}).

THE SPEND MESSAGE AS THE NODE BUILDS IT [code]
----------------------------------------------
  TH(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x).   Integers little-endian.
  "script" = CompactSize length, then the bytes. An identifier is its 32 bytes.

  message = TH("QSAVE/v1/spend",
      consensus_domain(32) || network_id(32) || activation_id(32) ||
      bundle_version(u16) || proof_system_id(u16) || aggregation_mode(u8) ||
      tx_view_hash(32) || hash_prevouts(32) || hash_amounts(32) ||
      hash_scriptpubkeys(32) || hash_sequences(32) || hash_outputs(32) ||
      spend_txid(32) ||                                  <- paired carrier only
      input_index(u32) || prevout_txid(32) || prevout_vout(u32) ||
      spent_amount(i64) || script(spent scriptPubKey) || sequence(u32) ||
      prevout_script_type(u8) || auth_mode(u8) || commitment_id(32) ||
      policy_id(32) || proof_descriptor_index(u32) ||
      aggregate_claim_index(u32) || claim_metadata_hash(32))

  tx_view_hash       = TH("QSAVE/v1/tx-view", version(i32) || lock_time(u32) ||
                          CompactSize(n_in) || n_in * (txid(32) || vout(u32) || sequence(u32)) ||
                          CompactSize(n_out') || n_out' * (amount(i64) || script))
  hash_prevouts      = TH("QSAVE/v1/prevouts",          n_in * (txid(32) || vout(u32)))
  hash_amounts       = TH("QSAVE/v1/amounts",           n_in * spent_amount(i64))
  hash_scriptpubkeys = TH("QSAVE/v1/scriptpubkeys",     n_in * script(spent scriptPubKey))
  hash_sequences     = TH("QSAVE/v1/sequences",         n_in * sequence(u32))
  hash_outputs       = TH("QSAVE/v1/non-qsave-outputs", n_out' * (amount(i64) || script))

  n_out' counts every output EXCEPT an OP_RETURN output that parses as a spend
  chunk of the OP_RETURN carrier with the profile's spend magic. Under the
  paired carrier a valid spend has no such output, and the pair's own carrier
  output (a witness program) is hashed like any other. spend_txid is the
  double SHA-256 of the transaction without its witness, in hash order (the
  reverse of the hexadecimal a node prints).
"""

import argparse
import hashlib
import json
import struct
import sys

# --------------------------------------------------------------------------
# Encodings
# --------------------------------------------------------------------------


def sha256(b):
    return hashlib.sha256(b).digest()


def th(tag, x):
    t = sha256(tag.encode())
    return sha256(t + t + x)


def u8(v):
    return struct.pack("<B", v)


def u16(v):
    return struct.pack("<H", v)


def u32(v):
    return struct.pack("<I", v)


def i32(v):
    return struct.pack("<i", v)


def i64(v):
    return struct.pack("<q", v)


def compact(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def script(b):
    return compact(len(b)) + b


def h(x):
    return bytes.fromhex(x)


def txid_bytes(display_hex):
    """A transaction id as hashed: the reverse of the hexadecimal a node prints."""
    return bytes.fromhex(display_hex)[::-1]


# --------------------------------------------------------------------------
# The transaction, from its fields
# --------------------------------------------------------------------------

def serialize_tx(tx, with_witness):
    ins, outs = tx["inputs"], tx["outputs"]
    has_witness = with_witness and any(i["witness"] for i in ins)
    out = u32(tx["version"])
    if has_witness:
        out += b"\x00\x01"
    out += compact(len(ins))
    for i in ins:
        out += txid_bytes(i["txid"]) + u32(i["vout"]) + script(h(i["script_sig"])) + u32(i["sequence"])
    out += compact(len(outs))
    for o in outs:
        out += i64(o["amount"]) + script(h(o["script_pub_key"]))
    if has_witness:
        for i in ins:
            out += compact(len(i["witness"])) + b"".join(script(h(w)) for w in i["witness"])
    return out + u32(tx["lock_time"])


def txid_of(tx):
    """In hash order."""
    return sha256(sha256(serialize_tx(tx, False)))


def is_spend_chunk_output(spk, spend_magic):
    """An OP_RETURN output whose pushed data is exactly one spend chunk of the
    OP_RETURN carrier with this magic (carrier.cpp TryParseQSAVECarrierChunk).
    [code] The draft does not describe the chunk."""
    if not spk or spk[0] != 0x6a:
        return False
    data, pos = b"", 1
    while pos < len(spk):
        op = spk[pos]
        pos += 1
        if op <= 75:
            n = op
        elif op == 0x4c and pos + 1 <= len(spk):
            n = spk[pos]
            pos += 1
        elif op == 0x4d and pos + 2 <= len(spk):
            n = struct.unpack_from("<H", spk, pos)[0]
            pos += 2
        else:
            return False
        if pos + n > len(spk):
            return False
        data += spk[pos:pos + n]
        pos += n
    # magic (vector) || version u16 || bundle id 32 || index u16 || count u16 ||
    # role u8 || binding hash 32 || transport hash 32 || length u32 || payload (vector)
    if len(data) < 1 + 16 + 2 + 32 + 2 + 2 + 1 + 32 + 32 + 4 + 1 or data[0] != 16 or data[1:17] != spend_magic:
        return False
    pos = 17 + 2 + 32 + 2 + 2 + 1 + 32 + 32 + 4
    n = data[pos]
    if n >= 253:  # a payload of 253 bytes or more is not used in these vectors
        return False
    return pos + 1 + n == len(data)


# --------------------------------------------------------------------------
# The spend message
# --------------------------------------------------------------------------

def spend_hashes(tx, spend_magic):
    ins = tx["inputs"]
    outs = [o for o in tx["outputs"] if not is_spend_chunk_output(h(o["script_pub_key"]), spend_magic)]
    prevouts = b"".join(txid_bytes(i["txid"]) + u32(i["vout"]) for i in ins)
    hashed_outs = b"".join(i64(o["amount"]) + script(h(o["script_pub_key"])) for o in outs)
    view = (i32(tx["version"]) + u32(tx["lock_time"]) + compact(len(ins)) +
            b"".join(txid_bytes(i["txid"]) + u32(i["vout"]) + u32(i["sequence"]) for i in ins) +
            compact(len(outs)) + hashed_outs)
    return {
        "tx_view_hash": th("QSAVE/v1/tx-view", view),
        "hash_prevouts": th("QSAVE/v1/prevouts", prevouts),
        "hash_amounts": th("QSAVE/v1/amounts", b"".join(i64(i["spent_amount"]) for i in ins)),
        "hash_scriptpubkeys": th("QSAVE/v1/scriptpubkeys", b"".join(script(h(i["spent_script_pub_key"])) for i in ins)),
        "hash_sequences": th("QSAVE/v1/sequences", b"".join(u32(i["sequence"]) for i in ins)),
        "hash_outputs": th("QSAVE/v1/non-qsave-outputs", hashed_outs),
        "spend_txid": txid_of(tx),
    }


def spend_message(ids, bundle, tx, hashes, claim):
    """(the serialized message, its hash) for one claimed input."""
    spent = tx["inputs"][claim["input_index"]]
    pre = h(ids["consensus_domain"]) + h(ids["network_id"]) + h(ids["activation_id"])
    pre += u16(bundle["bundle_version"]) + u16(bundle["proof_system_id"]) + u8(bundle["aggregation_mode"])
    for k in ("tx_view_hash", "hash_prevouts", "hash_amounts", "hash_scriptpubkeys", "hash_sequences", "hash_outputs"):
        pre += hashes[k]
    # The transaction identifier: after the outputs, before the fields of the
    # claimed input (the draft says this much).
    pre += hashes["spend_txid"]
    pre += u32(claim["input_index"]) + txid_bytes(spent["txid"]) + u32(spent["vout"])
    pre += i64(spent["spent_amount"]) + script(h(spent["spent_script_pub_key"])) + u32(spent["sequence"])
    pre += u8(claim["prevout_script_type"]) + u8(claim["auth_mode"]) + h(claim["commitment_id"]) + h(claim["policy_id"])
    pre += u32(claim["proof_descriptor_index"]) + u32(claim["aggregate_claim_index"]) + h(claim["claim_metadata_hash"])
    return pre, th("QSAVE/v1/spend", pre)


# --------------------------------------------------------------------------
# The owner's release
# --------------------------------------------------------------------------

def release_tx_digest(tx, n_plain_outputs, record_binding):
    """bip-qsave-protective-recovery, "Exact-transaction digest": written from
    the draft's text."""
    pre = u32(tx["version"]) + u32(tx["lock_time"]) + u32(len(tx["inputs"]))
    for i in tx["inputs"]:
        pre += txid_bytes(i["txid"]) + u32(i["vout"]) + u32(i["sequence"]) + i64(i["spent_amount"]) + sha256(h(i["spent_script_pub_key"]))
    pre += u32(n_plain_outputs)
    for o in tx["outputs"][:n_plain_outputs]:
        spk = h(o["script_pub_key"])
        pre += i64(o["amount"]) + u32(len(spk)) + spk
    pre += record_binding
    return pre, th("PQRECOVERY/release-tx-digest/v1", pre)


def release_message(ids, rel, tx, digest):
    """[code] release.cpp ComputeReleaseMessage. The draft names the network
    and activation identifiers, the recovery identifier, the source-set hash
    and the digest; the tag, the order, and the spent outpoint, destination
    script hash and destination amount are from the code."""
    spent = tx["inputs"][rel["release_input"]]
    dest = tx["outputs"][rel["destination_output"]]
    pre = h(ids["network_id"]) + h(ids["activation_id"]) + h(rel["recovery_id"]) + h(rel["source_set_hash"])
    pre += txid_bytes(spent["txid"]) + u32(spent["vout"])
    pre += sha256(h(dest["script_pub_key"])) + i64(dest["amount"]) + digest
    return pre, th("PQRECOVERY/release-message/v2", pre)


# --------------------------------------------------------------------------
# What the registered route signs
# --------------------------------------------------------------------------

def cbor_head(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n <= 0xff:
        return bytes([(major << 5) | 24, n])
    return bytes([(major << 5) | 25]) + struct.pack(">H", n)


def authorization_message(factor_id, factor_version, message):
    """TH("QD4/v1/authorization", cbor{0: factor_id, 1: factor_version, 2: message}),
    deterministic CBOR (RFC 8949), integer keys."""
    cbor = cbor_head(5, 3)
    cbor += cbor_head(0, 0) + cbor_head(2, len(factor_id)) + factor_id
    cbor += cbor_head(0, 1) + cbor_head(0, factor_version)
    cbor += cbor_head(0, 2) + cbor_head(2, len(message)) + message
    return cbor, th("QD4/v1/authorization", cbor)


# --------------------------------------------------------------------------
# SLH-DSA-SHA2-128s verification (FIPS 205, Algorithms 8, 13, 17, 20, 24)
# --------------------------------------------------------------------------

N, H_TOTAL, D, HP, A, K, LGW, M_BYTES = 16, 63, 7, 9, 12, 14, 4, 30
LEN1, LEN2 = 32, 3
WOTS_LEN = LEN1 + LEN2
SIG_BYTES = N * (1 + K * (1 + A) + D * (WOTS_LEN + HP))
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4


class Adrs:
    def __init__(self):
        self.layer, self.tree, self.type, self.w = 0, 0, 0, [0, 0, 0]

    def set_type(self, t):
        self.type, self.w = t, [0, 0, 0]

    def copy(self):
        a = Adrs()
        a.layer, a.tree, a.type, a.w = self.layer, self.tree, self.type, list(self.w)
        return a

    def compressed(self):
        # layer (1) || tree address (8) || type (1) || three words (12)
        return bytes([self.layer]) + struct.pack(">Q", self.tree) + bytes([self.type]) + struct.pack(">III", *self.w)


def slh_hash(pk_seed, adrs, m):
    """F, H and T_l of the SHA2 parameter sets of category 1."""
    return sha256(pk_seed + bytes(64 - N) + adrs.compressed() + m)[:N]


def base_2b(x, b, out_len):
    out, pos, bits, total = [], 0, 0, 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + x[pos]
            pos += 1
            bits += 8
        bits -= b
        out.append((total >> bits) % (1 << b))
    return out


def wots_pk_from_sig(sig, m, pk_seed, adrs):
    msg = base_2b(m, LGW, LEN1)
    csum = sum(15 - v for v in msg) << 4
    msg += base_2b(csum.to_bytes(2, "big"), LGW, LEN2)
    tmp = b""
    for i in range(WOTS_LEN):
        adrs.w[1] = i
        x = sig[i * N:(i + 1) * N]
        for j in range(msg[i], 15):
            adrs.w[2] = j
            x = slh_hash(pk_seed, adrs, x)
        tmp += x
    pk_adrs = adrs.copy()
    pk_adrs.set_type(WOTS_PK)
    pk_adrs.w[0] = adrs.w[0]
    return slh_hash(pk_seed, pk_adrs, tmp)


def climb(node, index, auth, height, pk_seed, adrs):
    """An authentication path of `height` nodes; adrs.w[2] holds the node's index."""
    for k in range(height):
        adrs.w[1] = k + 1
        sibling = auth[k * N:(k + 1) * N]
        if (index >> k) & 1 == 0:
            adrs.w[2] //= 2
            node = slh_hash(pk_seed, adrs, node + sibling)
        else:
            adrs.w[2] = (adrs.w[2] - 1) // 2
            node = slh_hash(pk_seed, adrs, sibling + node)
    return node


def xmss_pk_from_sig(idx, sig, m, pk_seed, adrs):
    adrs.set_type(WOTS_HASH)
    adrs.w[0] = idx
    node = wots_pk_from_sig(sig[:WOTS_LEN * N], m, pk_seed, adrs)
    adrs.set_type(TREE)
    adrs.w[2] = idx
    return climb(node, idx, sig[WOTS_LEN * N:], HP, pk_seed, adrs)


def fors_pk_from_sig(sig, md, pk_seed, adrs):
    indices = base_2b(md, A, K)
    roots = b""
    for i in range(K):
        part = sig[i * (A + 1) * N:(i + 1) * (A + 1) * N]
        adrs.w[1] = 0
        adrs.w[2] = (i << A) + indices[i]
        node = slh_hash(pk_seed, adrs, part[:N])
        roots += climb(node, indices[i], part[N:], A, pk_seed, adrs)
    pk_adrs = adrs.copy()
    pk_adrs.set_type(FORS_ROOTS)
    pk_adrs.w[0] = adrs.w[0]
    return slh_hash(pk_seed, pk_adrs, roots)


def slh_verify(pk, message, ctx, sig):
    """slh_verify(M, SIG, ctx, PK), pure, SLH-DSA-SHA2-128s."""
    if len(pk) != 2 * N or len(sig) != SIG_BYTES or len(ctx) > 255:
        return False
    m = bytes([0, len(ctx)]) + ctx + message
    pk_seed, pk_root = pk[:N], pk[N:]
    r, sig_fors, sig_ht = sig[:N], sig[N:N * (1 + K * (1 + A))], sig[N * (1 + K * (1 + A)):]
    # H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m)
    seed = r + pk_seed + sha256(r + pk_seed + pk_root + m)
    digest = b""
    counter = 0
    while len(digest) < M_BYTES:
        digest += sha256(seed + struct.pack(">I", counter))
        counter += 1
    md = digest[:21]
    idx_tree = int.from_bytes(digest[21:28], "big") % (1 << (H_TOTAL - HP))
    idx_leaf = int.from_bytes(digest[28:30], "big") % (1 << HP)
    adrs = Adrs()
    adrs.tree = idx_tree
    adrs.set_type(FORS_TREE)
    adrs.w[0] = idx_leaf
    node = fors_pk_from_sig(sig_fors, md, pk_seed, adrs)
    part = (HP + WOTS_LEN) * N
    adrs = Adrs()
    adrs.tree = idx_tree
    node = xmss_pk_from_sig(idx_leaf, sig_ht[:part], node, pk_seed, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.layer, adrs.tree = j, idx_tree
        node = xmss_pk_from_sig(idx_leaf, sig_ht[j * part:(j + 1) * part], node, pk_seed, adrs)
    return node == pk_root


# --------------------------------------------------------------------------
# Compute everything a vector expects, from its inputs
# --------------------------------------------------------------------------

def compute(ids, vec):
    """The "expected" object of `vec`, recomputed from its inputs."""
    tx = vec["transaction"]
    out = {"raw_transaction": serialize_tx(tx, True).hex(), "txid": txid_of(tx)[::-1].hex()}
    if vec["kind"] == "spend":
        hashes = spend_hashes(tx, h(ids["spend_magic"]))
        out["hashes"] = {k: v.hex() for k, v in hashes.items()}
        out["messages"] = []
        for claim in vec["claims"]:
            pre, msg = spend_message(ids, vec["bundle"], tx, hashes, claim)
            out["messages"].append({"input_index": claim["input_index"], "serialized_message": pre.hex(), "message": msg.hex()})
        signed = out["messages"][0]["message"]
    else:
        rel = vec["release"]
        dpre, digest = release_tx_digest(tx, rel["n_plain_outputs"], h(rel["record_binding"]))
        mpre, msg = release_message(ids, rel, tx, digest)
        out["serialized_digest"], out["release_tx_digest"] = dpre.hex(), digest.hex()
        out["serialized_message"], out["message"] = mpre.hex(), msg.hex()
        signed = out["message"]
    if "signature" in vec:
        s = vec["signature"]
        cbor, am = authorization_message(h(s["factor_id"]), s["factor_version"], h(signed))
        out["authorization_cbor"], out["authorization_message"] = cbor.hex(), am.hex()
    return out


def check(path):
    with open(path, encoding="utf8") as f:
        doc = json.load(f)
    ids, bad, n_msg, n_sig = doc["identifiers"], 0, 0, 0
    # The pair's carrier script, from the identifiers.
    program = th("QSAVE/v1/pair-carrier-program", h(ids["network_id"]) + h(ids["activation_id"]) + h(ids["carrier_format_id"]))
    carrier = bytes([0x50 + ids["pair_witness_version"], 0x20]) + program
    if carrier.hex() != ids["pair_carrier_script"]:
        print("the pair carrier script does not follow from the identifiers")
        bad += 1
    for vec in doc["vectors"]:
        want, got = vec["expected"], compute(ids, vec)
        if want != got:
            bad += 1
            for k in sorted(set(want) | set(got)):
                if want.get(k) != got.get(k):
                    print(f"{vec['name']}: {k} differs\n  file:       {want.get(k)}\n  recomputed: {got.get(k)}")
        n_msg += len(got.get("messages", [1]))
        if "signature" in vec:
            s = vec["signature"]
            am = h(got["authorization_message"])
            pk, sig = h(s["public_key"]), h(s["signature"])
            ok = slh_verify(pk, am, h(s["context"]), sig)
            flipped = bytearray(sig)
            flipped[-1] ^= 1
            other = slh_verify(pk, sha256(am), h(s["context"]), sig) or slh_verify(pk, am, h(s["context"]), bytes(flipped))
            if not ok or other:
                bad += 1
                print(f"{vec['name']}: the SLH-DSA signature {'does not verify' if not ok else 'verifies when it must not'}")
            n_sig += 1
    print(f"{len(doc['vectors'])} vectors, {n_msg} messages, {n_sig} signatures verified: {'DIFFERENCES: ' + str(bad) if bad else 'all agree'}")
    return 1 if bad else 0


# --------------------------------------------------------------------------
# The inputs of the vectors
# --------------------------------------------------------------------------

def fill(label, n):
    """n bytes that depend on the label and on nothing else."""
    out, counter = b"", 0
    while len(out) < n:
        out += sha256(f"QSAVE pair-message vectors v1/{label}/{counter}".encode())
        counter += 1
    return out[:n]


def hash160(label):
    return fill(label, 20)


def push(b):
    if len(b) <= 75:
        return bytes([len(b)]) + b
    if len(b) <= 255:
        return bytes([0x4c, len(b)]) + b
    return b"\x4d" + struct.pack("<H", len(b)) + b


def der_sig(label):
    """Bytes of the shape of a DER ECDSA signature with SIGHASH_ALL. Filler:
    the message does not read a signature, and no vector's signature verifies."""
    r, s = b"\x00" + bytes([0x80 | fill(label + "/r", 1)[0]]) + fill(label + "/r", 31), bytes([0x7f & fill(label + "/s", 1)[0] | 0x01]) + fill(label + "/s", 31)
    body = b"\x02" + bytes([len(r)]) + r + b"\x02" + bytes([len(s)]) + s
    return b"\x30" + bytes([len(body)]) + body + b"\x01"


def pubkey(label):
    return b"\x02" + fill(label, 32)


def p2wpkh(label):
    return b"\x00\x14" + hash160(label)


def p2pkh(label):
    return b"\x76\xa9\x14" + hash160(label) + b"\x88\xac"


def p2sh(redeem):
    return b"\xa9\x14" + hashlib.new("sha256", redeem).digest()[:20] + b"\x87"  # filler for HASH160; the message hashes the bytes as given


def p2wsh(witness_script):
    return b"\x00\x20" + sha256(witness_script)


def p2tr(label):
    return b"\x51\x20" + fill(label, 32)


def txin(label, spent_amount, spent_spk, *, vout=0, sequence=0xffffffff, script_sig=b"", witness=()):
    return {"txid": fill("txid/" + label, 32).hex(), "vout": vout, "sequence": sequence, "script_sig": script_sig.hex(),
            "witness": [w.hex() for w in witness], "spent_amount": spent_amount, "spent_script_pub_key": spent_spk.hex()}


def txout(amount, spk, role):
    return {"amount": amount, "script_pub_key": spk.hex(), "role": role}


def claim(index, script_type, *, auth_mode=0, commitment=None, policy=None, descriptor=0, aggregate=0, metadata=None):
    return {"input_index": index, "prevout_script_type": script_type, "auth_mode": auth_mode,
            "commitment_id": (commitment or bytes(32)).hex(), "policy_id": (policy or bytes(32)).hex(),
            "proof_descriptor_index": descriptor, "aggregate_claim_index": aggregate,
            "claim_metadata_hash": (metadata or bytes(32)).hex()}


P2PKH, P2WPKH, P2WSH, P2TR, P2SH_P2WPKH = 1, 3, 4, 5, 11
REGISTERED, SEED_P2WPKH = 8, 9   # proof system ids of the tree's lanes profile
FACTOR = {"factor_id": b"QD4-SIG-SLHDSA-v1".hex(), "factor_version": 1, "context": "", "parameter_set": "SLH-DSA-SHA2-128s"}


def build():
    ids = {
        "network_id": fill("network_id", 32).hex(), "activation_id": fill("activation_id", 32).hex(),
        "consensus_domain": fill("consensus_domain", 32).hex(), "carrier_format_id": fill("carrier_format_id", 32).hex(),
        "spend_magic": fill("spend_magic", 16).hex(), "recovery_magic": fill("recovery_magic", 4).hex(), "pair_witness_version": 14,
    }
    program = th("QSAVE/v1/pair-carrier-program", h(ids["network_id"]) + h(ids["activation_id"]) + h(ids["carrier_format_id"]))
    carrier_spk = bytes([0x50 + 14, 0x20]) + program
    ids["pair_carrier_script"] = carrier_spk.hex()
    carrier = txout(0, carrier_spk, "the pair's carrier output (value zero, last)")
    bundle = {"bundle_version": 1, "proof_system_id": REGISTERED, "aggregation_mode": 0}
    seeds = {"sk_seed": fill("slh/sk.seed", 16).hex(), "sk_prf": fill("slh/sk.prf", 16).hex(), "pk_seed": fill("slh/pk.seed", 16).hex()}
    vectors = []

    def spend(name, comment, inputs, outputs, claims, *, version=2, lock_time=0, bundle=bundle, sign=False):
        v = {"name": name, "kind": "spend", "comment": comment, "bundle": dict(bundle),
             "transaction": {"version": version, "lock_time": lock_time, "inputs": inputs, "outputs": outputs}, "claims": claims}
        if sign:
            v["signature"] = dict(FACTOR, **seeds, public_key="", signature="", signs="expected.messages[0].message")
        vectors.append(v)
        return v

    # 1. P2WPKH
    w = [der_sig("v1/sig"), pubkey("v1/key")]
    spend("p2wpkh", "One P2WPKH input, one payment, the carrier output. The registered route. With a full SLH-DSA-SHA2-128s "
          "signature over the authorization message.",
          [txin("v1", 150_000, p2wpkh("v1/key"), witness=w)],
          [txout(148_500, p2wpkh("v1/to"), "payment"), carrier], [claim(0, P2WPKH)], sign=True)
    # 2, 3. P2PKH, and the same spend with its scriptSig encoded another way
    sig, key = der_sig("v2/sig"), pubkey("v2/key")
    ins = [txin("v2", 2_000_000, p2pkh("v2/key"), vout=3, script_sig=push(sig) + push(key))]
    outs = [txout(1_990_000, p2pkh("v2/to"), "payment"), carrier]
    spend("p2pkh", "One P2PKH input: the signature and key are in the scriptSig, which the transaction identifier covers.",
          ins, outs, [claim(0, P2PKH)])
    ins2 = [dict(ins[0], script_sig=(b"\x4c" + bytes([len(sig)]) + sig + push(key)).hex())]
    spend("p2pkh_scriptsig_reencoded", "The p2pkh spend with one push of its scriptSig encoded as OP_PUSHDATA1, as a third party "
          "could re-encode it. The six hashes are those of p2pkh; the transaction identifier differs, so the message differs "
          "and a factor made for p2pkh does not fit.",
          ins2, [dict(o) for o in outs], [claim(0, P2PKH)])
    # 4. P2SH-P2WPKH
    redeem = p2wpkh("v4/key")
    spend("p2sh_p2wpkh", "One P2SH-P2WPKH input: the redeem script in the scriptSig, the signature in the witness.",
          [txin("v4", 75_000_000, p2sh(redeem), vout=1, script_sig=push(redeem), witness=[der_sig("v4/sig"), pubkey("v4/key")])],
          [txout(50_000_000, p2tr("v4/to"), "payment"), txout(24_990_000, p2sh(p2wpkh("v4/change")), "change"), carrier],
          [claim(0, P2SH_P2WPKH)])
    # 5. P2TR key path
    spend("p2tr_key_path", "One P2TR input spent by its key path (a 64-byte signature in the witness).",
          [txin("v5", 1_000_000, p2tr("v5/key"), witness=[fill("v5/schnorr", 64)])],
          [txout(999_000, p2wpkh("v5/to"), "payment"), carrier], [claim(0, P2TR)])
    # 6. 2-of-3 P2WSH multisignature
    ws = b"\x52" + b"".join(push(pubkey(f"v6/key{i}")) for i in range(3)) + b"\x53\xae"
    spend("p2wsh_2_of_3_multisig", "One P2WSH input whose witness script is a 2-of-3 multisignature.",
          [txin("v6", 500_000_000, p2wsh(ws), vout=2, witness=[b"", der_sig("v6/sig0"), der_sig("v6/sig2"), ws])],
          [txout(499_980_000, p2wsh(fill("v6/to-script", 40)), "payment"), carrier], [claim(0, P2WSH)])
    # 7. two inputs, both claimed
    spend("two_inputs_both_claimed", "A P2WPKH input and a P2TR input, each with its own claim: two messages over one "
          "transaction. A lock time, and sequence numbers below the final one.",
          [txin("v7a", 40_000, p2wpkh("v7/key"), sequence=0xfffffffd, witness=[der_sig("v7/sig"), pubkey("v7/key")]),
           txin("v7b", 60_000, p2tr("v7/tr"), vout=7, sequence=0xfffffffe, witness=[fill("v7/schnorr", 64)])],
          [txout(98_000, p2wpkh("v7/to"), "payment"), carrier],
          [claim(0, P2WPKH), claim(1, P2TR, descriptor=1, aggregate=1)], lock_time=840_000)
    # 8. version 3, three payments
    spend("version_3_three_outputs", "Transaction version 3 and three payment outputs before the carrier output.",
          [txin("v8", 10_000_000, p2wpkh("v8/key"), witness=[der_sig("v8/sig"), pubkey("v8/key")])],
          [txout(3_000_000, p2wpkh("v8/a"), "payment"), txout(3_000_000, p2pkh("v8/b"), "payment"),
           txout(3_990_000, p2tr("v8/c"), "change"), carrier], [claim(0, P2WPKH)], version=3)
    # 9. the seed-derivation lane
    spend("seed_lane_p2wpkh", "A P2WPKH input under the seed-derivation lane: another proof system, and a commitment, a policy "
          "and a metadata hash that are not zero.",
          [txin("v9", 250_000, p2wpkh("v9/key"), witness=[der_sig("v9/sig"), pubkey("v9/key")])],
          [txout(200_000, p2wpkh("v9/to"), "payment"), carrier],
          [claim(0, P2WPKH, commitment=fill("v9/cx", 32), policy=fill("v9/policy", 32), metadata=fill("v9/metadata", 32))],
          bundle=dict(bundle, proof_system_id=SEED_P2WPKH))
    # 10. the other aggregation mode
    spend("aggregation_per_auth_group", "Aggregation mode 1, and a claim whose descriptor and aggregate indexes are not zero.",
          [txin("v10a", 1_000, p2wpkh("v10/a"), witness=[der_sig("v10/siga"), pubkey("v10/a")]),
           txin("v10b", 2_000, p2wpkh("v10/b"), witness=[der_sig("v10/sigb"), pubkey("v10/b")]),
           txin("v10c", 3_000, p2wpkh("v10/c"), witness=[der_sig("v10/sigc"), pubkey("v10/c")])],
          [txout(5_500, p2wpkh("v10/to"), "payment"), carrier],
          [claim(2, P2WPKH, descriptor=2, aggregate=5)], bundle=dict(bundle, aggregation_mode=1))
    # 11. several coins to recovery, with a fee-only input
    record = b"\x6a" + push(h(ids["recovery_magic"]) + bytes([1, 0, 1]) + fill("v11/entry-record", 200))
    spend("many_coins_to_recovery_fee_only_input", "Several coins to recovery in one transaction, with a fee-only "
          "input. Inputs 0 and 1 carry no factor and each pays its own recovery output; input 2 carries a factor "
          "and pays only toward the fee. The message is that of input 2, the one claimed input: it binds both recovery outputs "
          "and the entry record's carrier. The recovery scripts and the record are filler of the right shape.",
          [txin("v11a", 7_000_000, p2pkh("v11/a"), script_sig=push(der_sig("v11/siga")) + push(pubkey("v11/a"))),
           txin("v11b", 9_000_000, p2wpkh("v11/b"), vout=4, witness=[der_sig("v11/sigb"), pubkey("v11/b")]),
           txin("v11c", 30_000, p2wpkh("v11/c"), witness=[der_sig("v11/sigc"), pubkey("v11/c")])],
          [txout(6_999_000, p2wsh(fill("v11/recovery-script-a", 300)), "recovery output of input 0"),
           txout(8_999_000, p2wsh(fill("v11/recovery-script-b", 300)), "recovery output of input 1"),
           txout(0, record, "entry record carrier"), carrier],
          [claim(2, P2WPKH)])
    # 12. an output in the OP_RETURN factor namespace
    chunk = (bytes([16]) + h(ids["spend_magic"]) + u16(1) + fill("v12/bundle", 32) + u16(0) + u16(1) + u8(0) +
             fill("v12/binding", 32) + fill("v12/transport", 32) + u32(20) + bytes([20]) + fill("v12/payload", 20))
    spend("op_return_factor_namespace_output", "The p2wpkh shape with one more output: an OP_RETURN spend chunk of the OP_RETURN "
          "carrier. Under the paired carrier such a transaction is INVALID; the vector records what the message function "
          "computes. The chunk output is left out of the transaction view and of the output hash, count included, and is "
          "bound through the transaction identifier alone.",
          [txin("v12", 150_000, p2wpkh("v12/key"), witness=[der_sig("v12/sig"), pubkey("v12/key")])],
          [txout(148_500, p2wpkh("v12/to"), "payment"), txout(0, b"\x6a" + push(chunk), "OP_RETURN spend chunk (left out of the hashes)"),
           carrier], [claim(0, P2WPKH)])
    # 13. largest values
    spend("largest_values", "The largest amount, the largest output index and descriptor indexes, and sequence zero.",
          [txin("v13", 2_100_000_000_000_000, p2wpkh("v13/key"), vout=0xfffffffe, sequence=0, witness=[der_sig("v13/sig"), pubkey("v13/key")])],
          [txout(2_099_999_999_990_000, p2wpkh("v13/to"), "payment"), carrier],
          [claim(0, P2WPKH, auth_mode=2, descriptor=0xffffffff, aggregate=0xffffffff, commitment=b"\xff" * 32, policy=b"\xff" * 32,
                 metadata=b"\xff" * 32)], lock_time=0xffffffff, bundle={"bundle_version": 0xffff, "proof_system_id": 0xffff, "aggregation_mode": 1})
    # 14. an owner's release from recovery
    rscript = fill("v14/recovery-script", 320)
    release_record = b"\x6a" + push(h(ids["recovery_magic"]) + bytes([2, 0, 1]) + fill("v14/release-record", 120))
    vectors.append({
        "name": "owner_release", "kind": "release",
        "comment": "An owner's release of one recovery output by the registered route (route 1). The factor signs the "
                   "authorization message of the RELEASE message, which commits to the exact-transaction digest. The recovery "
                   "script, the release record and its binding are filler of the right shape. With a full SLH-DSA-SHA2-128s "
                   "signature.",
        "transaction": {"version": 2, "lock_time": 0,
                        "inputs": [txin("v14", 6_999_000, p2wsh(rscript), witness=[b"\x01", rscript])],
                        "outputs": [txout(6_990_000, p2wpkh("v14/owner"), "release destination"),
                                    txout(0, release_record, "release record carrier"), carrier]},
        "release": {"release_input": 0, "destination_output": 0, "n_plain_outputs": 1,
                    "recovery_id": fill("v14/recovery_id", 32).hex(), "source_set_hash": fill("v14/source_set_hash", 32).hex(),
                    "record_binding": fill("v14/record_binding", 32).hex()},
        "signature": dict(FACTOR, **seeds, public_key="", signature="", signs="expected.message"),
    })
    # 15. a release with a lock time and a sequence
    vectors.append({
        "name": "owner_release_lock_time", "kind": "release",
        "comment": "The owner_release shape with a lock time, a sequence number below the final one and another output index.",
        "transaction": {"version": 2, "lock_time": 431,
                        "inputs": [txin("v15", 123_456_789, p2wsh(rscript), vout=2, sequence=0xfffffffe, witness=[b"\x01", rscript])],
                        "outputs": [txout(123_450_000, p2tr("v15/owner"), "release destination"),
                                    txout(0, release_record, "release record carrier"), carrier]},
        "release": {"release_input": 0, "destination_output": 0, "n_plain_outputs": 1,
                    "recovery_id": fill("v15/recovery_id", 32).hex(), "source_set_hash": fill("v15/source_set_hash", 32).hex(),
                    "record_binding": fill("v15/record_binding", 32).hex()},
    })
    return ids, vectors


DESCRIPTION = [
    "QSAVE test vectors: the message a second factor signs under the paired carrier (the per-input spend message of",
    "src/consensus/qsave/message.cpp), and the owner's release message of src/consensus/qsave/recovery/release.cpp.",
    "TEST DATA. PROVISIONAL: the layout is this implementation's; the drafts do not yet state the spend message's bytes.",
    "Made and checked by contrib/qsave/gen_pair_message_vectors.py (standard library only, no node); checked against the",
    "node's code by src/test/qsave_pair_message_vector_tests.cpp.",
    "Every 32-byte identifier and hash is given as the bytes that are hashed, in order. The two exceptions are a",
    "transaction's 'txid' and an input's 'txid', which are in the order a node prints (the reverse).",
    "Amounts are in satoshis. Scripts, scriptSigs and witness items are hexadecimal bytes.",
    "The classical signatures, keys, recovery scripts and records in the transactions are filler of the right shape: the",
    "vectors test the message, not the validity of the transactions, and no classical signature in them verifies.",
    "The SLH-DSA key is made by slh_keygen_internal from the three 16-byte seeds given (themselves SHA-256 of a public",
    "label); the signature is the deterministic variant (opt_rand = PK.seed), pure, with the empty context, over the",
    "32-byte authorization message. These seeds are public test values and protect nothing.",
]


def write(path):
    ids, vectors = build()
    old = {}
    try:
        with open(path, encoding="utf8") as f:
            old = {v["name"]: v for v in json.load(f)["vectors"]}
    except (OSError, ValueError, KeyError):
        pass
    for v in vectors:
        v["expected"] = compute(ids, v)
        if "signature" in v:
            before = old.get(v["name"], {})
            if before.get("expected", {}).get("authorization_message") == v["expected"]["authorization_message"]:
                for k in ("public_key", "signature"):
                    v["signature"][k] = before.get("signature", {}).get(k, "")
    doc = {"description": DESCRIPTION, "version": 1, "identifiers": ids, "vectors": vectors}
    with open(path, "w", encoding="utf8") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    missing = [v["name"] for v in vectors if "signature" in v and not v["signature"]["signature"]]
    print(f"wrote {len(vectors)} vectors to {path}" + (f"; signatures to be filled in: {', '.join(missing)}" if missing else ""))


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", metavar="FILE")
    g.add_argument("--write", metavar="FILE")
    p.add_argument("--set-signature", nargs=3, action="append", metavar=("NAME", "PUBLIC_KEY_HEX", "SIGNATURE_HEX"), default=[],
                   help="with --write: put a public key and a signature made elsewhere into the named vector")
    args = p.parse_args()
    if args.check:
        return check(args.check)
    write(args.write)
    if args.set_signature:
        with open(args.write, encoding="utf8") as f:
            doc = json.load(f)
        by_name = {v["name"]: v for v in doc["vectors"]}
        for name, pk, sig in args.set_signature:
            by_name[name]["signature"].update(public_key=pk, signature=sig)
        with open(args.write, "w", encoding="utf8") as f:
            json.dump(doc, f, indent=1)
            f.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
