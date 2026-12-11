#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Turn the published BIP322 test vectors into a C++ header for the unit tests.

Input: the two files published with the BIP,
  bip-0322/basic-test-vectors.json and bip-0322/generated-test-vectors.json
(https://github.com/bitcoin/bips, directory bip-0322). They are not copied into
this tree; this script records their SHA-256 in the header it writes.

The header holds, for the four single-key families the registered route knows
(P2PKH, P2SH-P2WPKH, P2WPKH, P2TR key path): the scriptPubKey, the message and
the to_sign transaction. A "simple" signature (a witness stack) is placed in the
to_sign transaction the BIP defines for it, with every field at its default. A
"full" signature is the to_sign transaction as published. Vectors of every other
type are kept as transactions that the registered route must refuse.

Usage: make_bip322_vectors.py basic-test-vectors.json generated-test-vectors.json > src/test/qsave_bip322_vectors.h
"""
import base64
import hashlib
import json
import struct
import sys

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
FAMILY = {"p2pkh": 0, "p2sh-p2wpkh": 1, "p2wpkh": 2, "p2tr": 3}


def sha256(b):
    return hashlib.sha256(b).digest()


def b58check(addr):
    n = 0
    for c in addr:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes(25, "big")
    assert sha256(sha256(raw[:21]))[:4] == raw[21:], addr
    return raw[0], raw[1:21]


def bech32_polymod(values):
    gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def segwit(addr):
    hrp, data = addr[:2], [B32.index(c) for c in addr[3:]]
    assert addr[2] == "1" and hrp == "bc"
    pm = bech32_polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data)
    ver = data[0]
    assert pm == (1 if ver == 0 else 0x2bc830a3), addr
    acc = bits = 0
    out = bytearray()
    for v in data[1:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xff)
    assert bits < 5 and (acc & ((1 << bits) - 1)) == 0
    return ver, bytes(out)


def script_for(addr):
    if addr.startswith("bc1"):
        ver, prog = segwit(addr)
        return bytes([0x50 + ver if ver else 0, len(prog)]) + prog
    ver, h = b58check(addr)
    if ver == 0:
        return b"\x76\xa9\x14" + h + b"\x88\xac"
    assert ver == 5
    return b"\xa9\x14" + h + b"\x87"


def message_hash(msg):
    t = sha256(b"BIP0322-signed-message")
    return sha256(t + t + msg)


def to_spend_txid(spk, msg):
    tx = struct.pack("<I", 0) + b"\x01" + bytes(32) + struct.pack("<I", 0xffffffff)
    tx += b"\x22\x00\x20" + message_hash(msg) + struct.pack("<I", 0)
    tx += b"\x01" + struct.pack("<q", 0) + bytes([len(spk)]) + spk + struct.pack("<I", 0)
    return sha256(sha256(tx))


def to_sign_from_witness(spk, msg, witness):
    tx = struct.pack("<I", 0)
    if witness != b"\x00":
        tx += b"\x00\x01"
    tx += b"\x01" + to_spend_txid(spk, msg) + struct.pack("<I", 0) + b"\x00" + struct.pack("<I", 0)
    tx += b"\x01" + struct.pack("<q", 0) + b"\x01\x6a"
    if witness != b"\x00":
        tx += witness
    return tx + struct.pack("<I", 0)


def to_sign_unsigned_txid(spk, msg):
    return sha256(sha256(to_sign_from_witness(spk, msg, b"\x00")))


def decode(sig):
    """(variant, bytes) for a prefixed or bare signature."""
    for p in ("smp", "ful", "pof"):
        if sig.startswith(p):
            return p, base64.b64decode(sig[3:], validate=True)
    return "smp", base64.b64decode(sig, validate=True)


def main():
    basic_bytes = open(sys.argv[1], "rb").read()
    gen_bytes = open(sys.argv[2], "rb").read()
    basic, gen = json.loads(basic_bytes), json.loads(gen_bytes)
    rows = []  # (name, family, spk, msg, to_sign, default_fields, valid)
    refuse = []  # (name, spk, msg, to_sign)

    def add(name, typ, addr, msg, sig, valid):
        spk, m = script_for(addr), msg.encode()
        try:
            variant, raw = decode(sig)
        except Exception:
            return
        if variant == "pof":
            return
        tx = to_sign_from_witness(spk, m, raw) if variant == "smp" else raw
        if typ in FAMILY:
            rows.append((name, FAMILY[typ], spk, m, tx, variant == "smp", valid))
        else:
            refuse.append((name, spk, m, tx))

    for src, doc in (("basic", basic), ("generated", gen)):
        for kind in ("simple", "full"):
            for i, v in enumerate(doc.get(kind, [])):
                for j, s in enumerate(v["bip322_signatures"]):
                    add(f"{src}/{kind}/{i}/{j} {v['type']}", v["type"], v["address"], v["message"], s, True)
        for i, v in enumerate(doc.get("error", [])):
            if v["error_substr"] != "invalid signature":
                continue
            d = v["description"]
            typ = next((t for t in ("p2sh-p2wpkh", "p2pkh", "p2wpkh", "p2tr") if f" {t} " in d + " " and "time-lock" not in d and "multisig" not in d and "p2wsh" not in d), None)
            if typ is None and "empty witness stack" in d:
                typ = "p2wpkh"
            add(f"{src}/error/{i} {d}", typ, v["address"], v["message"], v["signature"], False)

    print("// Generated by contrib/qsave/registered/make_bip322_vectors.py from the test vectors")
    print("// published with BIP322 (https://github.com/bitcoin/bips, directory bip-0322). Do not edit.")
    print(f"//   basic-test-vectors.json     SHA-256 {hashlib.sha256(basic_bytes).hexdigest()}")
    print(f"//   generated-test-vectors.json SHA-256 {hashlib.sha256(gen_bytes).hexdigest()}")
    print("\n#ifndef BITCOIN_TEST_QSAVE_BIP322_VECTORS_H\n#define BITCOIN_TEST_QSAVE_BIP322_VECTORS_H\n")
    print("namespace qsave_bip322_vectors {\n")
    print("struct TxHashVector { const char* spk; const char* message; const char* message_hash; const char* to_spend_txid; const char* to_sign_txid; };")
    print("inline constexpr TxHashVector TX_HASHES[] = {")
    for v in basic["tx_hashes"]:
        spk, m = script_for(v["address"]), v["message"].encode()
        # The published hashes are checked here too, so that this script's own
        # to_spend construction (used for the simple vectors) is known to be right.
        assert message_hash(m).hex() == v["message_hash"]
        assert to_spend_txid(spk, m)[::-1].hex() == v["to_spend_tx_hash"]
        assert to_sign_unsigned_txid(spk, m)[::-1].hex() == v["to_sign_tx_hash"]
        print(f'    {{"{spk.hex()}", "{m.hex()}", "{v["message_hash"]}", "{v["to_spend_tx_hash"]}", "{v["to_sign_tx_hash"]}"}},')
    print("};\n")
    print("//! family: 0 P2PKH, 1 P2SH-P2WPKH, 2 P2WPKH, 3 P2TR key path. default_fields: the to_sign")
    print("//! transaction has version 0, lock time 0 and sequence 0 (a simple signature); otherwise it")
    print("//! is a published full signature, which sets version 2 and a lock time and sequence.")
    print("struct ProofVector { const char* name; int family; const char* spk; const char* message; const char* to_sign; bool default_fields; bool valid; };")
    print("inline constexpr ProofVector VECTORS[] = {")
    for name, fam, spk, m, tx, dflt, valid in rows:
        print(f'    {{"{name}", {fam}, "{spk.hex()}", "{m.hex()}", "{tx.hex()}", {str(dflt).lower()}, {str(valid).lower()}}},')
    print("};\n")
    print("//! Published signatures for script types the registered route does not take")
    print("//! (multisignature, time lock, P2WSH, P2SH scripts): refused under every family.")
    print("struct RefusedVector { const char* name; const char* spk; const char* message; const char* to_sign; };")
    print("inline constexpr RefusedVector REFUSED[] = {")
    for name, spk, m, tx in refuse:
        print(f'    {{"{name}", "{spk.hex()}", "{m.hex()}", "{tx.hex()}"}},')
    print("};\n")
    print("} // namespace qsave_bip322_vectors\n\n#endif // BITCOIN_TEST_QSAVE_BIP322_VECTORS_H")


if __name__ == "__main__":
    main()
