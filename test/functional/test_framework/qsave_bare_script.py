#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A small interpreter for bare scripts of the StarkWare "QSB" kind, for tests.

It runs the opcodes those locks use, computes the legacy signature hash with
FindAndDelete as the node does, and recovers the public key under which a
signature fixed in a script signs a given transaction. A QSB lock holds no
owner key: every key in its scriptSig is recovered from a signature in the
script and the digest of the spending transaction, so a test that spends such
a lock in a new transaction has to recover those keys again.

Test code only, and a second implementation: the node accepts what a test
builds with it only if the node's interpreter agrees.
"""
import hashlib

from .crypto.ripemd160 import ripemd160
from .crypto.secp256k1 import GE, G
from .script import CScript, FindAndDelete, LegacySignatureHash

N = GE.ORDER
OP_IF, OP_ENDIF, OP_DROP, OP_2DROP, OP_DUP, OP_OVER, OP_ROLL, OP_ROT, OP_SWAP = 0x63, 0x68, 0x75, 0x6d, 0x76, 0x78, 0x7a, 0x7b, 0x7c
OP_EQUALVERIFY, OP_ADD, OP_MIN, OP_SHA256, OP_HASH160 = 0x88, 0x93, 0xa3, 0xa8, 0xa9
OP_CHECKSIGVERIFY, OP_CHECKMULTISIG = 0xad, 0xae


def parse(script):
    """[(opcode, pushed data or None, position)]"""
    i = 0
    out = []
    while i < len(script):
        pos = i
        op = script[i]
        i += 1
        if op <= 75:
            n = op
        elif op == 76:
            n = script[i]
            i += 1
        elif op == 77:
            n = int.from_bytes(script[i:i + 2], "little")
            i += 2
        elif op == 78:
            n = int.from_bytes(script[i:i + 4], "little")
            i += 4
        else:
            out.append((op, None, pos))
            continue
        out.append((op, bytes(script[i:i + n]), pos))
        i += n
    assert i == len(script)
    return out


def push(data):
    """A minimal data push (not the small-number opcodes)."""
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 255:
        return bytes([76, len(data)]) + data
    return bytes([77]) + len(data).to_bytes(2, "little") + data


def with_pushes_replaced(script_sig, replaced):
    """`script_sig` with the data of push number k replaced by replaced[k]."""
    out = b""
    for k, (op, data, _pos) in enumerate(parse(script_sig)):
        if data is None:
            assert k not in replaced
            out += bytes([op])
        else:
            out += push(replaced.get(k, data))
    return out


def num(b):
    if not b:
        return 0
    v = int.from_bytes(b, "little")
    if b[-1] & 0x80:
        v &= ~(0x80 << (8 * (len(b) - 1)))
        v = -v
    return v


def enc(n):
    if n == 0:
        return b""
    neg = n < 0
    a = abs(n)
    r = bytearray()
    while a:
        r.append(a & 0xff)
        a >>= 8
    if r[-1] & 0x80:
        r.append(0x80 if neg else 0)
    elif neg:
        r[-1] |= 0x80
    return bytes(r)


def der_rs(sig):
    """(r, s) of a DER signature that is followed by its hash-type byte."""
    assert sig[0] == 0x30 and sig[1] == len(sig) - 3 and sig[2] == 2
    lr = sig[3]
    r = int.from_bytes(sig[4:4 + lr], "big")
    assert sig[4 + lr] == 2
    ls = sig[5 + lr]
    assert 6 + lr + ls == len(sig) - 1
    return r, int.from_bytes(sig[6 + lr:6 + lr + ls], "big")


def recover(sig, z):
    """The two public keys under which (r, s) signs z: r^-1 (s R - z G)."""
    r, s = der_rs(sig)
    rinv = pow(r, -1, N)
    first = GE.lift_x(r)
    return [GE.mul((s * rinv % N, R), ((-z * rinv) % N, G)).to_bytes_compressed() for R in (first, -first)]


def verify(sig, z, pubkey):
    r, s = der_rs(sig)
    Q = GE.from_bytes(pubkey)
    if Q is None or Q.infinity or not (0 < r < N and 0 < s < N):
        return False
    w = pow(s, -1, N)
    P = GE.mul((z * w % N, G), (r * w % N, Q))
    return (not P.infinity) and int(P.x) % N == r


class _Item:
    __slots__ = ("v", "origin")

    def __init__(self, v, origin=None):
        self.v = v
        self.origin = origin


class BareScriptRun:
    """Runs `script` (a bare scriptPubKey) for input `index` of `tx` over the
    pushes of a scriptSig.

    solve=True: a public key that came from the scriptSig and is checked
    against a signature with SIGHASH_ALL is replaced by the key recovered for
    this transaction. `solved` then maps the number of the scriptSig push to
    the new key. `checks` lists every signature check and its result."""

    def __init__(self, tx, index, script, solve=False):
        self.tx, self.index, self.script, self.solve = tx, index, bytes(script), solve
        self.solved = {}
        self.checks = []

    def _sighash(self, sig, drop):
        code = CScript(self.script)
        for x in drop:
            code = FindAndDelete(code, CScript([x]))
        h, _err = LegacySignatureHash(code, self.tx, self.index, sig[-1])
        return int.from_bytes(h, "big")

    def _check(self, sig_item, key_item, drop):
        sig = sig_item.v
        if not sig:
            return False
        z = self._sighash(sig, drop)
        if self.solve and sig[-1] == 1 and key_item.origin is not None:
            key_item.v = recover(sig, z)[0]
            self.solved[key_item.origin] = key_item.v
        return verify(sig, z, key_item.v)

    def run(self, script_sig):
        """The final stack. Raises AssertionError where the node's interpreter
        would fail the script."""
        st = []
        for k, (op, data, _pos) in enumerate(parse(script_sig)):
            assert data is not None or 0x51 <= op <= 0x60, "the scriptSig is pushes only"
            st.append(_Item(data if data is not None else enc(op - 0x50), k))
        skipping = 0
        for op, data, pos in parse(self.script):
            if skipping:
                if data is None and op == OP_IF:
                    skipping += 1
                elif data is None and op == OP_ENDIF:
                    skipping -= 1
                continue
            if data is not None:
                st.append(_Item(data))
            elif 0x51 <= op <= 0x60:
                st.append(_Item(enc(op - 0x50)))
            elif op == OP_IF:
                if not num(st.pop().v):
                    skipping = 1
            elif op == OP_ENDIF:
                pass
            elif op == OP_DROP:
                st.pop()
            elif op == OP_2DROP:
                st.pop()
                st.pop()
            elif op == OP_DUP:
                st.append(st[-1])
            elif op == OP_OVER:
                st.append(st[-2])
            elif op == OP_ROLL:
                n = num(st.pop().v)
                st.append(st.pop(-1 - n))
            elif op == OP_ROT:
                st.append(st.pop(-3))
            elif op == OP_SWAP:
                st[-1], st[-2] = st[-2], st[-1]
            elif op == OP_EQUALVERIFY:
                a = st.pop()
                b = st.pop()
                assert a.v == b.v, f"OP_EQUALVERIFY fails at byte {pos}"
            elif op == OP_ADD:
                b = num(st.pop().v)
                a = num(st.pop().v)
                st.append(_Item(enc(a + b)))
            elif op == OP_MIN:
                b = num(st.pop().v)
                a = num(st.pop().v)
                st.append(_Item(enc(min(a, b))))
            elif op == OP_SHA256:
                st.append(_Item(hashlib.sha256(st.pop().v).digest()))
            elif op == OP_HASH160:
                st.append(_Item(ripemd160(hashlib.sha256(st.pop().v).digest())))
            elif op == OP_CHECKSIGVERIFY:
                key = st.pop()
                sig = st.pop()
                ok = self._check(sig, key, [sig.v])
                self.checks.append(("OP_CHECKSIGVERIFY", pos, ok))
                assert ok, f"OP_CHECKSIGVERIFY fails at byte {pos}"
            elif op == OP_CHECKMULTISIG:
                n = num(st.pop().v)
                keys = [st.pop() for _ in range(n)][::-1]
                m = num(st.pop().v)
                sigs = [st.pop() for _ in range(m)][::-1]
                st.pop()
                assert m == n, "this interpreter handles n-of-n only"
                drop = [s.v for s in sigs]
                ok = all([self._check(s, k, drop) for s, k in zip(sigs, keys)])
                self.checks.append(("OP_CHECKMULTISIG", pos, ok))
                st.append(_Item(b"\x01" if ok else b""))
            else:
                raise AssertionError(f"opcode {hex(op)} at byte {pos} is not handled")
        assert not skipping
        return [i.v for i in st]


def solve_script_sig(tx, index, script, script_sig):
    """`script_sig` with every key that a SIGHASH_ALL signature fixed in
    `script` checks replaced by the key recovered for `tx`. The legacy digest
    leaves every scriptSig out, so the result does not depend on itself."""
    run = BareScriptRun(tx, index, script, solve=True)
    final = run.run(script_sig)
    assert final and num(final[-1]) != 0, "the script does not end with a true value"
    assert all(ok for _name, _pos, ok in run.checks)
    return with_pushes_replaced(script_sig, run.solved), run
