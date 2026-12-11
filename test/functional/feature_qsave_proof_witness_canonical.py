#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: the witness of a proof transaction has one encoding.

Under the paired carrier the bundle travels in the witness of the proof
transaction, and on the registered (SLH-DSA) route the signature covers the
per-input message only. Every hash that commits to the bundle bytes is public,
so a third party who sees a valid pair can re-encode the bundle and recompute
them. Whatever the rules do not read must therefore not be there.

The test first checks that its re-encoder reproduces an honest witness byte
for byte. Then, each through a block and through the mempool, a proof
transaction re-encoded by a third party is refused:

  - script_matching present on a P2WPKH claim, with 50,000 bytes in it and
    with every field empty: qsave-bundle-noncanonical;
  - two inputs, the two proof payloads in the other order:
    qsave-bundle-noncanonical;
  - a byte after the binding data, and a byte after the proof payloads:
    malformed-qsave-bundle;
  - a byte after a chunk in its witness item, and one more witness item:
    qsave-pair-witness-noncanonical or malformed-qsave-carrier.

After each refusal the owner's own pair is accepted, in the mempool and in a
block.
"""
import copy
import hashlib
import struct

from test_framework.messages import CTxInWitness
from test_framework.qsave_factor import block_accepted, block_rejected, mempool_rejected, proof_tx_for
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet

CUTOFF = 111
RECORD_HEIGHT = 110
MANDATORY_HEIGHT = 120
FUND = 100_000_000
JUNK = 50_000
NONCANONICAL = "qsave-bundle-noncanonical"
MALFORMED = "malformed-qsave-bundle"
WITNESS_NONCANONICAL = "qsave-pair-witness-noncanonical"
NOT_A_CHUNK = "malformed-qsave-carrier"


def th(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def cs(n):
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xffffffff:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


class R:
    def __init__(self, b):
        self.b, self.p = b, 0

    def take(self, n):
        assert self.p + n <= len(self.b)
        out = self.b[self.p:self.p + n]
        self.p += n
        return out

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack("<H", self.take(2))[0]
    def u32(self): return struct.unpack("<I", self.take(4))[0]

    def cs(self):
        f = self.u8()
        if f < 253:
            return f
        if f == 253:
            return self.u16()
        if f == 254:
            return self.u32()
        return struct.unpack("<Q", self.take(8))[0]

    def vec(self): return self.take(self.cs())
    def done(self): return self.p == len(self.b)


def parse_chunk(item):
    r = R(item)
    c = dict(magic=r.vec(), version=r.u16(), lbid=r.take(32), index=r.u16(), count=r.u16(), role=r.u8(),
             bhh=r.take(32), thh=r.take(32), plen=r.u32(), payload=r.vec())
    assert r.done() and c["plen"] == len(c["payload"])
    return c


def ser_chunk(c):
    return (cs(len(c["magic"])) + c["magic"] + struct.pack("<H", c["version"]) + c["lbid"] +
            struct.pack("<HHB", c["index"], c["count"], c["role"]) + c["bhh"] + c["thh"] +
            struct.pack("<I", len(c["payload"])) + cs(len(c["payload"])) + c["payload"])


def parse_claim(r):
    c = dict(head=r.take(4 + 36 + 1 + 1 + 32 + 32 + 4 + 4 + 32))  # input_index .. claim_metadata_hash
    present = r.u8()
    assert present == 0, "the honest claim of a key-hash input carries no script_matching"
    c["sm"] = b"\x00"
    return c


def ser_claim(c): return c["head"] + c["sm"]


def parse_desc(r):
    return dict(ppi=r.u32(), agg=r.u8(), first=r.u32(), count=r.u32(), cr=r.take(32), mr=r.take(32),
                ppih=r.take(32), verifier=r.take(32), shape=r.take(32))


def ser_desc(d):
    return (struct.pack("<IBII", d["ppi"], d["agg"], d["first"], d["count"]) + d["cr"] + d["mr"] + d["ppih"] +
            d["verifier"] + d["shape"])


def parse_bundle(stack):
    chunks = [parse_chunk(x) for x in stack]
    binding = b"".join(c["payload"] for c in chunks if c["role"] == 1)
    proofs_region = b"".join(c["payload"] for c in chunks if c["role"] == 2)
    r = R(binding)
    b = dict(version=r.u16(), psid=r.u16(), activation=r.take(32), agg=r.u8())
    b["bh_claims_root"], b["bh_desc_root"], b["bh_meta"], b["bh_flags"] = r.take(32), r.take(32), r.take(32), r.u32()
    b["claims"] = [parse_claim(r) for _ in range(r.cs())]
    b["descs"] = [parse_desc(r) for _ in range(r.cs())]
    b["metadata"] = r.vec()
    assert r.done()
    r = R(proofs_region)
    b["proofs"] = [r.vec() for _ in range(r.cs())]
    assert r.done()
    return chunks, b


def ser_vec(items, ser): return cs(len(items)) + b"".join(ser(x) for x in items)


def rebuild(chunks, b, network_id, *, extra_binding=b"", extra_proofs=b""):
    """Recompute every public hash for bundle `b` and return the witness stack
    (one binding item, one proof item), exactly as carrier.cpp ValidateCarrierLayout
    and verify.cpp VerifyQSAVEProofs recompute them."""
    apr = th("QSAVE/v1/authorization-proofs-root", b"\x00")
    for d in b["descs"]:
        sub = b["claims"][d["first"]:d["first"] + d["count"]]
        enc = ser_vec(sub, ser_claim)
        d["cr"] = th("QSAVE/v1/claims-root", enc)
        dar = th("QSAVE/v1/direct-authorization-public-inputs-root", enc)
        d["ppih"] = th("QSAVE/v1/proof-public-inputs",
                       network_id + b["activation"] + struct.pack("<H", b["psid"]) + d["verifier"] + d["shape"] +
                       struct.pack("<BII", d["agg"], d["first"], d["count"]) + d["cr"] + d["mr"] + apr + dar)
    claims_root = th("QSAVE/v1/binding-claims-root", ser_vec(b["claims"], ser_claim))
    desc_root = th("QSAVE/v1/proof-descriptor-root", ser_vec(b["descs"], ser_desc))
    header = claims_root + desc_root + b["bh_meta"] + struct.pack("<I", b["bh_flags"])
    bhh = th("QSAVE/v1/binding-header", header)
    binding = (struct.pack("<HH", b["version"], b["psid"]) + b["activation"] + bytes([b["agg"]]) + header +
               ser_vec(b["claims"], ser_claim) + ser_vec(b["descs"], ser_desc) + cs(len(b["metadata"])) + b["metadata"])
    binding += extra_binding
    proofs_region = ser_vec(b["proofs"], lambda p: cs(len(p)) + p) + extra_proofs
    eplh = th("QSAVE/v1/expected-proof-payload-lengths",
              cs(len(b["descs"])) + b"".join(struct.pack("<Q", len(b["proofs"][d["ppi"]])) for d in b["descs"]))
    payloads = [(1, binding), (2, proofs_region)]
    layout = th("QSAVE/v1/carrier-chunk-layout",
                cs(2) + b"".join(struct.pack("<IHHBI", i, i, 2, role, len(p)) for i, (role, p) in enumerate(payloads)))
    thh = th("QSAVE/v1/transport-header",
             bhh + struct.pack("<H", len(b["descs"])) + eplh + struct.pack("<H", 2) + layout)
    lbid = th("QSAVE/v1/logical-bundle", struct.pack("<HH", b["version"], b["psid"]) + b["activation"] + bhh + thh)
    out = []
    for i, (role, p) in enumerate(payloads):
        out.append(ser_chunk(dict(magic=chunks[0]["magic"], version=chunks[0]["version"], lbid=lbid, index=i, count=2,
                                  role=role, bhh=bhh, thh=thh, payload=p)))
    return out


class QSAVEProofWitnessCanonicalTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [["-qsavecarrierkind=pair", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]]

    def setup_nodes(self):
        self.extra_args = [a + RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF) for a in self.extra_args]
        super().setup_nodes()

    def refused(self, spend, proof, reason, *, on_proof=False):
        """Refused in a block and by the mempool; nothing is left in the mempool.
        A failure of the bundle is reported on the spend. A witness that does
        not read as chunks is reported on the proof transaction (on_proof)."""
        node = self.nodes[0]
        block_rejected(node, [spend, proof], reason)
        if on_proof:
            entries = node.testmempoolaccept([spend.serialize().hex(), proof.serialize().hex()])
            assert not any(e.get("allowed", False) for e in entries)
            assert_equal(entries[1]["wtxid"], proof.wtxid_hex)
            assert_equal(entries[1]["reject-reason"], reason)
        else:
            mempool_rejected(node, [spend, proof], reason)
        res = node.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)
        assert res["package_msg"] != "success"
        assert_equal(node.getrawmempool(), [])

    def owner_accepted(self, spend, proof, coin):
        """The owner's own pair: into the mempool, then mined."""
        node = self.nodes[0]
        res = node.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)
        assert_equal(res["package_msg"], "success")
        assert_equal(node.getmempoolentry(proof.txid_hex)["wtxid"], proof.wtxid_hex)
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.gettxout(coin[0], coin[1]), None)

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        rs = RegisteredSpender(self, node, fund=FUND)
        reg = rs.registration(0)
        self.generate(wallet, 105, sync_fun=self.no_op)
        coins = rs.fund(wallet, reg, 5)
        self.generate(wallet, RECORD_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        rs.mine_records(wallet, [reg])
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["mandatory_active"], True)
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        network_id = bytes.fromhex(info["network_id"])[::-1]  # GetHex() is byte-reversed

        self.log.info("Self-check: the re-encoder reproduces the honest witness byte for byte")
        spend, proof = rs.spend(reg, [coins[0]])
        stack = list(proof.wit.vtxinwit[0].scriptWitness.stack)
        assert_equal(len(stack), 2)
        chunks, bundle = parse_bundle(stack)
        if rebuild(chunks, bundle, network_id) != stack:
            network_id = network_id[::-1]
        assert_equal(rebuild(chunks, bundle, network_id), stack)

        def reencoded(change=None, **extra):
            b = copy.deepcopy(bundle)
            if change:
                change(b)
            out = proof_tx_for(node, spend, rebuild(chunks, b, network_id, **extra))
            assert_equal(out.txid_hex, proof.txid_hex)
            assert out.wtxid_hex != proof.wtxid_hex
            return out

        self.log.info("script_matching set on a P2WPKH claim by a third party")
        junk_sm = b"\x01" + bytes(32) + bytes(32) + cs(0) + cs(0) + cs(JUNK) + bytes([0x6a]) * JUNK + b"\xc0"
        empty_sm = b"\x01" + bytes(32) + bytes(32) + cs(0) + cs(0) + cs(0) + b"\x00"

        def set_sm(sm):
            def change(b):
                b["claims"][0]["sm"] = sm
            return change
        fat = reencoded(set_sm(junk_sm))
        assert_greater_than(fat.get_weight(), proof.get_weight() + JUNK - 1)
        self.log.info(f"    honest proof transaction weight {proof.get_weight()}, re-encoded {fat.get_weight()}")
        self.refused(spend, fat, NONCANONICAL)
        self.refused(spend, reencoded(set_sm(empty_sm)), NONCANONICAL)

        self.log.info("A byte after the binding data, and after the proof payloads")
        self.refused(spend, reencoded(extra_binding=b"\x00"), MALFORMED)
        self.refused(spend, reencoded(extra_proofs=b"\x00"), MALFORMED)

        self.log.info("A byte after a chunk in its witness item; one more witness item")
        for index in (0, 1):
            longer = copy.deepcopy(proof)
            longer.wit.vtxinwit[0].scriptWitness.stack[index] += b"\x00"
            self.refused(spend, longer, WITNESS_NONCANONICAL, on_proof=True)
        for extra_item, reason in ((b"", NOT_A_CHUNK), (b"\x00", NOT_A_CHUNK), (stack[1], WITNESS_NONCANONICAL)):
            more = copy.deepcopy(proof)
            more.wit.vtxinwit[0].scriptWitness.stack.append(extra_item)
            self.refused(spend, more, reason, on_proof=True)
        second_input = copy.deepcopy(proof)
        second_input.wit.vtxinwit.append(CTxInWitness())
        assert_equal(second_input.serialize(), proof.serialize())  # a witness for an input that is not there does not serialize

        self.log.info("The owner's own pair is accepted after all of these")
        self.owner_accepted(spend, proof, coins[0])

        self.log.info("Two inputs: the two proof payloads in the other order")
        spend2, proof2 = rs.spend(reg, [coins[1], coins[2]])
        stack2 = list(proof2.wit.vtxinwit[0].scriptWitness.stack)
        chunks2, bundle2 = parse_bundle(stack2)
        assert_equal(len(bundle2["proofs"]), 2)
        assert_equal([d["ppi"] for d in bundle2["descs"]], [0, 1])
        assert_equal(rebuild(chunks2, bundle2, network_id), stack2)
        swapped_bundle = copy.deepcopy(bundle2)
        swapped_bundle["proofs"].reverse()
        for d in swapped_bundle["descs"]:
            d["ppi"] = 1 - d["ppi"]
        swapped = proof_tx_for(node, spend2, rebuild(chunks2, swapped_bundle, network_id))
        assert_equal(swapped.txid_hex, proof2.txid_hex)
        assert swapped.wtxid_hex != proof2.wtxid_hex
        self.refused(spend2, swapped, NONCANONICAL)
        block_accepted(node, [spend2, proof2])
        assert_equal(node.gettxout(coins[1][0], coins[1][1]), None)


if __name__ == '__main__':
    QSAVEProofWitnessCanonicalTest(__file__).main()
