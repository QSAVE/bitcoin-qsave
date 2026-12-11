#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE paired proof transaction, block level.

The valid spends are registered coins spent on the SLH-DSA registered route
(test_framework/qsave_registered_spender.py). node0 runs the regtest default
profile with a registry: the paired proof transaction is its carrier.

A spend that carries a factor bundle has one extra output: value zero, last,
paying the reserved carrier witness program. A proof transaction in the same
block spends that output; its witness is the bundle. Every block here goes
through submitblock, and every rejection is checked by its reason.

node0: the proof transaction must be immediately after its spend (default).
node1: -qsaveprofile=regtest-recovery-v01 -qsavecarrierkind=pair
  -qsavepairplacement=later, anywhere later in the same block. Placement
  "later" is a switch of that test profile only: the regtest default refuses
  it at startup (feature_qsave_shipping_profile.py).
The two nodes have different profiles and are not connected.

Advance registration ends at height 111; the registration records are mined at height 110.

Before the optional height:
  - an output paying the carrier script is an ordinary output.
Optional window:
  - the coin made above can still be spent;
  - a registered P2PKH coin whose spend has the S value of its signature
    replaced by the group order minus S: the changed transaction has another
    txid, the proof transaction does not spend it, and the block is invalid.
    The bundle binds the spend's txid, so a proof
    transaction re-made for the changed txid from the same witness is invalid
    too. The original pair is then accepted;
  - the same with two registered inputs in one spend, a P2WPKH coin and a
    P2PKH coin, each with its own factor, and the S value changed on the
    P2PKH input only: the same three refusals, and the original pair is
    accepted;
  - a lone spend is refused by the mempool and in a block; with its proof
    transaction it is accepted.
Mandatory window:
  - spend without its proof transaction; proof transaction without its spend;
    wrong order; two carrier outputs; a carrier output that is not last; a
    carrier output with value; no carrier output; each free field of the
    proof transaction changed; a witness that is not the one encoding; one
    byte of the SLH-DSA signature changed, in the witness as it stands and in
    a bundle built again around the changed factor; the bundle of another
    spend;
  - two pairs in one block are accepted;
  - the block is disconnected and connected again (invalidateblock,
    reconsiderblock), and a longer competing chain replaces it and is then
    itself replaced.
"""

import copy

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    tx_from_hex,
)
from test_framework.qsave_factor import (
    REGISTERED_LANE,
    attach_factors,
    derive_family_key,
    factor_messages,
    proof_tx_for,
    s_complemented,
    sealed,
    sign_first_factor,
    spend_skeleton,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import (
    CScript,
    OP_RETURN,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 111
RECORD_HEIGHT = 110
OPTIONAL_HEIGHT = 125
MANDATORY_HEIGHT = 140
FUND = 100_000_000
FEE = 1_000_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
BAD_FACTOR = "qsave-registered-factor-invalid"
# What the node says of a signature byte changed inside the witness as it stands.
WITNESS_BYTE_CHANGED = "qsave-registered-factor-invalid"


class QSAVEPairBlockTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        common = [
            "-qsavecarrierkind=pair",
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
            f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
            "-acceptnonstdtxn=1",
        ]
        self.extra_args = [common, common + ["-qsaveprofile=regtest-recovery-v01", "-qsavepairplacement=later"]]

    def setup_nodes(self):
        registry = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.extra_args = [args + registry for args in self.extra_args]
        super().setup_nodes()

    def setup_network(self):
        self.setup_nodes()  # not connected: the two profiles differ

    # ---- helpers -------------------------------------------------------

    def block(self, node, txs):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        ntime = node.getblockheader(tip)["mediantime"] + 1
        block = create_block(int(tip, 16), create_coinbase(height), ntime=ntime, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def submit(self, node, txs):
        """Submit a block of `txs`; return (submitblock result, block)."""
        block = self.block(node, txs)
        return node.submitblock(block.serialize().hex()), block

    def rejected(self, node, txs, reason):
        tip = node.getbestblockhash()
        res, _ = self.submit(node, txs)
        assert_equal(res, reason)
        assert_equal(node.getbestblockhash(), tip)

    def accepted(self, node, txs):
        res, block = self.submit(node, txs)
        assert_equal(res, None)
        assert_equal(node.getbestblockhash(), block.hash_hex)
        return block

    def proof_tx(self, info, spend, stack):
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = 0
        tx.vin = [CTxIn(COutPoint(spend.txid_int, len(spend.vout) - 1), b"", 0xffffffff)]
        tx.vout = [CTxOut(0, bytes.fromhex(info["pair_proof_output_script"]))]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = list(stack)
        return tx

    def resigned(self, rs, reg, tx):
        """`tx` (a changed copy of a spend of `reg`'s coin) with its ordinary
        signature made again, so that the pair rules are what refuses it."""
        return sign_first_factor(tx, reg["kind"], derive_family_key(rs.tool, reg["kind"], reg["index"]), FUND)

    def prepare(self, node, wallet, rs, regs, counts):
        """Fund `counts[i]` coins at each registration, mine the records at
        RECORD_HEIGHT. Returns the coins, one list per registration."""
        coins = [rs.fund(wallet, reg, count) for reg, count in zip(regs, counts)]
        self.generate(wallet, 1, sync_fun=self.no_op)
        self.generate(wallet, RECORD_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        rs.mine_records(wallet, regs)
        assert_equal(node.getblockcount(), RECORD_HEIGHT)
        return coins

    def make_pair(self, node, info, rs, reg, outpoint):
        """A registered spend; returns (spend, proof transaction, witness stack)."""
        spend, proof = rs.spend(reg, [outpoint])
        assert_equal(spend.vout[-1].scriptPubKey.hex(), info["pair_carrier_script"])
        assert_equal(spend.vout[-1].nValue, 0)
        stack = list(proof.wit.vtxinwit[0].scriptWitness.stack)
        rebuilt = self.proof_tx(info, spend, stack)
        assert_equal(proof.serialize().hex(), rebuilt.serialize().hex())
        return spend, proof, stack

    def make_mixed_pair(self, node, info, rs, parts):
        """One spend of several registered coins of different addresses and
        families, each input with its own factor. `parts` is [(registration,
        outpoint)]. Returns (spend, proof transaction, witness stack)."""
        regs = [reg for reg, _ in parts]
        keys = [derive_family_key(rs.tool, reg["kind"], reg["index"]) for reg in regs]
        prevouts = [rs.prevouts(reg)[0] for reg in regs]
        commits = [reg["commitment_root"] for reg in regs]

        def sign(tx):
            # Each input by its own key. A P2WPKH signature does not cover a
            # scriptSig and a P2PKH signature blanks the others, so the order
            # does not matter; both are deterministic (RFC 6979).
            signed = [sign_first_factor(tx_from_hex(tx.serialize().hex()), reg["kind"], key, FUND)
                      for reg, key in zip(regs, keys)]
            tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
            for i, one in enumerate(signed):
                tx.vin[i].scriptSig = one.vin[i].scriptSig
                tx.wit.vtxinwit[i] = one.wit.vtxinwit[i]
            return tx

        skel = CTransaction()
        skel.version = 2
        skel.vin = [CTxIn(COutPoint(int(txid, 16), vout), b"", 0xfffffffd) for _, (txid, vout) in parts]
        skel.vout = [CTxOut(FUND * len(parts) - rs.fee, rs.recipient)]
        res = node.createqsavefactorspend(skel.serialize().hex(), prevouts, REGISTERED_LANE, commits)
        skel = sign(tx_from_hex(res["hex"]) if "hex" in res else skel)
        msgs = factor_messages(node, skel, prevouts, REGISTERED_LANE, commits)
        factors = [rs.factor(reg, rs.slh_sign(reg, m)) for reg, m in zip(regs, msgs["messages"])]
        spend, stack = attach_factors(node, skel, prevouts, REGISTERED_LANE, commits, factors)
        sign(spend)
        assert_equal(spend.txid_hex, skel.txid_hex)
        assert_equal(spend.vout[-1].scriptPubKey.hex(), info["pair_carrier_script"])
        return spend, self.proof_tx(info, spend, stack), list(stack)

    def pair_with_changed_factor(self, node, rs, reg, outpoint, change):
        """The steps of RegisteredSpender.spend, with `change` applied to the
        factor bytes before the bundle is built around them."""
        kind = reg["kind"]
        key = derive_family_key(rs.tool, kind, reg["index"])
        prevouts = rs.prevouts(reg)
        commits = [reg["commitment_root"]]
        skel = spend_skeleton(kind, key, [outpoint], FUND, rs.fee, rs.recipient)
        skel = sealed(node, skel, prevouts, REGISTERED_LANE, commits, kind, key, FUND)
        msgs = factor_messages(node, skel, prevouts, REGISTERED_LANE, commits)
        factors = [change(rs.factor(reg, rs.slh_sign(reg, m))) for m in msgs["messages"]]
        tx, stack = attach_factors(node, skel, prevouts, REGISTERED_LANE, commits, factors)
        sign_first_factor(tx, kind, key, FUND)
        return tx, proof_tx_for(node, tx, stack)

    # ---- the test ------------------------------------------------------

    def run_test(self):
        self.run_adjacent(self.nodes[0])
        self.run_later(self.nodes[1])

    def run_adjacent(self, node):
        wallet = MiniWallet(node)
        rs = RegisteredSpender(self, node, fund=FUND, fee=FEE, recipient=RECIPIENT)
        self.generate(wallet, 105, sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal(info["pair_placement"], "adjacent")
        carrier_script = bytes.fromhex(info["pair_carrier_script"])
        # OP_14 and a 32-byte program: an undefined witness version, not 2.
        assert_equal(carrier_script[0], 0x5e)
        assert_equal(carrier_script[1], 32)
        assert_equal(len(carrier_script), 34)
        self.log.info(f"carrier script {carrier_script.hex()}, proof output {info['pair_proof_output_script']}")

        reg = rs.registration(0)
        reg_legacy = rs.registration(10, kind="p2pkh")

        self.log.info("Before the optional height: an output paying the carrier script is ordinary")
        assert node.getblockcount() + 1 < OPTIONAL_HEIGHT
        early = wallet.send_to(from_node=node, scriptPubKey=carrier_script, amount=50_000)
        qsave_outs, legacy = self.prepare(node, wallet, rs, [reg, reg_legacy], [4, 2])
        assert node.gettxout(early["txid"], early["sent_vout"]) is not None

        self.generate(wallet, OPTIONAL_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["optional_spend_active"], True)
        assert_equal(info["mandatory_active"], False)

        self.log.info("Optional window: the coin made before activation can still be spent")
        sweep = CTransaction()
        sweep.version = 2
        sweep.vin = [CTxIn(COutPoint(int(early["txid"], 16), early["sent_vout"]), b"", 0xffffffff)]
        sweep.vout = [CTxOut(40_000, RECIPIENT)]
        self.accepted(node, [sweep])
        assert node.gettxout(early["txid"], early["sent_vout"]) is None

        self.log.info("Optional window: a registered P2PKH spend with its S value changed")
        spend, proof, stack = self.make_pair(node, info, rs, reg_legacy, legacy[0])
        assert_equal(len(spend.vin), 1)
        # Any third party can make this copy: valid by consensus, another txid.
        changed = s_complemented(spend, 0)
        assert spend.txid_hex != changed.txid_hex
        # The changed spend with the original proof transaction, and alone.
        self.rejected(node, [changed, proof], "qsave-pair-proof-tx-missing")
        self.rejected(node, [changed], "qsave-pair-proof-tx-missing")
        # The bundle binds the
        # spend's txid, so the changed spend with a proof transaction re-made
        # for its txid from the same witness is refused.
        reproof = self.proof_tx(info, changed, stack)
        self.rejected(node, [changed, reproof], "malformed-qsave-bundle")
        # The pair as its owner made it is accepted, in the optional window.
        self.accepted(node, [spend, proof])
        assert_equal(node.gettxout(legacy[0][0], legacy[0][1]), None)
        self.log.info("  changed spend rejected with the original proof transaction and re-paired; the original pair accepted")

        self.log.info("Optional window: two registered inputs, P2WPKH and P2PKH, the S value of the P2PKH one changed")
        spend, proof, stack = self.make_mixed_pair(node, info, rs, [(reg, qsave_outs[3]), (reg_legacy, legacy[1])])
        assert_equal(len(spend.vin), 2)
        assert_equal(len(spend.vin[0].scriptSig), 0)  # the P2WPKH input: nothing a third party can change
        changed = s_complemented(spend, 1)            # the P2PKH input only
        assert spend.txid_hex != changed.txid_hex
        assert_equal(changed.vin[0].scriptSig, spend.vin[0].scriptSig)
        assert_equal(changed.wit.vtxinwit[0].scriptWitness.stack, spend.wit.vtxinwit[0].scriptWitness.stack)
        # The same three refusals as with one input.
        self.rejected(node, [changed, proof], "qsave-pair-proof-tx-missing")
        self.rejected(node, [changed], "qsave-pair-proof-tx-missing")
        reproof = self.proof_tx(info, changed, stack)
        self.rejected(node, [changed, reproof], "malformed-qsave-bundle")
        self.accepted(node, [spend, proof])
        assert_equal(node.gettxout(qsave_outs[3][0], qsave_outs[3][1]), None)
        assert_equal(node.gettxout(legacy[1][0], legacy[1][1]), None)
        self.log.info("  the same three refusals; the original pair of two inputs accepted")

        self.log.info("Optional window: a lone spend is refused by the mempool")
        spend_o, proof_o, stack_o = self.make_pair(node, info, rs, reg, qsave_outs[0])
        res = node.testmempoolaccept([spend_o.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-pair-proof-tx-missing")
        self.rejected(node, [spend_o], "qsave-pair-proof-tx-missing")
        self.accepted(node, [spend_o, proof_o])

        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["mandatory_active"], True)

        self.log.info("Mandatory window: negatives")
        spend_a, proof_a, stack_a = self.make_pair(node, info, rs, reg, qsave_outs[1])
        spend_b, proof_b, stack_b = self.make_pair(node, info, rs, reg, qsave_outs[2])
        self.log.info(f"  spend weight {spend_a.get_weight()}, proof transaction weight {proof_a.get_weight()}, "
                      f"witness items {[len(x) for x in stack_a]}")

        # Spend without its proof transaction; that is also "the proof
        # transaction comes in a later block" and "carrier output left unspent".
        self.rejected(node, [spend_a], "qsave-pair-proof-tx-missing")
        # Proof transaction without its spend: its input does not exist.
        self.rejected(node, [proof_a], "bad-txns-inputs-missingorspent")
        # Wrong order.
        self.rejected(node, [proof_a, spend_a], "qsave-pair-proof-tx-order")
        self.rejected(node, [spend_a, spend_b, proof_a, proof_b], "qsave-pair-proof-tx-order")
        self.rejected(node, [spend_a, spend_b, proof_b, proof_a], "qsave-pair-proof-tx-order")

        # Two carrier outputs; a carrier output that is not last; a carrier
        # output with value. Each changed spend has its ordinary signature
        # made again, so the first factor is good and the carrier rule is
        # what rejects these.
        two = copy.deepcopy(spend_a)
        two.vout.append(CTxOut(0, carrier_script))
        self.resigned(rs, reg, two)
        self.rejected(node, [two, self.proof_tx(info, two, stack_a)], "qsave-pair-carrier-not-last")
        moved = copy.deepcopy(spend_a)
        moved.vout.reverse()
        self.resigned(rs, reg, moved)
        self.rejected(node, [moved, proof_a], "qsave-pair-carrier-not-last")
        valued = copy.deepcopy(spend_a)
        valued.vout[-1].nValue = 1
        self.resigned(rs, reg, valued)
        self.rejected(node, [valued, self.proof_tx(info, valued, stack_a)], "qsave-pair-carrier-value-nonzero")
        # No carrier output at all: the spend has no bundle.
        bare = copy.deepcopy(spend_a)
        bare.vout.pop()
        self.resigned(rs, reg, bare)
        self.rejected(node, [bare], "qsave-recovery-record-missing")
        assert_equal(bare.serialize().hex(), rs.unsigned_by_factor(reg, [qsave_outs[1]]).serialize().hex())

        # Each free field of the proof transaction.
        def shaped(change):
            p = copy.deepcopy(proof_a)
            change(p)
            return p

        def set_version(p): p.version = 1
        def set_locktime(p): p.nLockTime = 1
        def set_sequence(p): p.vin[0].nSequence = 0xfffffffe
        def set_scriptsig(p): p.vin[0].scriptSig = CScript([b"\x01"])
        def add_output(p): p.vout.append(CTxOut(0, CScript([OP_RETURN])))
        def set_out_script(p): p.vout[0].scriptPubKey = CScript([OP_RETURN, b"abcd"])
        def drop_output(p): p.vout[0].scriptPubKey = CScript([OP_RETURN])
        for name, change in [("version", set_version), ("lock time", set_locktime), ("sequence", set_sequence),
                             ("scriptSig", set_scriptsig), ("second output", add_output),
                             ("output script", set_out_script), ("short output script", drop_output)]:
            self.log.info(f"  proof transaction field changed: {name}")
            self.rejected(node, [spend_a, shaped(change)], "qsave-pair-proof-tx-shape")
        # A second input (a real, spendable one): still not the fixed shape.
        self.rejected(node, [spend_a, shaped(lambda p: p.vin.append(
            CTxIn(COutPoint(spend_b.txid_int, 0), b"", 0xffffffff)))], "qsave-pair-proof-tx-shape")

        # The witness has one encoding.
        def witnessed(change):
            st = [bytes(x) for x in stack_a]
            st = change(st)
            return self.proof_tx(info, spend_a, st)

        assert_equal(len(stack_a), 2)  # one binding-data chunk, one proof-payload chunk
        self.rejected(node, [spend_a, witnessed(lambda st: [])], "qsave-pair-witness-noncanonical")
        self.rejected(node, [spend_a, witnessed(lambda st: [st[0], st[1] + b"\x00"])],
                      "qsave-pair-witness-noncanonical")
        self.rejected(node, [spend_a, witnessed(lambda st: [st[1], st[0]])], "qsave-pair-witness-noncanonical")
        self.rejected(node, [spend_a, witnessed(lambda st: st + [b""])], "malformed-qsave-carrier")
        self.rejected(node, [spend_a, witnessed(lambda st: [st[0]])], "malformed-qsave-bundle")

        # One byte of the SLH-DSA signature changed (the factor's last field,
        # so the last bytes of the proof payload), in the witness as it stands.
        def flip(st):
            b = bytearray(st[1])
            b[-1] ^= 0xff
            return [st[0], bytes(b)]
        self.rejected(node, [spend_a, witnessed(flip)], WITNESS_BYTE_CHANGED)
        # The same change with the bundle built again around the changed
        # factor: the spend is the same transaction, the signature is refused.
        # (Another byte than above: the last byte changed gives the very
        # same witness, so the very same block.)
        def flip_factor(f):
            return f[:-100] + bytes([f[-100] ^ 0xff]) + f[-99:]
        spend_f, proof_f = self.pair_with_changed_factor(node, rs, reg, qsave_outs[1], flip_factor)
        assert_equal(spend_f.txid_hex, spend_a.txid_hex)
        assert proof_f.wtxid_hex != proof_a.wtxid_hex
        assert proof_f.wtxid_hex != witnessed(flip).wtxid_hex
        self.rejected(node, [spend_f, proof_f], BAD_FACTOR)
        # A factor made over another message (the one of spend_b).
        factor_b = []
        self.pair_with_changed_factor(node, rs, reg, qsave_outs[2], lambda f: factor_b.append(f) or f)
        spend_g, proof_g = self.pair_with_changed_factor(node, rs, reg, qsave_outs[1], lambda f: factor_b[0])
        assert_equal(spend_g.txid_hex, spend_a.txid_hex)
        self.rejected(node, [spend_g, proof_g], BAD_FACTOR)

        # The bundle of another spend.
        self.rejected(node, [spend_a, self.proof_tx(info, spend_a, stack_b)], "qsave-claim-prevout-mismatch")

        self.log.info("Mandatory window: two pairs in one block are accepted")
        tip_before = node.getbestblockhash()
        utxos_before = node.gettxoutsetinfo()["txouts"]
        pair_block = self.accepted(node, [spend_a, proof_a, spend_b, proof_b])
        for sp in (spend_a, spend_b):
            assert node.gettxout(sp.txid_hex, 0) is not None            # the payment
            assert node.gettxout(sp.txid_hex, len(sp.vout) - 1) is None  # the carrier output
        utxos_after = node.gettxoutsetinfo()["txouts"]
        # Per pair: one coin spent, one payment made; the carrier output and
        # the proof transaction's OP_RETURN add nothing. Plus the coinbase.
        assert_equal(utxos_after, utxos_before + 1)

        self.log.info("Reorganisation: disconnect and connect the block with pairs")
        node.invalidateblock(pair_block.hash_hex)
        assert_equal(node.getbestblockhash(), tip_before)
        assert_equal(node.gettxoutsetinfo()["txouts"], utxos_before)
        assert node.gettxout(qsave_outs[1][0], qsave_outs[1][1], False) is not None
        node.reconsiderblock(pair_block.hash_hex)
        assert_equal(node.getbestblockhash(), pair_block.hash_hex)
        assert_equal(node.gettxoutsetinfo()["txouts"], utxos_after)

        self.log.info("Reorganisation: a longer chain without the pairs, then a longer one with them")
        # Build two empty blocks on tip_before by hand and submit them.
        node.invalidateblock(pair_block.hash_hex)
        fork1 = self.accepted(node, [])
        fork2 = self.accepted(node, [])
        node.reconsiderblock(pair_block.hash_hex)
        assert_equal(node.getbestblockhash(), fork2.hash_hex)  # more work wins
        assert node.gettxout(spend_a.txid_hex, 0, False) is None  # not confirmed on this chain
        # Extend the pair block's chain past the fork: build on it by hand.
        ntime = node.getblockheader(pair_block.hash_hex)["time"] + 1
        height = node.getblockheader(pair_block.hash_hex)["height"]
        parent = pair_block.hash_hex
        for i in range(2):
            b = create_block(int(parent, 16), create_coinbase(height + 1 + i), ntime=ntime + i)
            add_witness_commitment(b)
            b.solve()
            node.submitblock(b.serialize().hex())
            parent = b.hash_hex
        assert_equal(node.getbestblockhash(), parent)
        assert node.gettxout(spend_a.txid_hex, 0) is not None
        assert node.gettxout(spend_a.txid_hex, len(spend_a.vout) - 1) is None
        assert_equal(node.getblock(pair_block.hash_hex)["confirmations"], 3)
        assert fork1.hash_hex != pair_block.hash_hex

    def run_later(self, node):
        wallet = MiniWallet(node)
        rs = RegisteredSpender(self, node, fund=FUND, fee=FEE, recipient=RECIPIENT)
        self.generate(wallet, 105, sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal(info["pair_placement"], "later")
        assert info["pair_carrier_script"] != self.nodes[0].getqsaveinfo()["pair_carrier_script"]
        reg = rs.registration(0)
        outs, = self.prepare(node, wallet, rs, [reg], [2])
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)

        self.log.info("Placement 'later': the proof transaction may be anywhere after its spend")
        spend_a, proof_a, _ = self.make_pair(node, info, rs, reg, outs[0])
        spend_b, proof_b, _ = self.make_pair(node, info, rs, reg, outs[1])
        self.rejected(node, [proof_a, spend_a, spend_b, proof_b], "qsave-pair-proof-tx-order")
        self.rejected(node, [spend_a, spend_b, proof_b], "qsave-pair-proof-tx-missing")
        self.accepted(node, [spend_a, spend_b, proof_b, proof_a])


if __name__ == '__main__':
    QSAVEPairBlockTest(__file__).main()
