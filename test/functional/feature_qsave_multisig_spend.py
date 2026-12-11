#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: a registered multisignature coin spent in the mandatory window, through a node.

The multisignature second factor is admitted for every plain m-of-n P2SH and
P2WSH script, one record for each signer from that signer's own seed.
The node runs -qsaveprofile=regtest-qsave-lanes-v01 (the real lanes only), so
the carrier is the paired proof transaction and the message every Profile S
signature covers binds the spend's txid; the registry's entries are
SLH-DSA-SHA2-128s and admit signer records (source profile 0x02).

The rule this walks (src/consensus/qsave/registered/multisig_factor.h, carried
in the registered lane, registered/lane.h): a P2WSH "m <keys> n
OP_CHECKMULTISIG" output is spent with the m ordinary signatures AND, from
exactly the signers whose ordinary signatures are in the witness, one Profile
S signature each over this very transaction. Every such signer registered a
record for this script before advance registration ends.

Part one, a 2-of-3 P2WSH coin:
  - spent by signers 0 and 1 in a block the node accepts, and by signers 1 and
    2 through the mempool (a package of two) and a mined template;
  - negatives, each through a block and the mempool: no factor at all; one
    Profile S signature for two ordinary ones; Profile S signatures from a
    different pair than signed ordinarily; a Profile S signature over another
    transaction; a signer whose record was never mined; a claim that names
    another commitment; a single-key factor in the place of the
    multisignature one.

Part two, a Lightning-style funding output, 2-of-2 P2WSH, both parties
registered before advance registration ends. REPORT ONLY: nothing here is a fix.
  - a cooperative close signed by both in the mandatory window: accepted;
  - a commitment transaction pre-signed the ordinary way only (what every
    channel holds today): refused;
  - a commitment transaction for which the counterparty ALSO gave its Profile
    S signature in advance, over that exact transaction: accepted when the
    holder completes and broadcasts it.

Part three, a 2-of-3 legacy P2SH coin. Its ordinary signatures are in the
scriptSig, which the txid commits to, so the order of signing is fixed: the
carrier output is added, the ordinary signatures are made, and only then are
the Profile S signatures made, over the message of that signed transaction.
  - spent that way in a block and through the mempool;
  - negatives, each through a block and the mempool: one signer's Profile S
    signature missing; Profile S signatures made for another transaction;
    Profile S signatures made BEFORE the scriptSig (over the unsigned
    transaction's message), then carried by the signed transaction.

Every key is from the public BIP39 test mnemonic with a passphrase; the
registrations and Profile S signatures are made by build/bin/qsave-keyholder.
"""
import hashlib
import json
import os
import struct
import subprocess

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.key import ECKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from test_framework.qsave_factor import (
    hash160,
    FACTOR_ID,
    FACTOR_VERSION,
    REGISTERED_LANE,
    attach_factors,
    factor_messages,
    proof_tx_for,
)
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, record_output, write_registry
from test_framework.script import (
    CScript,
    LegacySignatureHash,
    OP_0,
    OP_CHECKMULTISIG,
    OP_EQUAL,
    OP_HASH160,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 112
MANDATORY_HEIGHT = 120
FUND = 100_000_000
FEE = 100_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
FAMILY_P2SH = 0x11
FAMILY_P2WSH = 0x12
LANES = "-qsaveprofile=regtest-qsave-lanes-v01"
BAD = "qsave-registered-factor-invalid"
MNEMONIC = ("abandon " * 23 + "art").encode()


def test_seed(passphrase):
    return hashlib.pbkdf2_hmac("sha512", MNEMONIC, b"mnemonic" + passphrase.encode(), 2048)


def tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


class Signer:
    """One signer of a policy: a seed, its ordinary key, and what the tool makes from them."""

    def __init__(self, tool, passphrase, index, family=FAMILY_P2WSH):
        self.tool, self.index, self.family = tool, index, family
        self.seed_hex = test_seed(passphrase).hex()
        d = self.run("ms-key")
        self.pub = bytes.fromhex(d["classical_public_key"])
        self.key = ECKey()
        self.key.set(bytes.fromhex(d["classical_private_key"]), compressed=True)
        assert_equal(self.key.get_pubkey().get_bytes(), self.pub)

    def run(self, command, *args):
        return json.loads(subprocess.check_output([self.tool, command, self.seed_hex, str(self.family), str(self.index)] +
                                                  [str(a) for a in args]))

    def register(self, position, policy):
        self.position, self.policy = position, policy
        self.reg = self.run("ms-reg", position, policy.hex())
        self.record = bytes.fromhex(self.reg["record"])
        return self.reg

    def entry(self, message):
        """This signer's part of a factor over `message` (bytes as the RPC gives them)."""
        out = self.run("ms-sign", self.position, self.policy.hex(), FACTOR_ID.hex(), FACTOR_VERSION, message)
        return bytes.fromhex(out["single_factor"])

    def sign(self, tx, amount):
        sighash = SegwitV0SignatureHash(CScript(self.policy), tx, 0, SIGHASH_ALL, amount)
        return self.key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])

    def sign_legacy(self, tx):
        """The ordinary signature of a P2SH input: the legacy algorithm, the policy script as script code."""
        sighash, err = LegacySignatureHash(CScript(self.policy), tx, 0, SIGHASH_ALL)
        assert err is None
        return self.key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL])


def policy_script(m, signers):
    return bytes(CScript([m] + [s.pub for s in signers] + [len(signers), OP_CHECKMULTISIG]))


def p2wsh(script):
    return bytes([0x00, 0x20]) + hashlib.sha256(script).digest()


def p2sh(script):
    return bytes(CScript([OP_HASH160, hash160(script), OP_EQUAL]))


def claim_commitment(signers):
    """multisig_factor.h MultisigClaimCommitment over the signing signers, in position order."""
    data = bytes([len(signers)])
    for s in signers:
        data += bytes([s.position]) + s.record[16:48]
    return tagged("QSAVE/v1/registered-route/multisig-commitment", data)


def multisig_factor(entries, family=FAMILY_P2WSH):
    """multisig_factor.h EncodeMultisigFactor: entries are (position, single_factor)."""
    out = bytes([1, family, len(entries)])
    for position, single in entries:
        out += bytes([position]) + struct.pack("<I", len(single)) + single
    return out


class QSAVEMultisigSpendTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def setup_network(self):
        self.add_nodes(1)
        # The registry admits multisignature signer records (source profile 0x02)
        # beside single-key records. 128s worst case is 3,894 compressions.
        self.art = make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894, source_profiles=(0x01, 0x02))
        self.reg_args = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), self.art)
        self.node_args = self.reg_args + [LANES, f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        # A shipping
        # profile (this node runs regtest-qsave-lanes-v01) starts with a
        # registry that lists source profile 0x02, and says so in its log.
        self.start_node(0, self.node_args)
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as f:
            assert "multisignature signer records (source profile 0x02) are admitted by this registry" in f.read()
        assert_equal(self.nodes[0].getqsaveregistry()["entries"][0]["source_profiles"], [1, 2])

    # ---- building ----------------------------------------------------------

    def skeleton(self, outpoint, policy, fee=FEE, locktime=0):
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = locktime
        tx.vin = [CTxIn(COutPoint(int(outpoint[0], 16), outpoint[1]), b"", 0xfffffffd)]
        tx.vout = [CTxOut(FUND - fee, RECIPIENT)]
        # The policy script is in the skeleton: the claim asserts its hash.
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [policy]
        return tx

    def prevouts(self, policy):
        return [{"amount_sat": FUND, "scriptpubkey": p2wsh(policy).hex()}]

    def spend(self, outpoint, policy, classical, pq=None, *, commitment=None, factor=None, entries=None, fee=FEE):
        """A spend of `outpoint` signed the ordinary way by `classical` (signers,
        in position order) carrying Profile S signatures from `pq` (default: the same)."""
        node = self.nodes[0]
        pq = classical if pq is None else pq
        skel = self.skeleton(outpoint, policy, fee)
        commits = [(commitment or claim_commitment(pq)).hex()]
        msgs = factor_messages(node, skel, self.prevouts(policy), REGISTERED_LANE, commits)
        if factor is None:
            if entries is None:
                entries = [(s.position, s.entry(msgs["messages"][0])) for s in pq]
            factor = multisig_factor(entries)
        tx, stack = attach_factors(node, skel, self.prevouts(policy), REGISTERED_LANE, commits, [factor])
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b""] + [s.sign(tx, FUND) for s in classical] + [policy]
        return tx, proof_tx_for(node, tx, stack), msgs["messages"][0], factor

    # ---- legacy P2SH: the ordinary signatures are in the scriptSig ------------

    def p2sh_prevouts(self, policy):
        return [{"amount_sat": FUND, "scriptpubkey": p2sh(policy).hex()}]

    def p2sh_unsigned(self, outpoint, policy, fee=FEE):
        """The spend with its carrier output and no ordinary signature: the
        scriptSig holds the redeem script only (that is how the node sees the type)."""
        node = self.nodes[0]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(outpoint[0], 16), outpoint[1]), CScript([policy]), 0xfffffffd)]
        tx.vout = [CTxOut(FUND - fee, RECIPIENT)]
        res = node.createqsavefactorspend(tx.serialize().hex(), self.p2sh_prevouts(policy), REGISTERED_LANE, ["00" * 32])
        out = tx_from_hex(res["hex"])
        assert_equal(out.vout[-1].scriptPubKey.hex(), node.getqsaveinfo()["pair_carrier_script"])
        return out

    def p2sh_sign(self, tx, policy, classical):
        """The ordinary signatures, over the transaction with its carrier output. Deterministic."""
        tx.vin[0].scriptSig = CScript([policy])
        sigs = [s.sign_legacy(tx) for s in classical]
        tx.vin[0].scriptSig = CScript([OP_0] + sigs + [policy])
        return tx

    def p2sh_message(self, tx, policy, pq):
        node = self.nodes[0]
        commits = [claim_commitment(pq).hex()]
        return factor_messages(node, tx, self.p2sh_prevouts(policy), REGISTERED_LANE, commits)["messages"][0]

    def p2sh_carry(self, tx, policy, pq, entries):
        """`tx` (signed) carrying `entries` as its factor: the spend and its proof transaction."""
        node = self.nodes[0]
        commits = [claim_commitment(pq).hex()]
        factor = multisig_factor(entries, FAMILY_P2SH)
        out, stack = attach_factors(node, tx, self.p2sh_prevouts(policy), REGISTERED_LANE, commits, [factor])
        assert_equal(out.txid_hex, tx.txid_hex)  # attaching the factor does not touch the spend
        return out, proof_tx_for(node, out, stack)

    def p2sh_spend(self, outpoint, policy, classical, pq=None):
        """The order the txid binding needs: carrier output, ordinary signatures, then Profile S."""
        pq = classical if pq is None else pq
        tx = self.p2sh_sign(self.p2sh_unsigned(outpoint, policy), policy, classical)
        message = self.p2sh_message(tx, policy, pq)
        tx, proof = self.p2sh_carry(tx, policy, pq, [(s.position, s.entry(message)) for s in pq])
        return tx, proof, message

    def block_with(self, txs):
        node = self.nodes[0]
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblockheader(tip)["mediantime"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def accepted(self, txs):
        node = self.nodes[0]
        block = self.block_with(txs)
        assert_equal(node.submitblock(block.serialize().hex()), None)
        assert_equal(node.getbestblockhash(), block.hash_hex)

    def refused(self, txs, reason, detail=None):
        """Refused by a block and by the mempool, with `reason`."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        assert_equal(node.submitblock(self.block_with(txs).serialize().hex()), reason)
        assert_equal(node.getbestblockhash(), tip)
        entry = node.testmempoolaccept([t.serialize().hex() for t in txs])[0]
        assert_equal(entry.get("allowed", False), False)
        got = entry.get("reject-reason", entry.get("package-error"))
        assert_equal(got, reason)
        details = entry.get("reject-details", "")
        if detail is not None:
            assert detail in details, details
        self.log.info(f"    refused by a block and by the mempool: {details or got}")

    # ---- the test ------------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        tool = os.path.join(self.config["environment"]["BUILDDIR"], "bin", "qsave-keyholder")
        self.generate(wallet, 101, sync_fun=self.no_op)
        assert_equal(node.getqsaveanchor()["registry_in_force"], True)

        self.log.info("Three signers, a 2-of-3 P2WSH policy; two parties, a 2-of-2 funding output")
        signers = [Signer(tool, f"qsave-ms-signer-{i}", 0) for i in range(3)]
        policy = policy_script(2, signers)
        for position, s in enumerate(signers):
            reg = s.register(position, policy)
            assert_equal(reg["script_pub_key"], p2wsh(policy).hex())
        # A second 2-of-3 policy (index 1) whose third signer never registers on chain.
        signers_b = [Signer(tool, f"qsave-ms-signer-{i}", 1) for i in range(3)]
        policy_b = policy_script(2, signers_b)
        for position, s in enumerate(signers_b):
            s.register(position, policy_b)
        # A 2-of-3 legacy P2SH policy: keys of the P2SH family.
        signers_sh = [Signer(tool, f"qsave-ms-signer-{i}", 0, FAMILY_P2SH) for i in range(3)]
        policy_sh = policy_script(2, signers_sh)
        for position, s in enumerate(signers_sh):
            reg = s.register(position, policy_sh)
            assert_equal(reg["script_pub_key"], p2sh(policy_sh).hex())
        parties = [Signer(tool, f"qsave-ln-party-{i}", 0) for i in range(2)]
        funding = policy_script(2, parties)
        for position, s in enumerate(parties):
            s.register(position, funding)

        self.log.info("Fund the outputs; mine the records before advance registration ends")
        def fund(script, count, spk=p2wsh):
            out = []
            for _ in range(count):
                f = wallet.send_to(from_node=node, scriptPubKey=spk(script), amount=FUND)
                out.append((f["txid"], f["sent_vout"]))
            return out
        coins = fund(policy, 8)
        coins_b = fund(policy_b, 1)
        channel = fund(funding, 3)
        coins_sh = fund(policy_sh, 4, p2sh)
        self.generate(wallet, 1, sync_fun=self.no_op)
        records = ([s.record for s in signers] + [s.record for s in signers_b[:2]] + [s.record for s in parties] +
                   [s.record for s in signers_sh])
        self.generate(wallet, 110 - 1 - node.getblockcount(), sync_fun=self.no_op)
        txs = []
        for r in records:
            tx = wallet.create_self_transfer()["tx"]
            tx.vout.append(record_output(r))
            txs.append(tx.serialize().hex())
        self.generateblock(node, output=wallet.get_address(), transactions=txs, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), 110)
        for r in records:
            assert_equal(node.getqsaveanchor(r.hex())["anchored"], True)
        assert_equal(node.getqsaveanchor(signers_b[2].record.hex())["anchored"], False)

        self.log.info("Before the mandatory height: the counterparty signs one commitment transaction both ways, "
                      "and another the ordinary way only")
        # Party 1 signs for party 0 to hold. The Profile S signature is over the
        # transaction's message, which does not depend on the height.
        presigned_skel = self.skeleton(channel[1], funding, locktime=0)
        presigned_skel.wit.vtxinwit[0].scriptWitness.stack = [b"", b"", parties[1].sign(presigned_skel, FUND), funding]
        held_commit = [claim_commitment(parties).hex()]
        held_msgs = factor_messages(node, self.skeleton(channel[2], funding), self.prevouts(funding), REGISTERED_LANE, held_commit)
        held_entry_1 = parties[1].entry(held_msgs["messages"][0])
        # ... and its ordinary signature over the transaction as it will be
        # broadcast: with the reserved carrier output, which is fixed.
        held_shape = self.skeleton(channel[2], funding)
        held_shape.vout.append(CTxOut(0, bytes.fromhex(node.getqsaveinfo()["pair_carrier_script"])))
        held_sig_1 = parties[1].sign(held_shape, FUND)
        held_txid = held_shape.txid_hex
        assert_equal(node.getqsaveinfo()["mandatory_active"], False)

        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)

        # ---- part one: the 2-of-3 coin --------------------------------------
        self.log.info("2-of-3 P2WSH, signers 0 and 1: a block the node accepts")
        tx, proof, _, factor = self.spend(coins[0], policy, [signers[0], signers[1]])
        self.log.info(f"  factor {len(factor)} bytes; spend {tx.get_weight()} weight units, proof transaction {proof.get_weight()}, "
                      f"together {(tx.get_weight() + proof.get_weight() + 3) // 4} vB")
        self.refused([tx], "qsave-pair-proof-tx-missing")
        self.accepted([tx, proof])
        assert_equal(node.gettxout(coins[0][0], coins[0][1]), None)

        self.log.info("Signers 1 and 2, through the mempool and a mined template")
        tx_m, proof_m, _, _ = self.spend(coins[1], policy, [signers[1], signers[2]])
        res = node.testmempoolaccept([tx_m.serialize().hex(), proof_m.serialize().hex()])
        assert_equal([r["allowed"] for r in res], [True, True])
        assert_equal(node.submitpackage([tx_m.serialize().hex(), proof_m.serialize().hex()], 0)["package_msg"], "success")
        self.generate(wallet, 1, sync_fun=self.no_op)
        assert tx_m.txid_hex in node.getblock(node.getbestblockhash())["tx"]

        self.log.info("Negative: no factor at all (both ordinary signatures, nothing else)")
        bare = self.skeleton(coins[2], policy)
        bare.wit.vtxinwit[0].scriptWitness.stack = [b"", signers[0].sign(bare, FUND), signers[1].sign(bare, FUND), policy]
        self.refused([bare], "qsave-recovery-record-missing")

        self.log.info("Negative: two ordinary signatures, one Profile S signature")
        tx, proof, _, _ = self.spend(coins[2], policy, [signers[0], signers[1]], [signers[0]])
        self.refused([tx, proof], BAD, "registered multisignature factor")

        self.log.info("Negative: Profile S signatures from signers 0 and 2, ordinary signatures from 0 and 1")
        tx, proof, _, _ = self.spend(coins[2], policy, [signers[0], signers[1]], [signers[0], signers[2]])
        self.refused([tx, proof], BAD, "registered multisignature factor")

        self.log.info("Negative: one Profile S signature over another transaction")
        _, _, other_message, _ = self.spend(coins[3], policy, [signers[0], signers[1]])
        skel = self.skeleton(coins[2], policy)
        msg = factor_messages(node, skel, self.prevouts(policy), REGISTERED_LANE, [claim_commitment(signers[:2]).hex()])["messages"][0]
        entries = [(0, signers[0].entry(msg)), (1, signers[1].entry(other_message))]
        tx, proof, _, _ = self.spend(coins[2], policy, [signers[0], signers[1]], entries=entries)
        self.refused([tx, proof], BAD, "step 6")

        self.log.info("Negative: a signer whose record was never mined")
        tx, proof, _, _ = self.spend(coins_b[0], policy_b, [signers_b[0], signers_b[2]])
        self.refused([tx, proof], BAD, "step 5")
        self.log.info("  the same coin by the two signers who did register")
        tx, proof, _, _ = self.spend(coins_b[0], policy_b, [signers_b[0], signers_b[1]])
        self.accepted([tx, proof])

        self.log.info("Negative: the claim names another commitment than the signers' records give")
        tx, proof, _, _ = self.spend(coins[2], policy, [signers[0], signers[1]], commitment=claim_commitment([signers[0], signers[2]]))
        self.refused([tx, proof], BAD, "claim commitment")

        self.log.info("Negative: a single-key factor in the place of the multisignature one")
        skel = self.skeleton(coins[2], policy)
        commit = claim_commitment(signers[:2])
        msg = factor_messages(node, skel, self.prevouts(policy), REGISTERED_LANE, [commit.hex()])["messages"][0]
        tx, proof, _, _ = self.spend(coins[2], policy, [signers[0], signers[1]], factor=signers[0].entry(msg))
        self.refused([tx, proof], BAD, "step 0")

        self.log.info("After every refusal the coin is still spendable with its factor")
        tx, proof, _, _ = self.spend(coins[2], policy, [signers[0], signers[2]])
        self.accepted([tx, proof])

        # ---- part two: the Lightning-style funding output --------------------
        self.log.info("2-of-2 funding output. A cooperative close signed by both in the mandatory window")
        tx, proof, _, _ = self.spend(channel[0], funding, parties)
        self.accepted([tx, proof])

        self.log.info("A commitment transaction pre-signed the ordinary way only, completed and broadcast now")
        presigned = tx_from_hex(presigned_skel.serialize().hex())
        presigned.wit.vtxinwit[0].scriptWitness.stack = [b"", parties[0].sign(presigned, FUND),
                                                         presigned_skel.wit.vtxinwit[0].scriptWitness.stack[2], funding]
        self.refused([presigned], "qsave-recovery-record-missing")
        self.log.info("  it has no carrier output, and one cannot be added: that would change what both parties signed")

        self.log.info("A commitment transaction for which the counterparty also gave its Profile S signature in advance")
        skel = self.skeleton(channel[2], funding)
        msgs = factor_messages(node, skel, self.prevouts(funding), REGISTERED_LANE, held_commit)
        assert_equal(msgs["messages"][0], held_msgs["messages"][0])  # the message did not move with the height
        factor = multisig_factor([(0, parties[0].entry(msgs["messages"][0])), (1, held_entry_1)])
        tx, stack = attach_factors(node, skel, self.prevouts(funding), REGISTERED_LANE, held_commit, [factor])
        assert_equal(tx.txid_hex, held_txid)  # the very transaction the counterparty signed in advance
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"", parties[0].sign(tx, FUND), held_sig_1, funding]
        self.accepted([tx, proof_tx_for(node, tx, stack)])
        self.log.info("  accepted: a commitment transaction is spendable later only if BOTH kinds of signature were exchanged for it")

        # ---- part three: legacy P2SH, and the order of signing ----------------
        self.log.info("2-of-3 legacy P2SH, signers 0 and 2. Carrier output, ordinary signatures, then Profile S: a block the node accepts")
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        # What the node reports of the classes: under this registry (it admits
        # multisignature signer records) an m-of-n script of a P2WSH or legacy
        # P2SH output has a factor and no other script of those classes has;
        # P2PK and bare multisig have none.
        assert_equal(info["multisig_only_classes"], ["P2SH_LEGACY_SCRIPT", "P2WSH"])
        assert_equal(info["recovery_only_classes"], ["P2PK", "BARE_MULTISIG", "BARE_SCRIPT", "UNKNOWN_STANDARD",
                                                     "UNKNOWN_NONSTANDARD", "P2SH_P2WSH"])
        tx, proof, message = self.p2sh_spend(coins_sh[0], policy_sh, [signers_sh[0], signers_sh[2]])
        assert len(tx.vin[0].scriptSig) > 200 and tx.wit.is_null()  # the signatures are in the scriptSig
        self.log.info(f"  spend {tx.get_weight()} weight units, proof transaction {proof.get_weight()}")
        self.refused([tx], "qsave-pair-proof-tx-missing")
        self.accepted([tx, proof])
        assert_equal(node.gettxout(coins_sh[0][0], coins_sh[0][1]), None)

        self.log.info("Signers 0 and 1, through the mempool and a mined template")
        tx_m, proof_m, _ = self.p2sh_spend(coins_sh[1], policy_sh, [signers_sh[0], signers_sh[1]])
        res = node.testmempoolaccept([tx_m.serialize().hex(), proof_m.serialize().hex()])
        assert_equal([r["allowed"] for r in res], [True, True])
        assert_equal(node.submitpackage([tx_m.serialize().hex(), proof_m.serialize().hex()], 0)["package_msg"], "success")
        self.generate(wallet, 1, sync_fun=self.no_op)
        assert tx_m.txid_hex in node.getblock(node.getbestblockhash())["tx"]

        pair_sh = [signers_sh[0], signers_sh[1]]
        signed = self.p2sh_sign(self.p2sh_unsigned(coins_sh[2], policy_sh), policy_sh, pair_sh)
        good_message = self.p2sh_message(signed, policy_sh, pair_sh)

        self.log.info("Negative: one signer's Profile S signature missing (two ordinary signatures, one Profile S)")
        one = [signers_sh[0]]
        msg_one = self.p2sh_message(signed, policy_sh, one)
        tx, proof = self.p2sh_carry(signed, policy_sh, one, [(0, signers_sh[0].entry(msg_one))])
        self.refused([tx, proof], BAD, "registered multisignature factor")

        self.log.info("Negative: Profile S signatures made for another transaction")
        other = self.p2sh_sign(self.p2sh_unsigned(coins_sh[3], policy_sh), policy_sh, pair_sh)
        other_message = self.p2sh_message(other, policy_sh, pair_sh)
        assert other_message != good_message
        tx, proof = self.p2sh_carry(signed, policy_sh, pair_sh, [(s.position, s.entry(other_message)) for s in pair_sh])
        self.refused([tx, proof], BAD, "step 6")
        self.log.info("  one of the two for another transaction, the other for this one")
        tx, proof = self.p2sh_carry(signed, policy_sh, pair_sh, [(0, signers_sh[0].entry(good_message)),
                                                                   (1, signers_sh[1].entry(other_message))])
        self.refused([tx, proof], BAD, "step 6")

        self.log.info("Negative: Profile S signatures made BEFORE the scriptSig (the order of the pool line's producer)")
        unsigned = self.p2sh_unsigned(coins_sh[2], policy_sh)
        early_message = self.p2sh_message(unsigned, policy_sh, pair_sh)
        early = [(s.position, s.entry(early_message)) for s in pair_sh]
        resigned = self.p2sh_sign(unsigned, policy_sh, pair_sh)
        assert_equal(resigned.txid_hex, signed.txid_hex)       # the same signed spend (deterministic signatures)
        assert early_message != good_message                    # the message moved with the scriptSig, through the txid
        tx, proof = self.p2sh_carry(resigned, policy_sh, pair_sh, early)
        self.refused([tx, proof], BAD, "step 6")

        self.log.info("After every refusal the P2SH coin is still spendable with its factor made in order")
        tx, proof = self.p2sh_carry(signed, policy_sh, pair_sh, [(s.position, s.entry(good_message)) for s in pair_sh])
        self.accepted([tx, proof])
        assert_equal(node.gettxout(coins_sh[2][0], coins_sh[2][1]), None)

        self.log.info("Restart: the same rule")
        self.restart_node(0, self.node_args)
        tx, proof, _, _ = self.spend(coins[3], policy, [signers[0], signers[1]])
        self.accepted([tx, proof])
        tx, proof, _, _ = self.spend(coins[4], policy, [signers[0], signers[1]], [signers[1]])
        self.refused([tx, proof], BAD)


if __name__ == '__main__':
    QSAVEMultisigSpendTest(__file__).main()
