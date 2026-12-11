#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: the Lightning recovery transfer.

A channel's funding output is a 2-of-2 P2WSH. Before switch-on (the mandatory
height) the two partners sign a transaction that pays the whole output to a
recovery address computed from the profile, as a wallet would: the entry
record (with its nonce and the source descriptor the node will build) and the
recovery template from getqsaveinfo. After switch-on either partner broadcasts
it alone, unchanged, and it is accepted in a block (a factorless redirection,
which the base rule accepts without a second factor).

Run on the lanes-only regtest profile (regtest-qsave-lanes-v01) with the
paired carrier, activated by signalling. Loopback only.

The lock time of the transfer. A recovery
output is protected from the height at which a spend of it must carry a
release record: the optional height. A pre-signed transfer mined below that
height lands in an output anyone can take, and either partner (or whoever
obtains the signed transaction) could broadcast it early. So:

  - the transfer carries nLockTime = optional height - 1 and the sequence
    number 0xfffffffe: no block below the optional height can include it, on
    any node. It is refused as non-final by the mempool and by a block below
    that height, and admitted and mined from it;
  - a lock time does not help on a chain where activation fails (a recovery
    output is then never protected), so the tool signs no transfer before the
    deployment is locked in: PARTNERS EXCHANGE TRANSFERS ONLY AFTER LOCK-IN;
  - a partner does not broadcast where the node does not yet require a
    release record (send_presigned).
  This is a wallet rule. No consensus rule is added: the entry rule places no
  condition on lock time or sequence.
  What the lock time prevents is shown once, on blocks that are then
  invalidated: the same transfer signed with no lock time is mined below the
  optional height and a third party takes the whole channel from the
  recovery output. That is a documented property, not a failure of the
  rule: below the optional height the rule is not in force.

  - What the recovery address and the record commit to is read from the node
    before and after the mandatory height and compared: every field the
    pre-signed transaction depends on is fixed before switch-on.
  - Negatives after switch-on, each through the mempool and a block: the
    pre-signed transfer with an output changed (signatures no longer valid);
    the same change signed again by both partners (the record no longer
    matches); a transfer pre-signed to the recovery address of another
    profile (signed by both); the pre-signed ordinary commitment transaction
    (qsave-recovery-record-missing).
  - One channel's transfer is broadcast at the optional height and its
    recovery output is then refused to a third party; another's is broadcast
    after switch-on, unchanged.
"""
import hashlib
import os

from test_framework.key import ECKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.qsave_factor import block_accepted, block_rejected, load_testtx_tool, mempool_rejected, submit_block
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, write_registry
from test_framework.script import CScript, OP_2, OP_CHECKMULTISIG, SIGHASH_ALL, SegwitV0SignatureHash
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

PERIOD = 144           # regtest signalling period of the qsave deployment
OPTIONAL_HEIGHT = 432  # three periods: defined, signalled, locked in
MANDATORY_HEIGHT = 450
CUTOFF = 440           # the height at which advance registration ends
NEVER = 9223372036854775807
CAPACITY = 50_000_000
FEE = 1_000
BASE_TYPE_P2WSH = 4
PATH_EXTRACTED = 1
# The record fields the pre-signed transfer depends on, as getqsaveinfo reports them.
TEMPLATE_FIELDS = ("record_version", "network_id", "activation_id", "recovery_profile_id", "recovery_policy_id",
                   "recovery_magic", "governance_limb")
PROFILE_FIELDS = ("deployment_profile_hash", "automatic_factor_registry_hash", "post_quantum_native_registry_hash",
                  "recovery_profile_hash", "maximum_recovery_fee_rate", "maximum_recovery_absolute_fee")


class QSAVELightningRecoveryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.rpc_timeout = 600

    def setup_network(self):
        self.add_nodes(2)
        reg = write_registry(os.path.join(self.options.tmpdir, "registry.bin"),
                             make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894))
        # node0: the shipping regtest profile. node1: the regtest default
        # profile, only to read another profile's recovery template.
        self.args0 = reg + ["-qsaveprofile=regtest-qsave-lanes-v01", "-qsaveactivation=signalled",
                            f"-vbparams=qsave:0:{NEVER}:{OPTIONAL_HEIGHT}", f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
                            f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        self.start_node(0, self.args0)
        self.start_node(1, [f"-qsavemandatoryheight={MANDATORY_HEIGHT}"])

    def sign_2of2(self, tx, amount):
        sighash = SegwitV0SignatureHash(self.witness_script, tx, 0, SIGHASH_ALL, amount)
        sigs = [k.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]) for k in (self.alice, self.bob)]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"", sigs[0], sigs[1], bytes(self.witness_script)]
        return tx

    def transfer(self, info, *, lock, funding=None, nonce=None, extra_output=None):
        """The recovery transfer of a funding output, signed by both partners.
        lock: (lock_time, sequence), or None for a transfer with no lock time."""
        funding = funding or self.funding
        source = {"txid": funding[0], "vout": funding[1], "amount": CAPACITY,
                  "spk": bytes(self.funding_spk), "coinbase": False, "base_type": BASE_TYPE_P2WSH,
                  "path_kind": PATH_EXTRACTED, "executed_path": bytes(self.witness_script)}
        tx, script, record = self.tool.build_redirect(info, source, fee=FEE, nonce=nonce, extra_output=extra_output, lock=lock)
        return self.sign_2of2(tx, CAPACITY), script, record

    @staticmethod
    def take(transfer, script):
        """A third party's spend of a transfer's recovery output: the owner
        branch, which the script alone does not guard, and no release record."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(transfer.txid_int, 0))]
        tx.vout = [CTxOut(transfer.vout[0].nValue - 1000, CScript([0, bytes([0x66]) * 20]))]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", bytes(script)]
        return tx

    def refused_as_non_final(self, node, tx, when):
        mempool_rejected(node, [tx], "non-final")
        block_rejected(node, [tx], "bad-txns-nonfinal")
        self.log.info(f"  {when}: refused as non-final by the mempool and by a block (next block {node.getblockcount() + 1})")

    def run_test(self):
        node, other = self.nodes
        self.tool = tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        assert_equal([p["proof_system_id"] for p in node.getqsaveinfo()["proof_systems"]], [8, 9, 10, 11, 12])
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        assert_equal(node.getqsaveinfo()["activation"]["mode"], "signalled")

        self.log.info("Three 2-of-2 P2WSH funding outputs (three channels of the same two partners), before lock-in")
        self.alice, self.bob = ECKey(), ECKey()
        self.alice.generate()
        self.bob.generate()
        pubs = sorted([self.alice.get_pubkey().get_bytes(), self.bob.get_pubkey().get_bytes()])
        if pubs[0] != self.alice.get_pubkey().get_bytes():
            self.alice, self.bob = self.bob, self.alice
        self.witness_script = CScript([OP_2, pubs[0], pubs[1], OP_2, OP_CHECKMULTISIG])
        self.funding_spk = CScript([0, hashlib.sha256(bytes(self.witness_script)).digest()])
        fundings = []
        for _ in range(3):
            f = wallet.send_to(from_node=node, scriptPubKey=bytes(self.funding_spk), amount=CAPACITY)
            fundings.append((f["txid"], f["sent_vout"]))
        # self.funding: broadcast after switch-on. funding_b: broadcast at the
        # optional height. funding_c: signed with no lock time, to show what
        # the lock time prevents.
        self.funding, funding_b, funding_c = fundings
        self.generate(node, 1, sync_fun=self.no_op)
        assert node.getblockcount() < PERIOD

        self.log.info("Before lock-in the tool signs no transfer: a lock time does not help if activation fails")
        assert_equal(node.getqsaveinfo()["activation"]["status"], "undecided")
        assert_equal(node.getdeploymentinfo()["deployments"]["qsave"]["bip9"]["status"], "defined")
        locked, why = tool.deployment_locked_in(node)
        assert_equal(locked, False)
        try:
            tool.presigned_lock(node)
            raise AssertionError("a lock for a pre-signed transfer was given before lock-in")
        except tool.ToolError as e:
            assert "before the deployment is locked in" in str(e) and "activation fails" in str(e), str(e)
            self.log.info(f"  refused: {e}")
        self.generate(node, 2 * PERIOD - 1 - node.getblockcount(), sync_fun=self.no_op)
        dep = node.getdeploymentinfo()["deployments"]["qsave"]["bip9"]
        assert_equal((dep["status"], dep["status_next"]), ("started", "locked_in"))
        assert_equal(tool.deployment_locked_in(node)[0], False)   # the last block of the signalling period is not lock-in
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.getdeploymentinfo()["deployments"]["qsave"]["bip9"]["status"], "locked_in")
        assert_equal(tool.deployment_locked_in(node), (True, None))

        self.log.info("After lock-in, before switch-on, both partners sign the transfer to the recovery address")
        info_before = tool.node_state(node)
        assert_equal((info_before["optional_spend_active"], info_before["mandatory_active"]), (False, False))
        assert_equal(tool.recovery_protected_from(info_before), OPTIONAL_HEIGHT)
        lock_time, sequence, not_before = tool.presigned_lock(node, info_before)
        assert_equal((lock_time, sequence, not_before), (OPTIONAL_HEIGHT - 1, 0xfffffffe, OPTIONAL_HEIGHT))
        lock = (lock_time, sequence)
        transfer, script, record = self.transfer(info_before, lock=lock)
        assert_equal((transfer.nLockTime, transfer.vin[0].nSequence), (OPTIONAL_HEIGHT - 1, 0xfffffffe))
        transfer_b, script_b, _ = self.transfer(info_before, lock=lock, funding=funding_b)
        unlocked_c, script_c, _ = self.transfer(info_before, lock=None, funding=funding_c)
        assert_equal(unlocked_c.nLockTime, 0)
        recovery_spk = transfer.vout[0].scriptPubKey
        self.log.info(f"  recovery address {bytes(recovery_spk).hex()}; transfer weight {transfer.get_weight()}, fee {FEE}")
        # The fee is within the recovery rule's cap for this weight, and fixed
        # now: the partners cannot bump it later without both signing again.
        assert FEE <= tool.recovery_fee_cap(info_before, transfer.get_weight())
        # The pre-signed ordinary commitment transaction (two outputs, no second factor).
        commitment = CTransaction()
        commitment.vin = [CTxIn(COutPoint(int(self.funding[0], 16), self.funding[1]))]
        half = (CAPACITY - FEE) // 2
        commitment.vout = [CTxOut(half, CScript([0, bytes([0x11]) * 20])), CTxOut(CAPACITY - FEE - half, CScript([0, bytes([0x22]) * 20]))]
        self.sign_2of2(commitment, CAPACITY)
        # A transfer pre-signed to the recovery address of another profile.
        info_other = tool.node_state(other)
        assert info_other["recovery_template"]["activation_id"] != info_before["recovery_template"]["activation_id"]
        foreign, _, _ = self.transfer(info_other, lock=lock)
        assert foreign.vout[0].scriptPubKey != recovery_spk

        self.log.info("A partner broadcasts early: the lock time stops the transfer below the optional height")
        self.refused_as_non_final(node, transfer_b, "just after lock-in")
        try:
            tool.send_presigned(node, transfer_b)
            raise AssertionError("the tool broadcast a transfer where the recovery output is not protected")
        except tool.ToolError as e:
            assert "nothing is sent" in str(e), str(e)
            self.log.info(f"  the tool does not broadcast: {e}")

        self.log.info("What the lock time prevents (a documented property), on blocks that are then invalidated:")
        tip_before = node.getbestblockhash()
        first = block_accepted(node, [unlocked_c])
        assert_equal(node.gettxout(unlocked_c.txid_hex, 0)["scriptPubKey"]["hex"], bytes(unlocked_c.vout[0].scriptPubKey).hex())
        stolen = self.take(unlocked_c, script_c)
        block_accepted(node, [stolen])
        assert_equal(node.gettxout(unlocked_c.txid_hex, 0), None)
        assert_equal(node.gettxout(stolen.txid_hex, 0)["value"] * 100_000_000, CAPACITY - FEE - 1000)
        self.log.info(f"  the same transfer with no lock time was mined at height {node.getblockcount() - 1}, below the optional height "
                      f"{OPTIONAL_HEIGHT}, and a third party took the whole channel from its recovery output in the next block")
        node.invalidateblock(first.hash_hex)
        assert_equal(node.getbestblockhash(), tip_before)
        # The two transactions went back to the mempool; a restart without the
        # saved mempool drops them, so no later block of this test mines them.
        self.restart_node(0, self.args0 + ["-persistmempool=0"])
        assert_equal(node.getrawmempool(), [])
        assert node.gettxout(funding_c[0], funding_c[1]) is not None
        self.log.info("  (those two blocks are invalidated; the third channel's funding output is unspent again)")

        self.log.info("The last block below the optional height")
        self.generate(node, OPTIONAL_HEIGHT - 2 - node.getblockcount(), sync_fun=self.no_op)
        assert_equal(node.getblockcount(), OPTIONAL_HEIGHT - 2)
        self.refused_as_non_final(node, transfer_b, "the block before the optional height")
        assert_equal(tool.recovery_output_protected(node.getqsaveinfo())[0], False)

        self.log.info("From the optional height the transfer is admitted and mined, and its output is protected")
        self.generate(node, 1, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), OPTIONAL_HEIGHT - 1)
        info_optional = tool.node_state(node)
        assert_equal((info_optional["activation"]["status"], info_optional["optional_spend_active"], info_optional["mandatory_active"]),
                     ("activated", True, False))
        assert_equal(tool.recovery_output_protected(info_optional), (True, None))
        assert_equal(node.testmempoolaccept([transfer_b.serialize().hex()])[0]["allowed"], True)
        assert_equal(tool.send_presigned(node, transfer_b), transfer_b.txid_hex)
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(node.getblockcount(), OPTIONAL_HEIGHT)
        assert transfer_b.txid_hex in node.getblock(mined)["tx"]
        assert_equal(node.gettxout(transfer_b.txid_hex, 0)["scriptPubKey"]["hex"], bytes(transfer_b.vout[0].scriptPubKey).hex())
        theft = self.take(transfer_b, script_b)
        reason = node.testmempoolaccept([theft.serialize().hex()])[0]["reject-reason"]
        assert_equal(reason, "qsave-release-record-missing")
        block_rejected(node, [theft], reason)
        assert node.gettxout(transfer_b.txid_hex, 0) is not None
        self.log.info(f"  mined at height {OPTIONAL_HEIGHT}; a third party's spend of its recovery output: {reason} (mempool and block)")
        # The first channel's transfer is valid here too (a redirection is
        # voluntary in the optional window); it is kept for after switch-on.
        assert_equal(node.testmempoolaccept([transfer.serialize().hex()])[0]["allowed"], True)

        self.log.info("Switch-on: mine past the mandatory height")
        self.generate(node, MANDATORY_HEIGHT - node.getblockcount(), sync_fun=self.no_op)
        info_after = tool.node_state(node)
        assert_equal(info_after["mandatory_active"], True)

        self.log.info("Everything the pre-signed transfer depends on is the same after switch-on")
        for k in TEMPLATE_FIELDS:
            assert_equal(info_after["recovery_template"][k], info_before["recovery_template"][k])
        for k in PROFILE_FIELDS:
            assert_equal(info_after["deployment_profile"][k], info_before["deployment_profile"][k])
        assert_equal(tool.transfer_lock(info_after), lock)
        rebuilt, _, _ = self.transfer(info_after, lock=tool.transfer_lock(info_after))
        assert_equal(rebuilt.serialize().hex(), transfer.serialize().hex())

        self.log.info("Negatives after switch-on, each through the mempool and a block")
        # An output changed, the old signatures kept: the signatures fail.
        changed = CTransaction(transfer)
        changed.vout[0] = CTxOut(changed.vout[0].nValue - 1000, changed.vout[0].scriptPubKey)
        res = node.testmempoolaccept([changed.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert "script-verify" in res["reject-reason"] or "Signature" in res.get("reject-details", ""), res
        tip = node.getbestblockhash()
        self.assert_block_refused(node, [changed])
        # The same change, signed again by both: the record does not match.
        resigned = self.sign_2of2(changed, CAPACITY)
        res = node.testmempoolaccept([resigned.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        reason = res["reject-reason"]
        assert reason.startswith("qsave-"), reason
        block_rejected(node, [resigned], reason)
        self.log.info(f"  output changed and signed again: {reason}")
        # Another profile's recovery address.
        reason = node.testmempoolaccept([foreign.serialize().hex()])[0]["reject-reason"]
        assert reason.startswith("qsave-"), reason
        block_rejected(node, [foreign], reason)
        self.log.info(f"  another profile's recovery address: {reason}")
        # The pre-signed ordinary commitment transaction.
        mempool_rejected(node, [commitment], "qsave-recovery-record-missing")
        block_rejected(node, [commitment], "qsave-recovery-record-missing")
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("One partner alone broadcasts the pre-signed transfer, unchanged: accepted in a block")
        assert_equal(node.testmempoolaccept([transfer.serialize().hex()])[0]["allowed"], True)
        txid = tool.send_presigned(node, transfer)
        assert_equal(txid, transfer.txid_hex)
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert txid in node.getblock(mined)["tx"]
        assert_equal(node.gettxout(self.funding[0], self.funding[1]), None)
        out = node.gettxout(txid, 0)
        assert_equal(out["scriptPubKey"]["hex"], bytes(recovery_spk).hex())
        self.log.info(f"  the whole funding output less the fee ({CAPACITY - FEE} sat) is in the recovery output")

    def assert_block_refused(self, node, txs):
        tip = node.getbestblockhash()
        res, _ = submit_block(node, txs)
        assert res is not None, "block accepted"
        assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"  output changed, old signatures: block refused ({res})")


if __name__ == '__main__':
    QSAVELightningRecoveryTest(__file__).main()
