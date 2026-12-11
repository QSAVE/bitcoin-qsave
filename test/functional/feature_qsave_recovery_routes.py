#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE protective recovery: the two release routes (regtest).

One node on -qsaveprofile=regtest-recovery-v01 with the paired proof
transaction as carrier and a registered-route registry in force.

Route 1 (the pre-committed route), full lifecycle with the real verifier: a
registered P2WPKH coin of the public BIP39 test mnemonic is redirected to
recovery and released by an SLH-DSA-SHA2-128s signature over the exact release
transaction, by the key registered for the SOURCE coin. The node takes the
commitment to expect from its anchor index.

Authority binding is enforced, and each case below is a hard refusal
(qsave-release-proof-invalid), by the mempool and by a block:
- a registration that was never mined (an authority the claimant made up);
- a registration mined after advance registration ends;
- the key registered for another address, signing the right message;
- a factor made for one destination, presented with another destination.
The owner chooses the destination: there is no destination proof. The
accepted release pays an address of no relation to the seed.

The removal of the entry-attested route: there are
two routes, 1 pre-committed and 2 release-proved; a version-1 entry carrying
the entry-attested slot is rejected; route ordinal 3 does not exist; the
removed route's artifact is not accepted under ordinal 2.

Route 2 here: refusals only. An accepted release by route 2 (the seed proof)
is in feature_qsave_release_factors.py.
"""
from feature_qsave_recovery_entry import (
    MANDATORY_HEIGHT,
    QSAVE_COMMON_ARGS,
    REGISTRY_CUTOFF,
    EntryRecord,
    carrier_scripts,
    encode_source_descriptor,
    load_ledger,
    p2wsh,
    registry_args,
    s64le,
    th,
    u16le,
    u32le,
    witness_script,
)
from feature_qsave_recovery_release import (
    BAD_PROOF,
    RELEASE_FEE,
    RegisteredOwner,
    accept_package,
    refused_everywhere,
    release_item_messages,
    release_tx,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet


def legacy_v1_entry_body(record, slot: bytes) -> bytes:
    """The REMOVED version-1 ENTRY body: version 1, the fourteen fields, the
    entry-attested destination slot, then the record hash over all of it."""
    body = u16le(1) + record.preimage()[2:] + slot
    return body + th("PQRECOVERY/record-hash/v1", body)


def legacy_v1_witness_script(v2_script: bytes, slot: bytes) -> bytes:
    """The REMOVED version-1 script layout: version push 1, and the last
    metadata group `PUSH32(source_set_hash) PUSH32(route_commitment) OP_2DROP`
    in place of `PUSH32(source_set_hash) OP_DROP`."""
    assert v2_script[0:3] == bytes([0x02, 0x02, 0x00])
    cut = 37 + 2 * 67 + 33  # offset of OP_DROP after source_set_hash
    assert v2_script[cut] == 0x75
    return bytes([0x02, 0x01, 0x00]) + v2_script[3:cut] + bytes([0x20]) + slot + bytes([0x6D]) + v2_script[cut + 1:]


class QSAVERecoveryRoutesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.rpc_timeout = 600

    def setup_network(self):
        self.extra_args = [QSAVE_COMMON_ARGS + registry_args(self) +
                           ["-qsaveprofile=regtest-recovery-v01", "-qsavecarrierkind=pair"]]
        super().setup_network()

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def legacy_v1_entry(self, slot):
        """The REMOVED version-1 entry over a fresh MiniWallet coin: the record
        with the entry-attested slot holding `slot`, the script with the
        route_commitment push. Not submitted."""
        utxo = self.wallet.get_utxo()
        amount_sats = int(round(utxo["value"] * 100_000_000))
        spk = bytes(self.wallet._scriptPubKey)
        leaf_info = list(self.wallet._taproot_info.leaves.values())[0]
        desc = encode_source_descriptor(0, utxo["txid"], utxo["vout"], amount_sats,
                                        spk, 5, 0, 1, bytes(leaf_info.script),
                                        coinbase=utxo["coinbase"])
        record = EntryRecord(self.ledger)
        record.recovery_nonce = th("QSAVE/recovery/test/routes-nonce/v1",
                                   bytes([utxo["vout"]]) + spk)
        record.source_set_hash = th("PQRECOVERY/source-set/v1", desc)
        record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([0]))
        record.compute_recovery_id()
        rspk = p2wsh(legacy_v1_witness_script(witness_script(self.ledger, record), slot))
        entry = CTransaction()
        entry.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]))]
        sweep = amount_sats - 2000
        entry.vout = [CTxOut(sweep, CScript(rspk))]
        pre = u32le(0) + s64le(sweep) + u32le(len(rspk)) + rspk
        record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", pre)
        for s in carrier_scripts(self.ledger, legacy_v1_entry_body(record, slot)):
            entry.vout.append(CTxOut(0, s))
        entry.wit.vtxinwit = [CTxInWitness()]
        entry.wit.vtxinwit[0].scriptWitness.stack = [
            leaf_info.script,
            bytes([leaf_info.version | self.wallet._taproot_info.negflag]) +
            self.wallet._taproot_info.internal_pubkey,
        ]
        return entry

    # ------------------------------------------------------------------
    def run_test(self):
        node = self.nodes[0]
        self.ledger = load_ledger(node)
        self.wallet = MiniWallet(node)
        self.owner = owner = RegisteredOwner(self, node, self.ledger, self.wallet)

        self.log.info("Three test addresses: 0 registered before advance registration ends, 1 never, 2 after it ends")
        self.generate(self.wallet, 30)
        self.generate(node, 101)
        self.regs = regs = {i: owner.registration(i) for i in (0, 1, 2)}
        self.outpoints = {0: owner.fund(regs[0], 2), 1: owner.fund(regs[1], 1), 2: owner.fund(regs[2], 1)}
        owner.anchor([regs[0]])
        self.generate(node, REGISTRY_CUTOFF - node.getblockcount())
        # Address 2's record is mined in the first block after advance registration ends.
        self.generateblock(node, output=self.wallet.get_address(),
                           transactions=[owner.rs.record_tx_hex(self.wallet, [regs[2]])])
        assert_equal(node.getblockcount(), REGISTRY_CUTOFF + 1)
        self.generate(node, MANDATORY_HEIGHT + 40 - node.getblockcount())
        assert node.getblockcount() > MANDATORY_HEIGHT
        assert_equal(node.getqsaveanchor(regs[0]["record"])["anchored"], True)
        assert_equal(node.getqsaveanchor(regs[1]["record"])["anchored"], False)

        self.run_route1()
        self.run_removed_entry_attested_route()

    def nonce(self, label):
        return th("QSAVE/recovery/test/routes-nonce/v1", label)

    # ------------------------------------------------------------------
    def run_route1(self):
        self.log.info("Route 1 (pre-committed): full lifecycle entry -> redirect -> release")
        node, owner, regs = self.nodes[0], self.owner, self.regs
        coins = {
            0: owner.redirect(regs[0], self.outpoints[0][0], self.nonce(b"0")),
            1: owner.redirect(regs[1], self.outpoints[1][0], self.nonce(b"1")),
            2: owner.redirect(regs[2], self.outpoints[2][0], self.nonce(b"2")),
        }
        self.generate(node, 1)
        for c in coins.values():
            assert node.gettxout(c["txid"], 0) is not None
        dest = bytes([0x00, 0x14]) + bytes([0xB1]) * 20  # no relation to the seed (no destination proof)
        value = coins[0]["value"] - RELEASE_FEE

        happy = owner.release(coins[0], dest, value)

        self.log.info("Authority: a registration that was never mined")
        # The owner of address 1 signs the right message with the key of a
        # registration the chain does not hold: the node has no commitment for it.
        refused_everywhere(node, owner.release(coins[1], dest, value), BAD_PROOF)

        self.log.info("Authority: a registration mined after advance registration ends")
        refused_everywhere(node, owner.release(coins[2], dest, value), BAD_PROOF)

        self.log.info("Authority: the key registered for address 0, for the output that came from address 1")
        refused_everywhere(node, owner.release(coins[1], dest, value, reg=regs[0]), BAD_PROOF)

        self.log.info("Authority: a factor made for one destination, presented with another")
        factor = happy[1].wit.vtxinwit[0].scriptWitness.stack[0][len(bytes.fromhex(self.ledger["recovery_magic"])) + 1:]
        foreign = bytes([0x00, 0x14]) + bytes([0xEE]) * 20
        refused_everywhere(node, owner.release(coins[0], foreign, value, factor=factor), BAD_PROOF)

        self.log.info("A release whose factor is one byte")
        refused_everywhere(node, owner.release(coins[0], dest, value, factor=b"\x00"), BAD_PROOF)

        # Happy path last: broadcast + mine + confirm (consumes the output).
        accept_package(self, node, happy)
        assert_equal(node.gettxout(coins[0]["txid"], 0), None)
        assert_equal(node.gettxout(happy[0].txid_hex, 0)["scriptPubKey"]["hex"], dest.hex())
        self.log.info("lifecycle confirmed in block: route 1 pre-committed release")
        for i in (1, 2):
            assert node.gettxout(coins[i]["txid"], 0) is not None  # still in recovery

    # ------------------------------------------------------------------
    def run_removed_entry_attested_route(self):
        self.log.info("The entry-attested route and its entry slot are removed")
        node, owner = self.nodes[0], self.owner

        # An entry in the removed version-1 layout is rejected, whether its
        # entry-attested slot is zero or names a destination.
        for slot in (b"\x00" * 32, th("QSAVE/recovery/test/self-chosen-destination/v1", b"")):
            legacy = self.legacy_v1_entry(slot)
            res = node.testmempoolaccept([legacy.serialize().hex()])[0]
            assert_equal(res["allowed"], False)
            assert_equal(res["reject-reason"], "malformed-qsave-recovery-record")

        coin = owner.redirect(self.regs[0], self.outpoints[0][1], self.nonce(b"removed"))
        self.generate(node, 1)
        dest = bytes([0x00, 0x14]) + bytes([0xC2]) * 20
        value = coin["value"] - RELEASE_FEE

        self.log.info("Route ordinal 3 does not exist (the factor is the owner's, for that very transaction)")
        refused_everywhere(node, owner.release(coin, dest, value, route=3), "malformed-qsave-recovery-record")

        self.log.info("Ordinal 2 is release-proved: the removed route's artifact is not accepted")
        cx = th("QSAVE/recovery/test/route2-cx/v1", b"voluntary")
        tx, items = release_tx(self.ledger, [coin], 2, [(dest, value)])
        message = release_item_messages(self.ledger, [coin], 2, [(dest, value)], tx, items)[0]
        secret = th("QSAVE/recovery/mock/route2-secret/v1", b"")
        stale = cx + th("QSAVE/recovery/mock/route2-pok/v1", secret + cx + message)
        refused_everywhere(node, owner.release(coin, dest, value, route=2, factor=stale), BAD_PROOF)
        self.log.info("Ordinal 2 does not take the route-1 factor")
        refused_everywhere(node, owner.release(coin, dest, value, route=2), BAD_PROOF)

        self.log.info("The same output releases under route 1")
        accept_package(self, node, owner.release(coin, dest, value))
        assert_equal(node.gettxout(coin["txid"], 0), None)


if __name__ == "__main__":
    QSAVERecoveryRoutesTest(__file__).main()
