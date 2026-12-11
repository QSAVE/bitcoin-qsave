#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE protective recovery: protective-redirection entry lifecycle.

Two regtest nodes at the mandatory stage, each with the same registered-route
registry in force:

- node 0 runs -qsaveprofile=regtest-recovery-v01 (the OP_RETURN carrier). A
  factorless in-scope spend is refused with qsave-recovery-record-missing: the
  spender is told to redirect the coin to recovery;
- node 1 runs the regtest default profile (regtest-qsave-default-v01, the
  paired carrier). The SAME raw transaction is refused there with the same
  reason: there is one mandatory path under every profile, and a coin without
  a second factor is redirected, never held back;
- a canonical protective-redirection transaction (the ENTRY record, and all
  value swept to the recognized recovery output) is accepted to the mempool
  and mined;
- an ordinary change output on the redirection path, a record split into
  other chunks, or a fee above the recovery caps, invalidates the transaction.

The record and template byte constructions here are a THIRD independent
implementation (after the C++ consensus code and the gen_profile_pins.py
generator).

The profile hashes with a registry in force. A registry adds the registered
route (proof system 8) to the profile and pins recovery route 1 to the
registered route's release verifier; the regtest default and the lanes
profile add the seed-proof lanes (proof systems 9 to 12) and the paired proof
transaction. The generator models all of it: the factor-registry hash, the
mandatory-factor-policy hash and the cost table id are derived by it for every
profile here. For the first two nodes the route 2 verifier id (and, under the
paired carrier, the carrier format id) are still taken from the node, as
before. For regtest-qsave-lanes-v01 nothing is read from the node
(ledger_from_nothing): every one of the sixteen deployment fields is computed
from the profile name, the heights and the registry artifact.
"""

import importlib.util
import os
import struct
from hashlib import sha256

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry
from test_framework.qsave_registered_spender import VERIFY_COST_128S, RegisteredSpender
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

MANDATORY_HEIGHT = 160
# The height at which advance registration ends in the registry every node of these tests is given
# (inclusive: a registration record counts when mined at or below it).
REGISTRY_CUTOFF = 150
DEFAULT_PROFILE_NAME = "regtest-qsave-default-v01"

QSAVE_COMMON_ARGS = [
    f"-qsaveoptionalheight=1",
    f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
    "-acceptnonstdtxn=1",
    "-datacarriersize=1000000",
    "-limitclustersize=1000",
]

# --- third-implementation byte helpers (mirrors record.cpp / template.cpp) ---

# Record/template version 2: no entry-attested slot, no route_commitment push.
RECORD_VERSION = 2
OP_DROP = 0x75
OP_2DROP = 0x6D
OP_IF = 0x63
OP_1 = 0x51
OP_ELSE = 0x67
OP_3 = 0x53
OP_5 = 0x55
OP_CHECKMULTISIGVERIFY = 0xAF
OP_CHECKMULTISIG = 0xAE
OP_ENDIF = 0x68


def th(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode()).digest()
    return sha256(t + t + msg).digest()


def u16le(v: int) -> bytes:
    return struct.pack("<H", v)


def u32le(v: int) -> bytes:
    return struct.pack("<I", v)


def s64le(v: int) -> bytes:
    return struct.pack("<q", v)


def push(data: bytes) -> bytes:
    assert 0 < len(data) <= 75
    return bytes([len(data)]) + data


def load_generator():
    """Import contrib/qsave-recovery/gen_profile_pins.py, the independent
    implementation of every profile encoding and content hash."""
    path = os.path.join(os.path.dirname(os.path.realpath(__file__)),
                        "..", "..", "contrib", "qsave-recovery", "gen_profile_pins.py")
    spec = importlib.util.spec_from_file_location("qsave_gen_profile_pins", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def registry_args(test, cutoff=REGISTRY_CUTOFF):
    """Write the test's registry (one SLH-DSA-SHA2-128s entry) and return the
    node arguments that put it in force. Every node of a test gets the same
    file and hash. -qsaveprofile=regtest-recovery-v01 needs one to load."""
    return RegisteredSpender.registry_args(test.options.tmpdir, cutoff)


def expected_route1_verifier_id(cutoff=REGISTRY_CUTOFF):
    """registered/lane.h LaneReleaseVerifierId for the registry of
    registry_args: TaggedHash("QSAVE/v1/registered-route/release-verifier-id",
    registry hash), the registry hash being TaggedHash("QSAVE/registry/v1",
    artifact). Hex, wire order."""
    artifact = make_registry(cutoff, parameter_set=SLH_DSA_SHA2_128S, verify_cost=VERIFY_COST_128S)
    return th("QSAVE/v1/registered-route/release-verifier-id", th("QSAVE/registry/v1", artifact)).hex()


def build_ledger_for_node(gen, node, *, profile_name="regtest-recovery-v01", cutoff=REGISTRY_CUTOFF,
                          pool_control_override=None):
    """The generator's ledger for the profile `node` runs with a registry in
    force, at this test's heights.

    The generator (contrib/qsave-recovery/gen_profile_pins.py) derives the
    registered lane from the registry artifact, which is built here: the
    registry hash, the lane's ids and cost rows, the height at which advance registration ends and the
    verifier of release route 1. For a node whose profile has the seed lanes
    it derives those too (the verifier id, the four shape ids, the four cost
    rows), so the factor-registry hash, the mandatory-factor-policy hash and
    the cost table id are computed, not read. The node is asked which proof
    systems it has, for the route 2 verifier id and, under the paired carrier,
    for the carrier format id (ledger_from_nothing reads none of these). The
    recovery-profile hash and the deployment-profile hash are computed by the
    generator from its own encoding of everything else (identifiers, heights,
    the pool control structure, the routes, the fee caps, the policy table),
    and assert_deployment_profile_matches compares them with the node."""
    info = node.getqsaveinfo()
    dp = info["deployment_profile"]
    routes = {r["route_number"]: r["verifier_id"] for r in node.getqsaverecoveryprofile()["routes"]}
    assert_equal(sorted(routes), [1, 2])
    artifact = make_registry(cutoff, parameter_set=SLH_DSA_SHA2_128S, verify_cost=VERIFY_COST_128S)
    fmt = bytes.fromhex(dp["carrier_format_id"]) if info["carrier_kind"] == "paired_proof_tx" else None
    systems = [ps["proof_system_id"] for ps in info["proof_systems"]]
    assert systems in ([8], [8, 9, 10, 11, 12]), systems
    return gen.build_ledger(optional_height=1, enforcement_height=MANDATORY_HEIGHT, profile_name=profile_name,
                            pool_control_override=pool_control_override, registry_artifact=artifact, carrier_format_id=fmt,
                            route1_verifier_id=gen.lane_release_verifier_id(gen.registry_artifact_hash(artifact)),
                            route2_verifier_id=bytes.fromhex(routes[2]), seed_lanes=systems != [8])


def ledger_from_nothing(gen, profile_name, cutoff=REGISTRY_CUTOFF):
    """The generator's ledger for a profile on the real lanes only (the
    registered lane, the four seed lanes, the paired proof transaction), from
    the profile name, this test's heights and the registry artifact. Nothing
    is read from a node."""
    artifact = make_registry(cutoff, parameter_set=SLH_DSA_SHA2_128S, verify_cost=VERIFY_COST_128S)
    return gen.build_ledger(optional_height=1, enforcement_height=MANDATORY_HEIGHT, profile_name=profile_name,
                            registry_artifact=artifact, seed_lanes=True,
                            carrier_format_id=gen.pair_carrier_format_id(profile_name),
                            route1_verifier_id=gen.lane_release_verifier_id(gen.registry_artifact_hash(artifact)),
                            route2_verifier_id=gen.seed_release_verifier_id())


def load_ledger(node, profile_name="regtest-recovery-v01", cutoff=REGISTRY_CUTOFF):
    """The ledger for THIS test's heights and registry (build_ledger_for_node).
    The deployment-profile hash commits to the heights and, through the
    registered route, to the registry, so the committed JSON (unit-test
    heights, no registry) does not apply."""
    return build_ledger_for_node(load_generator(), node, profile_name=profile_name, cutoff=cutoff)


DEPLOYMENT_FIELDS = [
    "profile_version", "optional_height", "enforcement_height", "watermark_cutoff_height",
    "scope_mode", "deployment_profile_hash", "post_quantum_native_registry_hash",
    "post_quantum_native_registry_entries", "automatic_factor_registry_hash",
    "mandatory_factor_policy_hash", "recovery_profile_hash", "carrier_format_id",
    "maximum_recovery_fee_rate", "maximum_recovery_absolute_fee",
    "consensus_cost_table_id", "test_vector_suite_id",
]


def assert_deployment_profile_matches(node, ledger):
    """The node reports exactly the deployment profile the independent
    generator computed, field by field (sixteen fields), and its native
    registry is empty."""
    got = node.getqsaveinfo()["deployment_profile"]
    want = ledger["deployment_profile"]
    for field in DEPLOYMENT_FIELDS:
        assert_equal(got[field], want[field])
    assert_equal(sorted(got.keys()), sorted(DEPLOYMENT_FIELDS))
    assert_equal(got["post_quantum_native_registry_entries"], 0)


def encode_source_descriptor(index, txid_hex, vout, amount, spk, base_type,
                             classification, path_kind, executed_path, coinbase):
    out = u32le(index)
    out += bytes.fromhex(txid_hex)[::-1]  # display -> wire order
    out += u32le(vout)
    out += s64le(amount)
    out += bytes([1 if coinbase else 0])
    out += bytes([base_type, classification, path_kind])
    out += u32le(len(spk)) + spk
    out += u32le(len(executed_path)) + executed_path
    return out


class EntryRecord:
    def __init__(self, ledger):
        self.network_id = bytes.fromhex(ledger["network_id"])
        self.activation_id = bytes.fromhex(ledger["activation_id"])
        reg = ledger["registry_hashes"]
        self.conditional_profile_hash = bytes.fromhex(reg["conditional_profile_hash"])
        self.automatic_factor_registry_hash = bytes.fromhex(reg["automatic_factor_registry_hash"])
        self.post_quantum_native_registry_hash = bytes.fromhex(reg["post_quantum_native_registry_hash"])
        self.recovery_profile_id = bytes.fromhex(ledger["recovery_profile_id"])
        self.recovery_profile_hash = bytes.fromhex(ledger["recovery_profile_hash"])
        self.recovery_policy_id = bytes.fromhex(ledger["recovery_policy_id"])
        self.recovery_nonce = th("QSAVE/recovery/test/functional-nonce/v1", b"")
        self.source_set_hash = b"\x00" * 32
        self.source_classification_hash = b"\x00" * 32
        self.recovery_id = b"\x00" * 32
        self.recovery_outputs_hash = b"\x00" * 32
        self.watermark = b"\x00" * 32

    def compute_recovery_id(self):
        pre = (self.network_id + self.activation_id + self.recovery_profile_id +
               self.recovery_policy_id + self.conditional_profile_hash +
               self.source_set_hash + self.source_classification_hash + self.recovery_nonce)
        self.recovery_id = th("PQRECOVERY/recovery-id/v1", pre)

    def preimage(self):
        return (u16le(RECORD_VERSION) + self.network_id + self.activation_id +
                self.conditional_profile_hash + self.automatic_factor_registry_hash +
                self.post_quantum_native_registry_hash + self.recovery_profile_id +
                self.recovery_profile_hash + self.recovery_policy_id +
                self.recovery_nonce + self.recovery_id + self.source_set_hash +
                self.source_classification_hash + self.recovery_outputs_hash +
                self.watermark)

    def encode(self):
        body = self.preimage()
        return body + th("PQRECOVERY/record-hash/v1", body)


def witness_script(ledger, record):
    keys = ledger["classical_groups"]["keys"]
    script = b""
    script += push(u16le(RECORD_VERSION)) + push(record.network_id) + bytes([OP_2DROP])
    script += push(record.activation_id) + push(record.recovery_profile_id) + bytes([OP_2DROP])
    script += push(record.recovery_policy_id) + push(record.recovery_id) + bytes([OP_2DROP])
    script += push(record.source_set_hash) + bytes([OP_DROP])
    script += bytes([OP_IF, OP_1, OP_ELSE, OP_3])
    for k in keys["recovery-pool"]:
        script += push(bytes.fromhex(k["pubkey33"]))
    script += bytes([OP_5, OP_CHECKMULTISIGVERIFY, OP_3])
    for k in keys["supervisor-pool"]:
        script += push(bytes.fromhex(k["pubkey33"]))
    script += bytes([OP_5, OP_CHECKMULTISIG, OP_ENDIF])
    return script


def p2wsh(script: bytes) -> bytes:
    return bytes([0x00, 0x20]) + sha256(script).digest()


def carrier_scripts(ledger, payload: bytes, chunk_size=400, kind=1):
    magic = bytes.fromhex(ledger["recovery_magic"])
    chunks = [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)]
    assert 1 <= len(chunks) <= 8
    return [CScript([OP_RETURN, magic + bytes([kind, i, len(chunks)]) + c])
            for i, c in enumerate(chunks)]


class QSAVERecoveryEntryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        registry = registry_args(self)
        self.extra_args = [
            QSAVE_COMMON_ARGS + registry + ["-qsaveprofile=regtest-recovery-v01"],
            # The regtest default profile (no -qsaveprofile): another profile, the paired carrier.
            QSAVE_COMMON_ARGS + registry,
        ]
        super().setup_network()

    def refused_everywhere(self, node, tx, reason):
        """Refused by the mempool and in a block, with `reason`; the tip does not move."""
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], reason)
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblockheader(tip)["mediantime"] + 1, txlist=[tx])
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), reason)
        assert_equal(node.getbestblockhash(), tip)

    def build_entry_tx(self, utxo, *, fee=2000, ordinary_output=False, chunk_size=400, wrong_outputs_hash=False,
                       cut_record=0):
        """A protective-redirection tx sweeping one MiniWallet P2TR utxo."""
        ledger = self.ledger
        record = EntryRecord(ledger)

        amount_sats = int(round(utxo["value"] * 100_000_000))
        spk = bytes(self.wallet._scriptPubKey)
        # MiniWallet default spends are P2TR script-path with the OP_TRUE leaf:
        # base_type P2TR(5), classification UNMIGRATED(0), path EXTRACTED(1).
        leaf_script = bytes(list(self.wallet._taproot_info.leaves.values())[0].script)
        desc = encode_source_descriptor(0, utxo["txid"], utxo["vout"], amount_sats,
                                        spk, 5, 0, 1, leaf_script,
                                        coinbase=utxo["coinbase"])
        record.source_set_hash = th("PQRECOVERY/source-set/v1", desc)
        record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes([0]))
        record.compute_recovery_id()

        script = witness_script(ledger, record)
        self.last_entry_script = script
        recovery_spk = p2wsh(script)

        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]))]
        sweep_value = amount_sats - fee
        if ordinary_output:
            sweep_value -= 5000
        tx.vout = [CTxOut(sweep_value, CScript(recovery_spk))]
        if ordinary_output:
            tx.vout.append(CTxOut(5000, CScript(spk)))

        # recovery_outputs_hash binds index/value/script of vout 0 only.
        pre = u32le(0) + s64le(sweep_value) + u32le(len(recovery_spk)) + recovery_spk
        record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", pre)
        if wrong_outputs_hash:
            record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", pre + b"\x00")

        encoded = record.encode()
        if cut_record:
            encoded = encoded[:-cut_record]
        for s in carrier_scripts(ledger, encoded, chunk_size=chunk_size):
            tx.vout.append(CTxOut(0, s))

        # MiniWallet P2TR OP_TRUE witness: [leaf script, control block].
        tx.wit.vtxinwit = [CTxInWitness()]
        leaf_info = list(self.wallet._taproot_info.leaves.values())[0]
        tx.wit.vtxinwit[0].scriptWitness.stack = [
            leaf_info.script,
            bytes([leaf_info.version | self.wallet._taproot_info.negflag]) +
            self.wallet._taproot_info.internal_pubkey,
        ]
        return tx

    def build_shaped_entry_tx(self, utxos, values):
        """A redirection in a form the rules refuse: every
        utxo in `utxos` an input, one record over all of them, and one recovery
        output of the record's script for each value in `values`."""
        ledger = self.ledger
        record = EntryRecord(ledger)
        spk = bytes(self.wallet._scriptPubKey)
        leaf_info = list(self.wallet._taproot_info.leaves.values())[0]
        descs = b"".join(
            encode_source_descriptor(i, u["txid"], u["vout"], int(round(u["value"] * 100_000_000)), spk, 5, 0, 1,
                                     bytes(leaf_info.script), coinbase=u["coinbase"])
            for i, u in enumerate(utxos))
        record.source_set_hash = th("PQRECOVERY/source-set/v1", descs)
        record.source_classification_hash = th("PQRECOVERY/source-classification/v1", bytes(len(utxos)))
        record.compute_recovery_id()
        recovery_spk = p2wsh(witness_script(ledger, record))
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"])) for u in utxos]
        tx.vout = [CTxOut(v, CScript(recovery_spk)) for v in values]
        pre = b"".join(u32le(i) + s64le(v) + u32le(len(recovery_spk)) + recovery_spk for i, v in enumerate(values))
        record.recovery_outputs_hash = th("PQRECOVERY/recovery-outputs/v1", pre)
        for s in carrier_scripts(ledger, record.encode()):
            tx.vout.append(CTxOut(0, s))
        for _ in utxos:
            w = CTxInWitness()
            w.scriptWitness.stack = [
                leaf_info.script,
                bytes([leaf_info.version | self.wallet._taproot_info.negflag]) + self.wallet._taproot_info.internal_pubkey,
            ]
            tx.wit.vtxinwit.append(w)
        return tx

    def run_shape_cases(self, node, stage):
        """One recovery output for
        each input, and for one input exactly one. The other forms are each refused by the
        mempool and in a block."""
        self.log.info(f"{stage}: a redirection of one coin has one recovery output; two coins do not share one")
        a, b = self.wallet.get_utxo(), self.wallet.get_utxo()
        sat = lambda u: int(round(u["value"] * 100_000_000))
        fee = 2000
        self.log.info("  the coin cut into 20 recovery outputs")
        piece = (sat(a) - fee) // 20
        self.refused_everywhere(node, self.build_shaped_entry_tx([a], [piece] * 20), "qsave-recovery-entry-output-count")
        self.log.info("  two recovery outputs")
        half = (sat(a) - fee) // 2
        self.refused_everywhere(node, self.build_shaped_entry_tx([a], [half, half]), "qsave-recovery-entry-output-count")
        self.log.info("  a second recovery output of zero value, and one of 546 satoshis")
        self.refused_everywhere(node, self.build_shaped_entry_tx([a], [sat(a) - fee, 0]), "qsave-recovery-entry-output-count")
        self.refused_everywhere(node, self.build_shaped_entry_tx([a], [sat(a) - fee - 546, 546]), "qsave-recovery-entry-output-count")
        # With two inputs each has its own recovery output, of a script that
        # names that one source (feature_qsave_recovery_many.py). The script
        # of the whole source set, which this builder uses, is then the
        # recovery output of neither input.
        self.log.info("  two inputs into one recovery output of the whole source set")
        self.refused_everywhere(node, self.build_shaped_entry_tx([a, b], [sat(a) + sat(b) - fee]), "qsave-recovery-forbidden-output")
        self.log.info("  two inputs into two recovery outputs of that one script")
        self.refused_everywhere(node, self.build_shaped_entry_tx([a, b], [sat(a) - fee, sat(b)]), "qsave-recovery-forbidden-output")
        self.log.info("  one input and one recovery output, by the same builder: accepted")
        one = self.build_shaped_entry_tx([a], [sat(a) - fee])
        assert_equal(node.testmempoolaccept([one.serialize().hex()])[0]["allowed"], True)

    def run_test(self):
        node0, node1 = self.nodes
        self.ledger = load_ledger(node0)
        self.wallet = MiniWallet(node0)

        self.log.info("Both nodes report the deployment profile the generator computes for them")
        assert_equal(node0.getqsaveinfo()["carrier_kind"], "op_return")
        assert_equal(node1.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        assert_equal(node0.getqsaveinfo()["deployment_profile"]["watermark_cutoff_height"], REGISTRY_CUTOFF)
        assert_deployment_profile_matches(node0, self.ledger)
        assert_deployment_profile_matches(node1, load_ledger(node1, DEFAULT_PROFILE_NAME))
        # Release route 1 is verified by the registered route's release verifier, on both.
        for node in (node0, node1):
            assert_equal(node.getqsaverecoveryprofile()["routes"][0]["verifier_id"], expected_route1_verifier_id())
        self.log.info("regtest-qsave-lanes-v01: the generator's ledger, with nothing read from the node")
        gen = load_generator()
        lanes_name = "regtest-qsave-lanes-v01"
        lanes_ledger = ledger_from_nothing(gen, lanes_name)
        default_hash = node1.getqsaveinfo()["deployment_profile"]["deployment_profile_hash"]
        self.restart_node(1, extra_args=self.extra_args[1] + [f"-qsaveprofile={lanes_name}"])
        assert_equal([ps["proof_system_id"] for ps in node1.getqsaveinfo()["proof_systems"]], [8, 9, 10, 11, 12])
        assert_equal(node1.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        assert_deployment_profile_matches(node1, lanes_ledger)
        routes = {r["route_number"]: r["verifier_id"] for r in node1.getqsaverecoveryprofile()["routes"]}
        assert_equal(routes[1], expected_route1_verifier_id())
        assert_equal(routes[2], gen.seed_release_verifier_id().hex())
        assert_equal(bytes.fromhex(node1.getqsaveinfo()["cost_table_id"])[::-1].hex(),
                     lanes_ledger["deployment_profile"]["consensus_cost_table_id"])
        assert lanes_ledger["deployment_profile"]["deployment_profile_hash"] != default_hash
        # The same derivation gives the regtest default's profile (it has the same lanes), from its own name.
        self.restart_node(1, extra_args=self.extra_args[1])
        assert_deployment_profile_matches(node1, ledger_from_nothing(gen, DEFAULT_PROFILE_NAME))
        self.connect_nodes(0, 1)
        # Different profile names are different deployments.
        assert node0.getqsaveinfo()["deployment_profile"]["deployment_profile_hash"] != \
            node1.getqsaveinfo()["deployment_profile"]["deployment_profile_hash"]
        # The cost-table id is the content hash (wire order; RPC cost_table_id is display order).
        assert_equal(bytes.fromhex(node0.getqsaveinfo()["cost_table_id"])[::-1].hex(),
                     self.ledger["deployment_profile"]["consensus_cost_table_id"])

        self.log.info("The optional stage: an entry record that is carried is checked")
        self.generate(self.wallet, 20)
        self.generate(node0, 101)
        assert node0.getblockcount() < MANDATORY_HEIGHT - 10
        info = node0.getqsaveinfo()
        assert_equal(info["optional_spend_active"], True)
        self.log.info("  a factorless spend with no record is still an ordinary transaction")
        plain = self.wallet.create_self_transfer()
        assert_equal(node0.testmempoolaccept([plain["hex"]])[0]["allowed"], True)
        self.disconnect_nodes(0, 1)  # node 1 has another profile; node 0's entries are node 0's business
        early = self.wallet.get_utxo()
        self.log.info("  a record cut short")
        self.refused_everywhere(node0, self.build_entry_tx(early, cut_record=7), "malformed-qsave-recovery-record")
        self.log.info("  a record whose outputs hash is not that of the outputs")
        self.refused_everywhere(node0, self.build_entry_tx(early, wrong_outputs_hash=True), "qsave-recovery-record-binding-mismatch")
        self.log.info("  an ordinary output beside the recovery output")
        self.refused_everywhere(node0, self.build_entry_tx(early, ordinary_output=True), "qsave-recovery-forbidden-output")
        self.log.info("  another split of the record")
        self.refused_everywhere(node0, self.build_entry_tx(early, chunk_size=100), "qsave-carrier-layout-noncanonical")
        self.log.info("  a fee above the cap")
        self.refused_everywhere(node0, self.build_entry_tx(early, fee=150000), "qsave-recovery-fee-exceeded")
        self.run_shape_cases(node0, "the optional stage")
        self.log.info("  the well-formed redirection is accepted and mined below the mandatory height")
        good = self.build_entry_tx(early)
        good_script = self.last_entry_script
        assert_equal(node0.testmempoolaccept([good.serialize().hex()])[0]["allowed"], True)
        good_txid = node0.sendrawtransaction(good.serialize().hex())
        mined_in = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert good_txid in node0.getblock(mined_in)["tx"]
        assert node0.getblockcount() < MANDATORY_HEIGHT
        # Its output is a recovery output: spending it with no release record is refused in this stage too.
        steal = CTransaction()
        steal.vin = [CTxIn(COutPoint(int(good_txid, 16), 0))]
        steal.vout = [CTxOut(good.vout[0].nValue - 1000, CScript(bytes(self.wallet._scriptPubKey)))]
        steal.wit.vtxinwit = [CTxInWitness()]
        steal.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", good_script]
        self.refused_everywhere(node0, steal, "qsave-release-record-missing")
        self.connect_nodes(0, 1)
        self.sync_blocks()

        self.log.info("Mature coins past the mandatory height on both nodes")
        self.generate(node0, MANDATORY_HEIGHT + 40 - node0.getblockcount())
        assert node0.getblockcount() > MANDATORY_HEIGHT

        self.log.info("Under either profile an ordinary factorless spend is told to redirect")
        ordinary = self.wallet.create_self_transfer()
        res0 = node0.testmempoolaccept([ordinary["hex"]])[0]
        assert_equal(res0["allowed"], False)
        assert_equal(res0["reject-reason"], "qsave-recovery-record-missing")
        res1 = node1.testmempoolaccept([ordinary["hex"]])[0]
        assert_equal(res1["allowed"], False)
        # The same reason under every profile: there is one mandatory path.
        assert_equal(res1["reject-reason"], "qsave-recovery-record-missing")

        self.log.info("Disconnect the other-profile node before mining entries")
        self.disconnect_nodes(0, 1)

        self.log.info("A canonical protective-redirection entry is accepted and mined")
        utxo = self.wallet.get_utxo()
        entry = self.build_entry_tx(utxo)
        res = node0.testmempoolaccept([entry.serialize().hex()])[0]
        assert_equal(res["allowed"], True)
        entry_txid = node0.sendrawtransaction(entry.serialize().hex())
        block_hash = self.generate(node0, 1, sync_fun=self.no_op)[0]
        assert entry_txid in node0.getblock(block_hash)["tx"]

        self.log.info("An ordinary change output on the redirection path is rejected")
        utxo2 = self.wallet.get_utxo()
        bad = self.build_entry_tx(utxo2, ordinary_output=True)
        res = node0.testmempoolaccept([bad.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-recovery-forbidden-output")

        self.log.info("The same entry record split into different carrier chunks is rejected")
        resplit = self.build_entry_tx(utxo2, chunk_size=100)
        res = node0.testmempoolaccept([resplit.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-carrier-layout-noncanonical")

        self.log.info("A fee above the recovery absolute cap is rejected")
        greedy = self.build_entry_tx(utxo2, fee=150000)
        res = node0.testmempoolaccept([greedy.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-recovery-fee-exceeded")

        self.run_shape_cases(node0, "the mandatory stage")


if __name__ == "__main__":
    QSAVERecoveryEntryTest(__file__).main()
