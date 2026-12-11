#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE recovery pool on regtest: the switches and the other structures, through a node.

PROVISIONAL. Nothing here is fixed and it may change: every switch below is a value of the
pool's control structure that is off by default, and the thresholds, delays,
counts and the SLH-DSA parameter set (SLH-DSA-SHA2-128s) are test choices.

One run is one scenario (--scenario), because a scenario is a control
structure and a control structure is a profile:

  fixa-cert       captured-veto fix A, certificate variant
  fixa-recorded   fix A, recorded variant: a removal from a height; a restart;
                  a reorganisation across the removal
  fixa-majority   fix A, recorded: a captured majority removes the honest
                  holders and a captured group's release completes. PERMITTED
                  BY DESIGN under option A; this scenario asserts that it is
  fixc            fix C: a veto lapses unless confirmed; a restart and a
                  reorganisation with vetoed outputs; a veto evicted from the
                  mempool when it becomes too late
  two-holders     option B: a veto needs two holders
  reserve         the reserve output and the finality certificate
  owner-on        the owner's release of a pending output, switch on
  owner-c         the owner's take-back, under the control structure a shipping profile
                  takes (option C, owner beats pending): the owner takes back
                  a pending output and a vetoed one; a spender without the
                  factor is refused; after the completion the owner is too
                  late for what left and still releases the reserve part; a
                  confirmed veto and a lapsed veto behave as under fixc.
                  --carrier=pair. With --lanes-profile the node runs
                  regtest-qsave-lanes-v01 and one pending output is taken
                  back by seed proof.
  owner-off       the same, switch off (the default)
                  (in both the owner releases by route 1 with a real SLH-DSA
                  factor; see "The owner's release" below)
  three-of-five   structure (ii): 3 of 5 in each of two groups, levels as (i)
  draft           structure (iii): 3 of 5 from each of two groups, both
                  required, no delay, no veto holder
  rate            the rate limit, with two completions in one block
  split           one recovery output divided between two or more claimants
                  (a version 4 claim certificate; two Lightning channel
                  partners), under the control structure a shipping profile
                  takes (option C, owner beats pending): 60/40 between two;
                  three claimants; a list that sums wrong, a destination
                  listed twice and a destination of zero value refused; a
                  completion that divides differently refused; a pending
                  two-destination release taken back by the owner; a veto
                  confirmed, and a veto that lapses, whose fee the last
                  destination pays. Every satoshi is accounted for at each
                  step. --carrier=pair.
  split-draft     the same division at a level that pays at once (the draft
                  structure): the release itself pays three claimants and
                  then the reserve

Like feature_qsave_pool_walk.py (whose builders this file extends) everything
is a second implementation, in Python, of the encodings in
src/consensus/qsave/recovery; keys and Profile S signatures come from the test
tool qsave-keyholder. Each refusal is checked by the mempool and by a block.
--carrier and --default-policy are as in the walk.

Every node runs -qsaveprofile=regtest-recovery-v01 with a registered-route
registry in force (that profile does not load without one); the profile hashes
are compared as in the walk.

The owner's release (owner-on, owner-off). The coins of these two scenarios
are registered P2WPKH coins of the public BIP39 test mnemonic, redirected to
recovery by a factorless spend. The owner releases by route 1: an
SLH-DSA-SHA2-128s signature, by the key registered for the source coin, over
the exact release transaction.
  --carrier=pair      the factor travels in the proof transaction's witness.
                      The whole scenario runs: the owner's release of the
                      recovery output is accepted; on a pending output it is
                      refused with the switch off, and with the switch on a
                      wrong factor is refused and the right one accepted.
  --carrier=opreturn  a release record is at most 8 chunks of 400 bytes and
                      the factor is over 8,000 bytes: the owner's release
                      carrying its factor is refused by the carrier rule, so
                      no release by a route is accepted under this carrier.
                      What is left of the switch is asserted with a release
                      that has no factor: with the switch off it is refused
                      as qsave-pending-owner-path-disabled, with the switch
                      on it passes that rule and is refused for its missing
                      factor.
"""

import hashlib

from feature_qsave_recovery_entry import (
    MANDATORY_HEIGHT,
    assert_deployment_profile_matches,
    build_ledger_for_node,
    p2wsh,
    th,
    u16le,
    u32le,
)
from feature_qsave_recovery_release import (
    RegisteredOwner,
    encode_release_record,
    release_message,
    release_record_binding,
    release_tx_digest,
)
from feature_qsave_pool_walk import (
    CHALLENGE,
    KIND_PENDING,
    KIND_RECOVERY,
    KIND_RESERVE,
    KIND_VETOED,
    PURPOSE_RELEASE,
    PURPOSE_VETO,
    RECORD_CLAIM_CERT,
    RECORD_VETO,
    RESERVE_BPS,
    ROLE_VETO,
    Holder,
    QSAVEPoolWalkTest,
    certificate_hash,
    destination_list_hash,
    encode_certificate,
    encode_pool_auth,
    level_selectors,
    record_carriers,
    template_script,
)
from test_framework.address import ADDRESS_BCRT1_UNSPENDABLE
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.qsave_factor import FAMILY, factor_tool
from test_framework.script import CScript
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

RECORD_RELEASE, RECORD_REMOVAL, RECORD_RELEASE_ARTIFACT = 2, 7, 8
PURPOSE_VETO_CONFIRM = 3
RESERVE_BLOCKS = 36  # evidence class 3 of the regtest policy table
DELAY_PRIMARY, DELAY_BACKUP = 4, 9
FIX_CERT, FIX_LAPSE, FIX_TWO, FIX_RECORDED = 1, 2, 4, 8
# What the node answers to a release record of more than 8 chunks (OP_RETURN carrier).
OVERSIZE_RELEASE_RECORD = "malformed-qsave-recovery-record"
SCENARIOS = ["fixa-cert", "fixa-recorded", "fixa-majority", "fixc", "two-holders", "reserve", "owner-on", "owner-off", "owner-c",
             "three-of-five", "draft", "rate", "split", "split-draft"]


class QSAVEPoolSwitchesTest(QSAVEPoolWalkTest):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--scenario", dest="scenario", default="fixa-cert", choices=SCENARIOS)
        parser.add_argument("--lanes-profile", dest="lanes_profile", action="store_true",
                            help="owner-c only, with --carrier=pair: run on -qsaveprofile=regtest-qsave-lanes-v01, a shipping "
                                 "profile (its fixed values, the seed lanes), and release one pending output by seed proof")

    def build_control(self, tool):
        sc = self.options.scenario
        if self.options.lanes_profile:
            assert sc == "owner-c" and self.options.carrier == "pair", "--lanes-profile is for --scenario=owner-c --carrier=pair"
            self.profile_name = "regtest-qsave-lanes-v01"
        big = sc in ("three-of-five", "draft", "split-draft")
        n, m = (5, 3) if big else (3, 2)
        n_veto = 5 if sc.startswith("fixa") else 0 if sc in ("draft", "split-draft") else 3
        self.primary = [Holder(tool, "keyholder", i, f"qsave-pool-primary-{i}") for i in range(n)]
        self.backup = [Holder(tool, "keyholder", i, f"qsave-pool-backup-{i}") for i in range(n)]
        self.veto = [Holder(tool, "veto", i, f"qsave-pool-veto-{i}") for i in range(n_veto)]
        levels = ([{"groups": [0, 1], "delay_blocks": 0}] if sc in ("draft", "split-draft") else
                  [{"groups": [0], "delay_blocks": DELAY_PRIMARY}, {"groups": [1], "delay_blocks": DELAY_BACKUP}])
        c = {
            "pq_entry": self.gen.POOL_PQ_ENTRY,
            "groups": [{"threshold": m, "members": [h.member() for h in self.primary]},
                       {"threshold": m, "members": [h.member() for h in self.backup]}],
            "levels": levels,
            "veto_holders": [h.member() for h in self.veto],
            "veto_fix": 0, "veto_confirm_blocks": 0, "min_veto_holders": 0, "removal_effect_delay_blocks": 0,
            "owner_beats_pending": 0,
            "profile_change_enabled": 0, "profile_change_groups": [], "profile_change_delay_blocks": 0,
            "rate_limit_sats": 0, "rate_window_blocks": 0,
        }
        if sc == "fixa-cert":
            c.update(veto_fix=FIX_CERT, min_veto_holders=3)
        elif sc in ("fixa-recorded", "fixa-majority"):
            c.update(veto_fix=FIX_RECORDED, min_veto_holders=3, removal_effect_delay_blocks=3)
        elif sc == "fixc":
            c.update(veto_fix=FIX_LAPSE, veto_confirm_blocks=5)
        elif sc == "two-holders":
            c.update(veto_fix=FIX_TWO)
        elif sc == "owner-on":
            c.update(owner_beats_pending=1)
        elif sc in ("owner-c", "split"):
            # What a shipping profile takes: the
            # confirmed veto and no other veto option, and owner beats pending.
            c.update(veto_fix=FIX_LAPSE, veto_confirm_blocks=5, owner_beats_pending=1)
        elif sc == "rate":
            # A coin here is just under 50 BTC (or 25); a completion takes
            # 90% of it out of the pool. 60 BTC in any 6 blocks.
            c.update(rate_limit_sats=60 * 100_000_000, rate_window_blocks=6)
        self.control = c
        self.log.info(f"Scenario {sc}: {n_veto} veto holders, groups {m} of {n}, veto_fix {c['veto_fix']}")

    # ---- builders ----------------------------------------------------------

    def fee_for(self, n_pq):
        """Enough for the relay floor of a transaction with n_pq Profile S signatures."""
        return (2300 if self.pair else 9000) * n_pq + 3000

    def tip_height(self):
        return self.nodes[0].getblockcount()

    def mine_empty(self, n):
        for _ in range(n):
            self.generateblock(self.nodes[0], output=ADDRESS_BCRT1_UNSPENDABLE, transactions=[])

    def removal(self, holder, signers, not_after):
        ledger = self.ledger
        message = th("PQRECOVERY/veto-holder-removal/v1",
                     bytes.fromhex(ledger["network_id"]) + bytes.fromhex(ledger["activation_id"]) +
                     bytes.fromhex(ledger["recovery_profile_hash"]) + bytes([holder]) +
                     bytes.fromhex(self.veto[holder].pq_key_hash) + u32le(not_after))
        return {"holder": holder, "not_after": not_after,
                "sigs": [(s,) + self.veto[s].pq_sign("sign-veto", self.control_hex, message) for s in signers]}

    @staticmethod
    def encode_removals(removals):
        """pool.cpp EncodeRemovals."""
        out = bytes([1, len(removals)])
        for r in sorted(removals, key=lambda r: r["holder"]):
            out += bytes([r["holder"]]) + u32le(r["not_after"]) + bytes([len(r["sigs"])])
            for member, pk, sig in r["sigs"]:
                out += bytes([member]) + u16le(len(pk)) + pk + u32le(len(sig)) + sig
        return out

    def carry_removal(self, tx, payload):
        if not self.pair:
            for s in record_carriers(self.ledger, RECORD_REMOVAL, payload):
                tx.vout.append(CTxOut(0, s))
        else:  # the second witness item, after the authorization
            self.pending_witness[id(tx)].append(bytes.fromhex(self.ledger["recovery_magic"]) + bytes([RECORD_REMOVAL]) + payload)

    def release(self, coin, level, destination, *, seats=None, pq_seats=None, excluded=0, removals=None, cert_kind=0,
                disposition=0, reserve=None, with_auth=True, split=None, tamper=None, completion_fee=400):
        """A release on evidence of a held coin (RECOVERY or RESERVE) at `level`.
        seats: for each group of the level, the members who sign (default: the first `threshold`).
        split: [(script, weight), ...], two or more: a version 4 certificate that divides what the
        destinations receive by those weights (the last takes what is left; `destination` is unused).
        tamper: a function of the list [(amount, script), ...] returning the list the certificate carries."""
        ledger, control, record = self.ledger, self.control, coin["record"]
        lv = control["levels"][level]
        delayed = lv["delay_blocks"] > 0
        seats = seats or [tuple(range(control["groups"][g]["threshold"])) for g in lv["groups"]]
        pq_seats = pq_seats or seats
        value = coin["value"]
        finality = cert_kind == 1
        if reserve is None:
            reserve = 0 if finality else value * RESERVE_BPS // 10000
        n_pq = sum(len(s) for s in pq_seats) + sum(len(r["sigs"]) for r in removals or [])
        claimant = value - reserve - self.fee_for(n_pq)
        destination_amount = claimant - completion_fee if delayed else claimant
        claim_hash = th("QSAVE/recovery/test/claim/v1", coin["txid"].encode())
        held = coin["meta"]
        destinations = None
        if split:
            total_weight = sum(w for _, w in split)
            amounts = [destination_amount * w // total_weight for _, w in split[:-1]]
            amounts.append(destination_amount - sum(amounts))
            destinations = [(a, script) for a, (script, _) in zip(amounts, split)]
            if tamper:
                destinations = tamper(destinations)
        pmeta = {"kind": KIND_PENDING, "level": level, "origin_kind": held["kind"],
                 "origin_evidence_class": held.get("evidence_class", 0), "origin_claim_hash": held.get("claim_hash", bytes(32)),
                 "destination_hash": destination_list_hash(destinations) if split else hashlib.sha256(destination).digest(),
                 "destination_amount": destination_amount, "list": bool(split),
                 "claim_hash": claim_hash, "excluded_veto": excluded, "reserve_amount": reserve, "reserve_class": 3}
        pending_script = template_script(control, record, pmeta)
        rmeta = {"kind": KIND_RESERVE, "evidence_class": 3, "claim_hash": claim_hash}
        reserve_script = template_script(control, record, rmeta)
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
        first_spk = p2wsh(pending_script) if delayed else destinations[0][1] if split else destination
        if split and not delayed:
            # Paid at once: one output for each destination, in the list's order.
            tx.vout = [CTxOut(a, CScript(script)) for a, script in destinations]
        else:
            tx.vout = [CTxOut(claimant + (reserve if delayed else 0), CScript(first_spk))]
        has_reserve_output = not delayed and (not finality or disposition == 3)
        reserve_spk = p2wsh(reserve_script) if has_reserve_output else b""
        if has_reserve_output:
            tx.vout.append(CTxOut(reserve, CScript(reserve_spk)))
        n_plain = len(tx.vout)
        cert = {"cert_kind": cert_kind, "disposition": disposition, "level": level, "evidence_class": 3, "claim_hash": claim_hash,
                "claimant_amount": claimant, "destination_amount": destination_amount, "reserve_amount": reserve,
                "recovery_nonce": record.recovery_nonce, "sources": [coin["desc"]], "claimant_script": destination,
                "claimant_witness_script": b"", "excluded_veto": excluded}
        if split:
            cert["destinations"] = destinations
        cert_bytes = encode_certificate(cert)
        for s in record_carriers(ledger, RECORD_CLAIM_CERT, cert_bytes):
            tx.vout.append(CTxOut(0, s))
        binding = th("PQRECOVERY/claim-certificate-binding/v2", cert_bytes)
        digest = release_tx_digest(tx, [(value, coin["spk"])], n_plain, binding)
        cert_hash = certificate_hash(ledger, record, held, coin["txid"], coin["vout"], binding,
                                     first_spk, tx.vout[0].nValue, reserve_spk, reserve, digest)
        if with_auth:
            sigs = []
            for g, members in zip(lv["groups"], pq_seats):
                for seat in members:
                    pk, sig = self.groups[g][seat].pq_sign("sign-release", self.control_hex, cert_hash)
                    sigs.append((g, seat, pk, sig))
            self.carry_auth(tx, encode_pool_auth(PURPOSE_RELEASE, sigs))
            if removals:
                self.carry_removal(tx, self.encode_removals(removals))
        # Classical signatures last: the last group of the level lowest in the stack.
        stack = []
        for g, members in reversed(list(zip(lv["groups"], seats))):
            stack.append(b"")
            stack += [self.groups[g][seat].classical_sign(coin["script"], tx, 0, value) for seat in members]
        stack += level_selectors(control, level) + [b"", coin["script"]]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        self.finish_pair(tx)
        made = {"record": record, "desc": coin["desc"], "origin": coin, "destination": destination, "claim_hash": claim_hash,
                "destinations": destinations}
        pending = dict(made, value=claimant + reserve, spk=p2wsh(pending_script), script=pending_script, meta=pmeta, vout=0,
                       destination_amount=destination_amount, reserve=reserve)
        reserve_coin = dict(made, value=reserve, spk=p2wsh(reserve_script), script=reserve_script, meta=rmeta, vout=n_plain - 1)
        return tx, (pending if delayed else reserve_coin)

    def completion(self, waiting, *, pay=None):
        """Anyone can build this. `waiting` is a pending output or a vetoed one whose veto lapsed.
        A destination list is paid in its order: every destination but the last its own amount,
        the last what is left of the state's amount (after a veto that lapsed, less that veto's fee).
        pay: the (amount, script) outputs to make in place of those (to show what is refused)."""
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(waiting["txid"], 16), waiting["vout"]))]
        if waiting.get("destinations"):
            dests = waiting["destinations"]
            others = sum(a for a, _ in dests[:-1])
            outs = dests[:-1] + [(waiting["destination_amount"] - others, dests[-1][1])]
        else:
            outs = [(waiting["destination_amount"], waiting["destination"])]
        tx.vout = [CTxOut(a, CScript(script)) for a, script in (pay or outs)]
        reserve_coin = None
        if waiting["reserve"]:
            rmeta = {"kind": KIND_RESERVE, "evidence_class": waiting["meta"]["reserve_class"], "claim_hash": waiting["claim_hash"]}
            script = template_script(self.control, waiting["record"], rmeta)
            tx.vout.append(CTxOut(waiting["reserve"], CScript(p2wsh(script))))
            reserve_coin = {"record": waiting["record"], "desc": waiting["desc"], "value": waiting["reserve"], "spk": p2wsh(script),
                            "script": script, "meta": rmeta, "vout": len(tx.vout) - 1}
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", waiting["script"]]
        return tx, reserve_coin

    def veto_tx(self, waiting, holders, *, action=1, pq_holders=None, pay_to=None):
        """A veto (action 1) of a pending output or a confirmation (action 2) of a vetoed one,
        by `holders` (one index, or two under option B)."""
        ledger, control = self.ledger, self.control
        holders = tuple(holders)
        pq_holders = tuple(pq_holders) if pq_holders is not None else holders
        origin = waiting["origin"]
        to_vetoed = action == 1 and control["veto_fix"] & FIX_LAPSE
        fee = self.fee_for(len(pq_holders))
        if to_vetoed:
            # The vetoed output commits the destination's amount less this veto's fee.
            vmeta = dict(waiting["meta"], kind=KIND_VETOED, pending_height=waiting["height"], veto_holder=holders[0],
                         destination_amount=waiting["meta"]["destination_amount"] - fee)
            vscript = template_script(control, waiting["record"], vmeta)
            target_spk = p2wsh(vscript)
        else:
            target_spk = origin["spk"]
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(waiting["txid"], 16), waiting["vout"]))]
        tx.vout = [CTxOut(waiting["value"] - fee, CScript(pay_to or target_spk))]
        veto_record = bytes([1, action]) + bytes(holders)
        for s in record_carriers(ledger, RECORD_VETO, veto_record):
            tx.vout.append(CTxOut(0, s))
        purpose = PURPOSE_VETO_CONFIRM if action == 2 else PURPOSE_VETO
        digest = release_tx_digest(tx, [(waiting["value"], waiting["spk"])], 1, th("PQRECOVERY/veto-record-binding/v1", veto_record))
        message = th("PQRECOVERY/veto/v1", bytes.fromhex(ledger["network_id"]) + bytes.fromhex(ledger["activation_id"]) +
                     bytes.fromhex(ledger["recovery_profile_hash"]) + bytes([purpose, holders[0]]) + digest)
        if pq_holders:
            sigs = [(ROLE_VETO, h) + self.veto[h].pq_sign("sign-veto", self.control_hex, message) for h in pq_holders]
            self.carry_auth(tx, encode_pool_auth(purpose, sigs))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = (
            [b""] + [self.veto[h].classical_sign(waiting["script"], tx, 0, waiting["value"]) for h in holders] + [b"", waiting["script"]])
        self.finish_pair(tx)
        if to_vetoed:
            after = dict(waiting, value=waiting["value"] - fee, spk=target_spk, script=vscript, meta=vmeta, vout=0,
                         destination_amount=vmeta["destination_amount"])
        else:
            after = dict(origin, value=waiting["value"] - fee, vout=0)
        return tx, after

    def owner_release(self, coin, destination, *, bad=False, no_factor=False, seed=False):
        """The owner's release, by route 1, of a template output that came from a
        registered coin: the factor is the SLH-DSA signature of the key registered
        for the source coin over this transaction's release message. `bad` changes
        one bit of the signature; `no_factor` leaves the artifact empty."""
        ledger = self.ledger
        instance = coin
        while "origin" in instance:
            instance = instance["origin"]
        record, desc, reg = instance["record"], instance["desc"], instance["reg"]
        value = coin["value"]
        # With its factor the release is about 2,400 vB (pair) or 8,700 vB (OP_RETURN outputs).
        dest_value = value - (800 if no_factor else self.fee_for(1))
        route = 1
        if seed:
            # Route 2: a seed proof by the owner of the source address, bound
            # to this release. The pair is about 277,000 weight units; the fee
            # reaches the relay minimum and stays under the recovery fee cap.
            route = 2
            dest_value = value - 80_000
        items = [(record.recovery_nonce, [desc], b"")]

        def build(artifact_in_record):
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]))]
            tx.vout = [CTxOut(dest_value, CScript(destination))]
            for s in record_carriers(ledger, RECORD_RELEASE, encode_release_record(route, items, artifact_in_record)):
                tx.vout.append(CTxOut(0, s))
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x01", coin["script"]]
            return tx
        if no_factor:
            return build(b"")
        digest = release_tx_digest(build(b""), [(value, coin["spk"])], 1, release_record_binding(route, items))
        message = release_message(ledger, record, coin["txid"], coin["vout"], destination, dest_value, digest)
        if seed:
            t = hashlib.sha256(b"QSAVE/v1/seedproof-release").digest()
            binding = hashlib.sha256(t + t + message).digest()
            res = factor_tool(self, "seed-prove", family=FAMILY["p2wpkh"], network=3, account=0, change=0, index=reg["index"],
                              amount=self.owner.amount, ppih=binding.hex())
            self.log.info(f"    seed proof {res['proof_bytes']} bytes, proved in {res['prove_seconds']:.1f} s")
            artifact = bytearray(bytes.fromhex(res["cx"]) + bytes.fromhex(res["wire"]))
        else:
            artifact = bytearray(self.owner.factor(reg, message))
        if bad:
            artifact[-1] ^= 1
        if not self.pair:
            return build(bytes(artifact))
        tx = build(b"")
        tx.vout.append(CTxOut(0, bytes.fromhex(self.info["pair_carrier_script"])))
        self.pending_witness[id(tx)] = [bytes.fromhex(ledger["recovery_magic"]) + bytes([RECORD_RELEASE_ARTIFACT]) + bytes(artifact)]
        self.finish_pair(tx)
        return tx

    def mined(self, tx, thing=None):
        """accept(), and note where the output it made was mined."""
        txid = self.accept(tx)
        if thing is not None:
            thing["txid"] = txid
            thing["height"] = self.tip_height()
        return txid

    def allowed(self, tx):
        res = self.nodes[0].testmempoolaccept([t.serialize().hex() for t in self.with_proof(tx)])
        assert all(r["allowed"] for r in res), res

    def refused_differently(self, tx, mempool_reason, block_reason):
        """Refused by the mempool with one reason and by a block with another."""
        node = self.nodes[0]
        txs = self.with_proof(tx)
        res = node.testmempoolaccept([t.serialize().hex() for t in txs])[0]
        assert_equal(res["allowed"], False)
        assert mempool_reason in res["reject-reason"], res
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblockheader(tip)["mediantime"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), block_reason)
        assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"    refused by the mempool ({res['reject-reason']}) and by a block ({block_reason})")

    def weight(self, tx):
        w = self.total_weight(tx)
        return f"{w} weight units ({(w + 3) // 4} vB)"

    # ---- the scenarios -------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.info = node.getqsaveinfo()
        self.ledger = build_ledger_for_node(self.gen, node, pool_control_override=self.control,
                                            profile_name=getattr(self, "profile_name", "regtest-recovery-v01"))
        assert_deployment_profile_matches(node, self.ledger)
        if self.options.lanes_profile:
            assert_equal([p["proof_system_id"] for p in self.info["proof_systems"]], [8, 9, 10, 11, 12])
            assert_equal(node.getqsaverecoveryprofile()["pool_control"]["owner_beats_pending"], 1)
        self.log.info("The node runs the control structure this script encoded: the profile hashes agree")
        self.generate(self.wallet, 20)
        if self.options.scenario.startswith("owner") or self.options.scenario == "split":
            self.log.info("Two coins of test address 0; its registration is mined before advance registration ends")
            self.generate(node, 101)
            self.owner = RegisteredOwner(self, node, self.ledger, self.wallet)
            self.owner_reg = self.owner.registration(0)
            self.owner_outpoints = self.owner.fund(self.owner_reg, 6 if self.options.scenario in ("owner-c", "split") else 2)
            self.owner.anchor([self.owner_reg])
        self.generate(node, MANDATORY_HEIGHT + 40 - node.getblockcount())
        self.destination = bytes(CScript([0, bytes([0x99]) * 20]))
        getattr(self, "scenario_" + self.options.scenario.replace("-", "_"))()

    def enter(self, count):
        coins = [self.make_entry(salt) for salt in range(1, count + 1)]
        self.generate(self.nodes[0], CHALLENGE)
        return coins

    def enter_registered(self, count):
        """As enter(), for registered coins: each is redirected by a factorless
        spend into a recovery output of this run's control structure."""
        node = self.nodes[0]
        coins = []
        for k in range(count):
            coin = self.owner.redirect(self.owner_reg, self.owner_outpoints[k],
                                       th("QSAVE/recovery/test/pool-owner-nonce/v1", bytes([k])),
                                       script_fn=lambda record: template_script(self.control, record, {"kind": KIND_RECOVERY}))
            self.generate(node, 1)
            assert_equal(self.utxo(coin["txid"], 0)["scriptPubKey"]["hex"], coin["spk"].hex())
            coin.update(meta={"kind": KIND_RECOVERY}, height=node.getblockcount())
            coins.append(coin)
        self.generate(node, CHALLENGE)
        return coins

    def scenario_fixa_cert(self):
        node, dest = self.nodes[0], self.destination
        coins = self.enter(2)
        self.log.info("A release; holder 4 (captured) vetoes it")
        release, pending = self.release(coins[0], 0, dest)
        self.mined(release, pending)
        veto, returned = self.veto_tx(pending, [4])
        self.mined(veto, returned)
        self.generate(node, CHALLENGE)
        not_after = self.tip_height() + 500
        self.log.info("The same coin released again, leaving holder 4 out")
        self.log.info("  with no certificate")
        bare, _ = self.release(returned, 0, dest, excluded=1 << 4)
        self.refused(bare, "qsave-veto-removal-invalid")
        self.log.info("  with a certificate signed by two of the other four")
        short, _ = self.release(returned, 0, dest, excluded=1 << 4, removals=[self.removal(4, (0, 1), not_after)])
        self.refused(short, "qsave-veto-removal-invalid")
        self.log.info("  with a certificate signed by three of the other four")
        again, pending2 = self.release(returned, 0, dest, excluded=1 << 4, removals=[self.removal(4, (0, 1, 2), not_after)])
        self.log.info(f"  the release with its certificate: {self.weight(again)}")
        self.mined(again, pending2)
        self.log.info("  holder 4 vetoes it")
        veto4, _ = self.veto_tx(pending2, [4])
        # The old rules refuse it first (holder 4's key is not in this output's
        # script), so the mempool names the script; a block names the QSAVE rule.
        self.refused_differently(veto4, "script-verify-flag-failed", "qsave-veto-holder-invalid")
        self.generate(node, DELAY_PRIMARY - 1)
        done, _ = self.completion(pending2)
        txid = self.mined(done)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())
        self.log.info("Done: the release holder 4 could not veto was completed")

    def scenario_fixa_recorded(self):
        node, dest = self.nodes[0], self.destination
        effect = self.control["removal_effect_delay_blocks"]
        coins = self.enter(5)
        not_after = self.tip_height() + 500
        self.log.info("A release carries the removal of holder 4, signed by holders 0, 1 and 2")
        carrier, pending0 = self.release(coins[0], 0, dest, removals=[self.removal(4, (0, 1, 2), not_after)])
        self.log.info(f"  the release that carries it: {self.weight(carrier)}")
        assert_equal(node.getqsaverecoveryprofile()["pool_state"]["removals"], [])
        self.mined(carrier, pending0)
        H = self.tip_height()
        state = node.getqsaverecoveryprofile()["pool_state"]
        assert_equal(state["removals"], [{"holder": 4, "recorded_height": H, "in_force_from_height": H + effect + 1}])
        assert_equal(state["removals_in_force"], 0)
        block_h = node.getbestblockhash()
        without4, pending1 = self.release(coins[1], 0, dest, excluded=1 << 4)
        with_all, _ = self.release(coins[1], 0, dest)
        self.log.info("Before the removal is in force: a release that leaves holder 4 out")
        self.refused(without4, "qsave-veto-removal-invalid")
        self.allowed(with_all)
        self.log.info("  holder 4 can still veto the release that carried its removal")
        veto4, _ = self.veto_tx(pending0, [4])
        self.allowed(veto4)
        self.mine_empty(effect)
        assert_equal(self.tip_height(), H + effect)
        self.log.info(f"In force from height {H + effect + 1}: a release that keeps holder 4")
        self.refused(with_all, "qsave-veto-removal-invalid")
        self.log.info(f"  a release that leaves holder 4 out, with no certificate: {self.weight(without4)}")
        self.mined(without4, pending1)
        self.log.info("  holder 4 vetoes it")
        veto4b, _ = self.veto_tx(pending1, [4])
        self.refused_differently(veto4b, "script-verify-flag-failed", "qsave-veto-holder-invalid")
        self.log.info("  the removal presented a second time")
        twice, _ = self.release(coins[2], 0, dest, excluded=1 << 4, removals=[self.removal(4, (0, 1, 2), not_after)])
        self.refused(twice, "qsave-veto-removal-invalid")

        self.log.info("Restart: the removal is still in force")
        self.restart_node(0)
        assert_equal(node.getqsaverecoveryprofile()["pool_state"]["removals_in_force"], 1 << 4)
        with_all2, _ = self.release(coins[2], 0, dest)
        without4_2, _ = self.release(coins[2], 0, dest, excluded=1 << 4)
        self.refused(with_all2, "qsave-veto-removal-invalid")
        self.allowed(without4_2)

        self.log.info(f"Reorganisation: the block at height {H}, which recorded the removal, is disconnected")
        node.invalidateblock(block_h)
        assert_equal(self.tip_height(), H - 1)
        # The disconnected transactions went back to the mempool; the release
        # that left holder 4 out is no longer valid and must not stay there.
        assert without4.txid_hex not in node.getrawmempool(), "the release that left the holder out is still in the mempool"
        self.log.info("  the release that left holder 4 out was not kept in the mempool")
        assert_equal(node.getqsaverecoveryprofile()["pool_state"]["removals"], [])
        self.mine_empty(effect + 3)  # a longer branch on which the removal was never mined
        assert self.tip_height() > H + effect
        self.log.info("  on the branch without the removal, past the old effect height: a release that leaves holder 4 out")
        self.refused(without4_2, "qsave-veto-removal-invalid")
        self.allowed(with_all2)
        self.log.info("Restart on that branch: the same")
        self.restart_node(0)
        self.mine_empty(1)  # a new tip, so that the block built for the check below is a new block
        self.refused(without4_2, "qsave-veto-removal-invalid")
        self.allowed(with_all2)
        self.log.info("The removal mined on the new branch takes effect from its new height")
        carrier2, pending3 = self.release(coins[3], 0, dest, removals=[self.removal(4, (0, 1, 2), not_after)])
        self.mined(carrier2, pending3)
        self.refused(without4_2, "qsave-veto-removal-invalid")
        self.mine_empty(effect)
        self.allowed(without4_2)
        self.refused(with_all2, "qsave-veto-removal-invalid")
        self.log.info("Done: recorded, restarted, reorganised, recorded again")

    def scenario_fixa_majority(self):
        node, dest = self.nodes[0], self.destination
        effect = self.control["removal_effect_delay_blocks"]
        coins = self.enter(3)
        not_after = self.tip_height() + 500
        self.log.info("Holders 2, 3 and 4 are captured, and so is the primary group. Holders 0 and 1 are honest")
        carrier, pending0 = self.release(coins[0], 0, dest,
                                         removals=[self.removal(0, (2, 3, 4), not_after), self.removal(1, (2, 3, 4), not_after)])
        self.mined(carrier, pending0)
        self.log.info("  the honest holders cannot answer in kind: two are not a majority of the other four")
        answer, _ = self.release(coins[1], 0, dest, removals=[self.removal(4, (0, 1), not_after)])
        self.refused(answer, "qsave-veto-removal-invalid")
        self.log.info("  inside the delay an honest holder can veto, including the release that carried the removals")
        veto0, _ = self.veto_tx(pending0, [0])
        self.allowed(veto0)
        self.mine_empty(effect)
        thief = bytes(CScript([0, bytes([0xEE]) * 20]))
        theft, pending = self.release(coins[1], 0, thief, excluded=0b00011)
        self.mined(theft, pending)
        for h in (0, 1):
            self.log.info(f"  honest holder {h} vetoes the theft")
            v, _ = self.veto_tx(pending, [h])
            self.refused_differently(v, "script-verify-flag-failed", "qsave-veto-holder-invalid")
        self.generate(node, DELAY_PRIMARY - 1)
        done, _ = self.completion(pending)
        txid = self.mined(done)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], thief.hex())
        self.log.info("PERMITTED BY DESIGN under option A: a captured majority removed the honest holders "
                      "and a captured group's release was completed")

    def scenario_fixc(self):
        node, dest = self.nodes[0], self.destination
        confirm = self.control["veto_confirm_blocks"]
        coins = self.enter(4)
        self.log.info("Claim 1: released, vetoed by holder 0, confirmed by holder 1")
        release, pending = self.release(coins[0], 0, dest)
        self.mined(release, pending)
        self.log.info("  one holder sending the coin straight back")
        direct, _ = self.veto_tx(pending, [0], pay_to=coins[0]["spk"])
        self.refused(direct, "qsave-veto-output-not-recovery")
        veto, vetoed = self.veto_tx(pending, [0])
        self.mined(veto, vetoed)
        assert self.utxo(vetoed["txid"], 0)["scriptPubKey"]["hex"] != coins[0]["spk"].hex()
        self.log.info("  the holder who vetoed confirming its own veto")
        own, _ = self.veto_tx(vetoed, [0], action=2)
        self.refused(own, "qsave-veto-holder-invalid")
        conf, back = self.veto_tx(vetoed, [1], action=2)
        txid = self.mined(conf)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], coins[0]["spk"].hex())
        self.log.info("  claim 1 is back in the recovery output it came from")

        self.log.info("Claim 2: released, vetoed, confirmed by nobody: the veto lapses")
        release, pending = self.release(coins[1], 0, dest)
        self.mined(release, pending)
        veto, vetoed = self.veto_tx(pending, [0])
        self.mined(veto, vetoed)
        lapse = max(pending["height"] + DELAY_PRIMARY, vetoed["height"] + confirm)
        done, _ = self.completion(vetoed)
        self.log.info("  completion before the lapse")
        self.refused(done, "qsave-release-timelock")
        self.log.info("  restart with the vetoed output outstanding")
        self.restart_node(0)
        assert self.utxo(vetoed["txid"], 0) is not None
        self.generate(node, lapse - 1 - self.tip_height())
        self.log.info("  a confirmation at the lapse")
        late, _ = self.veto_tx(vetoed, [1], action=2)
        self.refused(late, "qsave-veto-too-late")
        txid = self.mined(done)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())
        self.log.info("  claim 2 was completed after the lapse")

        self.log.info("Claim 3: a reorganisation that disconnects the veto")
        release, pending = self.release(coins[2], 0, dest)
        self.mined(release, pending)
        veto, vetoed = self.veto_tx(pending, [2])
        self.mined(veto, vetoed)
        veto_block = node.getbestblockhash()
        node.invalidateblock(veto_block)
        # (confirmed outputs only: the veto is back in the mempool and spends the one and makes the other)
        assert node.gettxout(pending["txid"], 0, False) is not None, "the pending output is not back"
        assert node.gettxout(vetoed["txid"], 0, False) is None
        assert veto.txid_hex in node.getrawmempool(), "the veto did not return to the mempool"
        self.log.info("  the pending output is back and the veto is in the mempool")
        self.mine_empty(1)  # another branch: a block that is not the one just invalidated
        self.generate(node, 1)
        assert self.utxo(vetoed["txid"], 0) is not None
        self.log.info("  mined again: the vetoed output exists again")

        self.log.info("Claim 4: a veto in the mempool that becomes too late is evicted")
        release, pending = self.release(coins[3], 0, dest)
        self.mined(release, pending)
        veto, _ = self.veto_tx(pending, [1])
        txs = self.with_proof(veto)
        if len(txs) == 1:
            node.sendrawtransaction(veto.serialize().hex())
        else:
            assert_equal(node.submitpackage([t.serialize().hex() for t in txs], 0)["package_msg"], "success")
        assert veto.txid_hex in node.getrawmempool()
        # The veto is valid in a block below pending height + delay. Mine
        # empty blocks until the next block would be at that height.
        self.mine_empty(pending["height"] + DELAY_PRIMARY - 2 - self.tip_height())
        assert veto.txid_hex in node.getrawmempool(), "evicted while still valid"
        self.mine_empty(1)
        assert veto.txid_hex not in node.getrawmempool(), "a veto that is too late stayed in the mempool"
        for t in txs:
            assert t.txid_hex not in node.getrawmempool()
        self.log.info("  the veto left the mempool (with its proof transaction, under the pair) when it became too late")
        done, _ = self.completion(pending)
        self.mined(done)
        self.log.info("Done: confirmed, lapsed, reorganised, evicted")

    def scenario_two_holders(self):
        node, dest = self.nodes[0], self.destination
        coins = self.enter(1)
        release, pending = self.release(coins[0], 0, dest)
        self.mined(release, pending)
        self.log.info("One holder alone vetoes")
        alone, _ = self.veto_tx(pending, [2])
        self.refused_differently(alone, "script-verify-flag-failed", "qsave-veto-holder-invalid")
        self.log.info("Two classical signatures and one Profile S signature")
        half, _ = self.veto_tx(pending, [0, 2], pq_holders=[0])
        self.refused(half, "qsave-veto-auth-invalid")
        self.log.info("Two holders")
        both, returned = self.veto_tx(pending, [0, 2])
        self.log.info(f"  the two-holder veto: {self.weight(both)}")
        txid = self.mined(both)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], coins[0]["spk"].hex())
        self.log.info("Done: back in recovery by two holders")

    def scenario_reserve(self):
        node, dest = self.nodes[0], self.destination
        coins = self.enter(1)
        release, pending = self.release(coins[0], 0, dest)
        self.mined(release, pending)
        self.generate(node, DELAY_PRIMARY - 1)
        done, reserve = self.completion(pending)
        self.mined(done, reserve)
        assert_equal(self.utxo(reserve["txid"], 1)["scriptPubKey"]["hex"], reserve["spk"].hex())
        self.log.info(f"The reserve output holds {reserve['value']} sat")
        self.log.info("  a claim certificate on the reserve")
        claim, _ = self.release(reserve, 0, dest)
        self.refused(claim, "qsave-claim-certificate-invalid")
        final, pending2 = self.release(reserve, 0, dest, cert_kind=1, disposition=1)
        self.log.info("  the finality certificate before the reserve period ends")
        self.refused(final, "qsave-release-timelock")
        self.log.info("  restart with the reserve output outstanding")
        self.restart_node(0)
        self.generate(node, reserve["height"] + RESERVE_BLOCKS - 1 - self.tip_height())
        self.log.info("  the finality certificate with classical signatures alone")
        cracked, _ = self.release(reserve, 0, dest, cert_kind=1, disposition=1, with_auth=False)
        self.refused(cracked, "qsave-pool-auth-missing")
        self.log.info("  a finality certificate with the retired public-good disposition, fully signed")
        public_good, _ = self.release(reserve, 0, dest, cert_kind=1, disposition=5)
        self.refused(public_good, "qsave-disposition-not-permitted")
        self.log.info("  the other dispositions that pay out are still admitted")
        for d in (2, 4):
            other, _ = self.release(reserve, 0, dest, cert_kind=1, disposition=d)
            self.allowed(other)
        self.mined(final, pending2)
        self.generate(node, DELAY_PRIMARY - 1)
        done2, none = self.completion(pending2)
        assert none is None
        txid = self.mined(done2)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())
        self.log.info("Done: the reserve was released by a finality certificate")

    def owner_scenario(self, on):
        node = self.nodes[0]
        owner_dest = bytes(CScript([0, bytes([0x44]) * 20]))
        coins = self.enter_registered(2)
        if not self.pair:
            return self.owner_scenario_opreturn(on, coins, owner_dest)
        self.log.info("The owner's path on the recovery output itself is always there")
        own_first = self.owner_release(coins[1], owner_dest)
        self.log.info(f"  the owner's release with its factor: {self.weight(own_first)}")
        txid = self.mined(own_first)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], owner_dest.hex())
        release, pending = self.release(coins[0], 0, self.destination)
        self.mined(release, pending)
        own = self.owner_release(pending, owner_dest)
        if not on:
            self.log.info("Switch off: the owner's factor on a pending output")
            self.refused(own, "qsave-pending-owner-path-disabled")
            return
        self.log.info("Switch on: a wrong factor on the pending output")
        self.refused(self.owner_release(pending, owner_dest, bad=True), "qsave-release-proof-invalid")
        # Built again: under the pair the factor is in the proof transaction, so the
        # wrong one above has the same transaction id and took its place in self.proofs.
        own = self.owner_release(pending, owner_dest)
        txid = self.mined(own)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], owner_dest.hex())
        self.generate(node, DELAY_PRIMARY)
        done, _ = self.completion(pending)
        res = node.testmempoolaccept([done.serialize().hex()])[0]
        assert_equal(res["allowed"], False)
        self.log.info(f"  the owner took the pending output; the completion has nothing to spend ({res['reject-reason']})")

    def owner_scenario_opreturn(self, on, coins, owner_dest):
        """The OP_RETURN carrier cannot carry the owner's factor (see the top of the file)."""
        self.log.info("The owner's release of the recovery output, its factor in the release record")
        own_first = self.owner_release(coins[1], owner_dest)
        n_chunks = sum(1 for o in own_first.vout if o.nValue == 0 and bytes(o.scriptPubKey)[:1] == b"\x6a")
        self.log.info(f"  the release record takes {n_chunks} chunks; the ceiling of a release record is 8")
        assert n_chunks > 8
        self.refused(own_first, OVERSIZE_RELEASE_RECORD)
        release, pending = self.release(coins[0], 0, self.destination)
        self.mined(release, pending)
        bare = self.owner_release(pending, owner_dest, no_factor=True)
        if not on:
            self.log.info("Switch off: the owner's path on a pending output (a release with no factor)")
            self.refused(bare, "qsave-pending-owner-path-disabled")
            return
        self.log.info("Switch on: the same release passes the switch and is refused for its missing factor")
        self.refused(bare, "qsave-release-proof-invalid")
        self.log.info("  the owner's accepted release of a pending output is under --carrier=pair")

    def gone(self, tx, what):
        """`tx` spends an output that is spent already: no mempool, no block."""
        node = self.nodes[0]
        txs = self.with_proof(tx)
        res = node.testmempoolaccept([t.serialize().hex() for t in txs])[0]
        assert_equal(res["allowed"], False)
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblockheader(tip)["mediantime"] + 1, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        reason = node.submitblock(block.serialize().hex())
        assert reason is not None and "missingorspent" in reason, reason
        assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"    {what}: nothing to spend (mempool: {res['reject-reason']}; block: {reason})")

    def scenario_owner_c(self):
        """An owner with a valid second
        factor takes a coin back while a pool release of it is pending, and
        the pending release is cancelled. The control structure is what a
        shipping profile takes: option C and owner beats pending."""
        node, dest = self.nodes[0], self.destination
        assert self.pair, "the owner's factor travels in the proof transaction: run with --carrier=pair"
        confirm = self.control["veto_confirm_blocks"]
        owner_dest = bytes(CScript([0, bytes([0x44]) * 20]))
        seed = self.options.lanes_profile
        coins = self.enter_registered(6 if seed else 5)

        self.log.info("Coin 1: a pool release is pending; the owner takes the coin back with its SLH-DSA factor")
        release, pending = self.release(coins[0], 0, dest)
        self.mined(release, pending)
        self.log.info("  a third party: the owner's release with a factor that does not verify")
        self.refused(self.owner_release(pending, owner_dest, bad=True), "qsave-release-proof-invalid")
        self.log.info("  a third party: the owner's branch with no factor at all")
        self.refused(self.owner_release(pending, owner_dest, no_factor=True), "qsave-release-proof-invalid")
        own = self.owner_release(pending, owner_dest)
        txid = self.mined(own)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], owner_dest.hex())
        assert self.utxo(pending["txid"], 0) is None
        self.log.info("  the pending release is cancelled")
        veto, _ = self.veto_tx(pending, [0])
        self.gone(veto, "a veto of it")
        self.generate(node, DELAY_PRIMARY)
        done, _ = self.completion(pending)
        self.gone(done, "its completion, after the delay")

        self.log.info("Coin 2: released, vetoed by holder 0; the owner takes the vetoed output back")
        release, pending = self.release(coins[1], 0, dest)
        self.mined(release, pending)
        veto, vetoed = self.veto_tx(pending, [0])
        self.mined(veto, vetoed)
        self.refused(self.owner_release(vetoed, owner_dest, bad=True), "qsave-release-proof-invalid")
        own = self.owner_release(vetoed, owner_dest)
        txid = self.mined(own)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], owner_dest.hex())
        conf, _ = self.veto_tx(vetoed, [1], action=2)
        self.gone(conf, "the confirmation of the veto")
        self.generate(node, max(DELAY_PRIMARY, confirm))
        done, _ = self.completion(vetoed)
        self.gone(done, "the completion after the lapse")

        self.log.info("Coin 3: the release is completed after its delay; the owner is then too late for the part that left")
        release, pending = self.release(coins[2], 0, dest)
        self.mined(release, pending)
        late = self.owner_release(pending, owner_dest)
        self.generate(node, DELAY_PRIMARY)
        done, reserve_coin = self.completion(pending)
        txid = self.mined(done)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())
        self.gone(late, "the owner's release of the pending output, built before the completion")
        assert reserve_coin is not None
        reserve_coin.update(txid=txid, reg=self.owner_reg)
        self.log.info("  the reserve part is still held, and is the owner's to release")
        own = self.owner_release(reserve_coin, owner_dest)
        rtxid = self.mined(own)
        assert_equal(self.utxo(rtxid, 0)["scriptPubKey"]["hex"], owner_dest.hex())
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())   # what left stays where the pool sent it

        self.log.info("Coin 4: option C is unchanged: vetoed, confirmed by another holder, back in its recovery output")
        release, pending = self.release(coins[3], 0, dest)
        self.mined(release, pending)
        veto, vetoed = self.veto_tx(pending, [0])
        self.mined(veto, vetoed)
        own_conf, _ = self.veto_tx(vetoed, [0], action=2)
        self.refused(own_conf, "qsave-veto-holder-invalid")
        conf, back = self.veto_tx(vetoed, [1], action=2)
        txid = self.mined(conf)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], coins[3]["spk"].hex())

        self.log.info("Coin 5: option C is unchanged: vetoed, confirmed by nobody, completed after the lapse")
        release, pending = self.release(coins[4], 0, dest)
        self.mined(release, pending)
        veto, vetoed = self.veto_tx(pending, [0])
        self.mined(veto, vetoed)
        lapse = max(pending["height"] + DELAY_PRIMARY, vetoed["height"] + confirm)
        done, _ = self.completion(vetoed)
        self.refused(done, "qsave-release-timelock")
        self.generate(node, lapse - 1 - self.tip_height())
        txid = self.mined(done)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())

        if seed:
            self.log.info("Coin 6: a pool release is pending; the owner takes the coin back with a seed proof (route 2)")
            release, pending = self.release(coins[5], 0, dest)
            self.mined(release, pending)
            own = self.owner_release(pending, owner_dest, seed=True)
            self.log.info(f"  the owner's release with its seed proof: {self.weight(own)}")
            txid = self.mined(own)
            assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], owner_dest.hex())
            self.generate(node, DELAY_PRIMARY)
            done, _ = self.completion(pending)
            self.gone(done, "its completion, after the delay")

    def paid(self, txid, n):
        """The value in satoshis and the script of confirmed output n of txid."""
        out = self.utxo(txid, n)
        assert out is not None, (txid, n)
        return int(round(out["value"] * 100_000_000)), out["scriptPubKey"]["hex"]

    def scenario_split(self):
        """One recovery output divided between two or more claimants: what two
        Lightning channel partners need when their funding output is in
        recovery. The control structure is what a shipping
        profile takes."""
        node = self.nodes[0]
        assert self.pair, "the owner's factor travels in the proof transaction: run with --carrier=pair"
        confirm = self.control["veto_confirm_blocks"]
        alice, bob, carol = (bytes(CScript([0, bytes([b]) * 20])) for b in (0xA1, 0xB2, 0xC3))
        owner_dest = bytes(CScript([0, bytes([0x44]) * 20]))
        coins = self.enter_registered(5)

        self.log.info("Coin 1: two claimants, 60/40")
        coin = coins[0]
        release, pending = self.release(coin, 0, None, split=[(alice, 60), (bob, 40)])
        self.log.info(f"  the release with its two-destination certificate: {self.weight(release)}")
        self.mined(release, pending)
        (a60, _), (b40, _) = pending["destinations"]
        assert_equal(a60, (a60 + b40) * 60 // 100)
        release_fee = coin["value"] - pending["value"]
        self.log.info("  whoever completes it cannot change the division")
        early, _ = self.completion(pending)
        self.refused(early, "qsave-release-timelock")
        self.generate(node, DELAY_PRIMARY - 1)
        for what, pay in (("the two amounts exchanged", [(b40, alice), (a60, bob)]),
                          ("the two destinations in the other order", [(b40, bob), (a60, alice)]),
                          ("one satoshi moved from the second to the first", [(a60 + 1, alice), (b40 - 1, bob)]),
                          ("one satoshi left to the fee", [(a60, alice), (b40 - 1, bob)]),
                          ("one satoshi more than was signed", [(a60, alice), (b40 + 1, bob)]),
                          ("everything to the first claimant", [(a60 + b40, alice)]),
                          ("a third destination added", [(a60, alice), (b40 - 50_000, bob), (50_000, carol)])):
            self.log.info(f"    {what}")
            bad, _ = self.completion(pending, pay=pay)
            self.refused(bad, "qsave-pending-output-invalid")
        done, reserve_coin = self.completion(pending)
        txid = self.mined(done)
        assert_equal(self.paid(txid, 0), (a60, alice.hex()))
        assert_equal(self.paid(txid, 1), (b40, bob.hex()))
        assert_equal(self.paid(txid, 2), (pending["reserve"], reserve_coin["spk"].hex()))
        completion_fee = pending["value"] - a60 - b40 - pending["reserve"]
        assert_equal(completion_fee, 400)
        assert_equal(a60 + b40 + pending["reserve"] + release_fee + completion_fee, coin["value"])
        self.log.info(f"  paid {a60} and {b40} sat, reserve {pending['reserve']} sat held, fees {release_fee} + {completion_fee} sat: "
                      f"together the {coin['value']} sat of the recovery output")

        self.log.info("Coin 2: what a destination list must be, then three claimants")
        coin = coins[1]
        for what, tamper in (("a list that sums one satoshi high", lambda d: [d[0], (d[1][0] + 1, d[1][1])]),
                             ("a list that sums one satoshi low", lambda d: [d[0], (d[1][0] - 1, d[1][1])]),
                             ("a destination listed twice", lambda d: [d[0], (d[1][0], d[0][1])]),
                             ("a destination of zero value", lambda d: [(d[0][0] + d[1][0], d[0][1]), (0, d[1][1])])):
            self.log.info(f"  {what}")
            bad, _ = self.release(coin, 0, None, split=[(alice, 60), (bob, 40)], tamper=tamper)
            self.refused(bad, "qsave-claim-certificate-invalid")
        self.log.info("  a list of one destination (that is a version 3 certificate)")
        bad, _ = self.release(coin, 0, None, split=[(alice, 60), (bob, 40)], tamper=lambda d: [(d[0][0] + d[1][0], d[0][1])])
        self.refused(bad, "malformed-qsave-recovery-record")
        self.log.info("  a last destination that a veto's fee could take whole")
        bad, _ = self.release(coin, 0, None, split=[(alice, 60), (bob, 40)],
                              tamper=lambda d: [(d[0][0] + d[1][0] - 100_000, d[0][1]), (100_000, d[1][1])])
        self.refused(bad, "qsave-claim-certificate-invalid")
        release, pending = self.release(coin, 0, None, split=[(alice, 50), (bob, 30), (carol, 20)], completion_fee=600)
        self.mined(release, pending)
        self.generate(node, DELAY_PRIMARY - 1)
        done, reserve_coin = self.completion(pending)
        txid = self.mined(done)
        amounts = [a for a, _ in pending["destinations"]]
        for n, (amount, script) in enumerate(pending["destinations"]):
            assert_equal(self.paid(txid, n), (amount, script.hex()))
        assert_equal(self.paid(txid, 3)[0], pending["reserve"])
        assert_equal(sum(amounts) + pending["reserve"] + (coin["value"] - pending["value"]) + 600, coin["value"])
        self.log.info(f"  three claimants paid {amounts} sat; nothing made and nothing lost")

        self.log.info("Coin 3: a two-destination release is pending; the owner takes the coin back")
        coin = coins[2]
        release, pending = self.release(coin, 0, None, split=[(alice, 60), (bob, 40)])
        self.mined(release, pending)
        self.log.info("  a factor that does not verify, and the owner's branch with no factor")
        self.refused(self.owner_release(pending, owner_dest, bad=True), "qsave-release-proof-invalid")
        self.refused(self.owner_release(pending, owner_dest, no_factor=True), "qsave-release-proof-invalid")
        own = self.owner_release(pending, owner_dest)
        txid = self.mined(own)
        assert_equal(self.paid(txid, 0)[1], owner_dest.hex())
        assert self.utxo(pending["txid"], 0) is None
        veto, _ = self.veto_tx(pending, [0])
        self.gone(veto, "a veto of the cancelled release")
        self.generate(node, DELAY_PRIMARY)
        done, _ = self.completion(pending)
        self.gone(done, "its completion, after the delay")

        self.log.info("Coin 4: a two-destination release vetoed by holder 0 and confirmed by holder 1")
        coin = coins[3]
        release, pending = self.release(coin, 0, None, split=[(alice, 60), (bob, 40)])
        self.mined(release, pending)
        veto, vetoed = self.veto_tx(pending, [0])
        self.mined(veto, vetoed)
        own_conf, _ = self.veto_tx(vetoed, [0], action=2)
        self.refused(own_conf, "qsave-veto-holder-invalid")
        conf, back = self.veto_tx(vetoed, [1], action=2)
        txid = self.mined(conf)
        value, script = self.paid(txid, 0)
        assert_equal(script, coin["spk"].hex())
        self.log.info(f"  back in the recovery output it came from, {coin['value'] - value} sat of fees lighter; no claimant was paid")
        self.generate(node, max(DELAY_PRIMARY, confirm))
        done, _ = self.completion(vetoed)
        self.gone(done, "the completion of the confirmed veto's output")

        self.log.info("Coin 5: a two-destination release vetoed, confirmed by nobody: the veto lapses")
        coin = coins[4]
        release, pending = self.release(coin, 0, None, split=[(alice, 60), (bob, 40)])
        self.mined(release, pending)
        (a60, _), (b40, _) = pending["destinations"]
        veto, vetoed = self.veto_tx(pending, [0])
        self.mined(veto, vetoed)
        veto_fee = pending["value"] - vetoed["value"]
        lapse = max(pending["height"] + DELAY_PRIMARY, vetoed["height"] + confirm)
        done, reserve_coin = self.completion(vetoed)
        self.refused(done, "qsave-release-timelock")
        self.generate(node, lapse - 1 - self.tip_height())
        self.log.info("  after the lapse: the amounts as first signed (the veto's fee paid by nobody)")
        # Here the veto's fee is more than the completion's, so this pays out more than the
        # vetoed output holds and the old rules refuse it before the QSAVE rule is reached
        # (qsave_pool_split_tests runs it with a smaller veto fee: qsave-pending-output-invalid).
        self.refused(self.completion(vetoed, pay=[(a60, alice), (b40, bob)])[0], "bad-txns-in-belowout")
        self.log.info("  the veto's fee taken from the first claimant")
        self.refused(self.completion(vetoed, pay=[(a60 - veto_fee, alice), (b40, bob)])[0], "qsave-pending-output-invalid")
        txid = self.mined(done)
        assert_equal(self.paid(txid, 0), (a60, alice.hex()))
        assert_equal(self.paid(txid, 1), (b40 - veto_fee, bob.hex()))
        assert_equal(self.paid(txid, 2)[0], pending["reserve"])
        assert_equal(a60 + (b40 - veto_fee) + pending["reserve"] + (coin["value"] - pending["value"]) + veto_fee + 400, coin["value"])
        self.log.info(f"  completed after the lapse: {a60} sat and {b40 - veto_fee} sat; the last-listed claimant paid the veto's fee of {veto_fee} sat")
        self.log.info("Done: divided, refused, taken back by the owner, vetoed and confirmed, vetoed and lapsed")

    def scenario_split_draft(self):
        node = self.nodes[0]
        alice, bob, carol = (bytes(CScript([0, bytes([b]) * 20])) for b in (0xA1, 0xB2, 0xC3))
        coin = self.enter(1)[0]
        self.log.info("A level that pays at once: the release itself pays three claimants, then the reserve")
        for what, tamper in (("a list that sums one satoshi high", lambda d: [d[0], d[1], (d[2][0] + 1, d[2][1])]),
                             ("a destination listed twice", lambda d: [d[0], d[1], (d[2][0], d[0][1])]),
                             ("a destination of zero value", lambda d: [d[0], (d[1][0] + d[2][0], d[1][1]), (0, d[2][1])])):
            self.log.info(f"  {what}")
            bad, _ = self.release(coin, 0, None, split=[(alice, 50), (bob, 30), (carol, 20)], tamper=tamper)
            self.refused(bad, "qsave-claim-certificate-invalid")
        release, reserve = self.release(coin, 0, None, split=[(alice, 50), (bob, 30), (carol, 20)])
        self.log.info(f"  the release, 6 signatures and three destinations: {self.weight(release)}")
        self.mined(release, reserve)
        total = 0
        for n, (amount, script) in enumerate(reserve["destinations"]):
            assert_equal(self.paid(reserve["txid"], n), (amount, script.hex()))
            total += amount
        assert_equal(self.paid(reserve["txid"], 3), (reserve["value"], reserve["spk"].hex()))
        fee = coin["value"] - total - reserve["value"]
        assert_equal(fee, self.fee_for(6))
        self.log.info(f"  paid {[a for a, _ in reserve['destinations']]} sat, reserve {reserve['value']} sat held, fee {fee} sat: "
                      f"together the {coin['value']} sat of the recovery output")
        self.log.info("  the reserve, when final, is divided between two of them by a finality certificate")
        final, made = self.release(reserve, 0, None, cert_kind=1, disposition=1, split=[(alice, 60), (bob, 40)])
        self.refused(final, "qsave-release-timelock")
        self.generate(node, RESERVE_BLOCKS - 1)
        txid = self.mined(final)
        (ra, _), (rb, _) = made["destinations"]
        assert_equal(self.paid(txid, 0), (ra, alice.hex()))
        assert_equal(self.paid(txid, 1), (rb, bob.hex()))
        assert_equal(ra + rb + self.fee_for(6), reserve["value"])
        self.log.info("Done: three claimants paid at once; the reserve divided between two")

    def scenario_owner_on(self):
        self.owner_scenario(True)

    def scenario_owner_off(self):
        self.owner_scenario(False)

    def scenario_three_of_five(self):
        node, dest = self.nodes[0], self.destination
        coins = self.enter(2)
        self.log.info("Three classical signatures and two Profile S signatures")
        short, _ = self.release(coins[0], 0, dest, pq_seats=[(0, 1)])
        self.refused(short, "qsave-claim-pq-quorum-missing")
        self.log.info("Profile S signatures from three holders, one of them not a classical signer")
        other, _ = self.release(coins[0], 0, dest, seats=[(0, 1, 2)], pq_seats=[(0, 1, 4)])
        self.refused(other, "qsave-claim-pq-quorum-missing")
        release, pending = self.release(coins[0], 0, dest, seats=[(0, 2, 4)])
        self.log.info(f"A 3-of-5 release: {self.weight(release)}")
        self.mined(release, pending)
        veto, returned = self.veto_tx(pending, [1])
        self.mined(veto, returned)
        self.log.info("  vetoed; back in recovery")
        release, pending = self.release(coins[1], 1, dest, seats=[(1, 2, 3)])
        self.mined(release, pending)
        self.generate(node, DELAY_BACKUP - 1)
        done, _ = self.completion(pending)
        txid = self.mined(done)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())
        self.log.info("Done: released by the backup group, 3 of 5, and completed")

    def scenario_draft(self):
        node, dest = self.nodes[0], self.destination
        coins = self.enter(1)
        self.log.info("The Profile S signatures of one group only")
        half, _ = self.release(coins[0], 0, dest, pq_seats=[(0, 1, 2), ()])
        self.refused(half, "qsave-claim-pq-quorum-missing")
        self.log.info("The cracked-key case: six classical signatures, no Profile S signature")
        cracked, _ = self.release(coins[0], 0, dest, with_auth=False)
        self.refused(cracked, "qsave-pool-auth-missing")
        release, reserve = self.release(coins[0], 0, dest)
        self.log.info(f"The draft structure's release, 6 signatures: {self.weight(release)}")
        self.mined(release, reserve)
        assert_equal(self.utxo(reserve["txid"], 0)["scriptPubKey"]["hex"], dest.hex())
        assert_equal(self.utxo(reserve["txid"], 1)["scriptPubKey"]["hex"], reserve["spk"].hex())
        self.log.info("  paid at once; the reserve is held")
        final, _ = self.release(reserve, 0, dest, cert_kind=1, disposition=1)
        self.refused(final, "qsave-release-timelock")
        self.generate(node, RESERVE_BLOCKS - 1)
        txid = self.mined(final)
        assert_equal(self.utxo(txid, 0)["scriptPubKey"]["hex"], dest.hex())
        self.log.info("Done: the reserve released by a finality certificate, at once")

    def scenario_rate(self):
        node, dest = self.nodes[0], self.destination
        window = self.control["rate_window_blocks"]
        coins = self.enter(3)
        pendings = []
        for coin in coins:
            release, pending = self.release(coin, 0, dest)
            self.mined(release, pending)
            pendings.append(pending)
        self.generate(node, DELAY_PRIMARY)
        done = [self.completion(p)[0] for p in pendings]
        leaving = [p["value"] - p["reserve"] for p in pendings]
        self.log.info(f"Three completions would take {leaving} sat out of the pool; the limit is "
                      f"{self.control['rate_limit_sats']} sat in any {window} blocks")
        assert leaving[0] + leaving[1] > self.control["rate_limit_sats"] >= max(leaving)
        self.log.info("Each is valid alone; the mempool takes two")
        self.allowed(done[0])
        self.allowed(done[1])
        self.log.info("A block with both")
        tip = node.getbestblockhash()
        block = create_block(int(tip, 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblockheader(tip)["mediantime"] + 1, txlist=[done[0], done[1]])
        add_witness_commitment(block)
        block.solve()
        assert_equal(node.submitblock(block.serialize().hex()), "qsave-pool-rate-limit")
        assert_equal(node.getbestblockhash(), tip)
        self.log.info("    refused by a block: qsave-pool-rate-limit")
        node.sendrawtransaction(done[0].serialize().hex())
        node.sendrawtransaction(done[1].serialize().hex())
        self.generate(node, 1)
        in_block = [d.txid_hex in node.getblock(node.getbestblockhash())["tx"] for d in done[:2]]
        assert_equal(sorted(in_block), [False, True])
        first, second = (0, 1) if in_block[0] else (1, 0)
        assert done[second].txid_hex not in node.getrawmempool(), "a completion over the limit stayed in the mempool"
        self.log.info("  the node's own block took one of the two; the other left the mempool")
        block_first = node.getbestblockhash()
        state = node.getqsaverecoveryprofile()["pool_state"]
        assert_equal(state["released_in_window_sats"], leaving[first])
        assert_equal(state["room_in_next_block_sats"], self.control["rate_limit_sats"] - leaving[first])
        self.log.info("The other, in the same window")
        self.refused(done[second], "qsave-pool-rate-limit")
        self.log.info("Restart: the window is still counted")
        self.restart_node(0)
        self.mine_empty(1)  # a new tip, so that the block built for the check below is a new block
        block_after_restart = node.getbestblockhash()
        self.refused(done[second], "qsave-pool-rate-limit")
        self.log.info("Reorganisation: the block with the first completion is disconnected, and the room is back")
        node.invalidateblock(block_first)
        self.allowed(done[second])
        node.reconsiderblock(block_first)
        assert_equal(node.getbestblockhash(), block_after_restart)
        self.mine_empty(1)
        self.refused(done[second], "qsave-pool-rate-limit")
        self.mine_empty(window - 3)
        self.log.info("When the window has passed")
        self.mined(done[second])
        self.log.info("Done: the limit held across a block, a restart and a reorganisation")


if __name__ == '__main__':
    QSAVEPoolSwitchesTest(__file__).main()
