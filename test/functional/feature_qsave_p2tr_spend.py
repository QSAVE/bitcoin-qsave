#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: Taproot through a node on regtest-qsave-lanes-v01.

The Taproot key path (source family 0x03, BIP86, no script tree)
has a seed-proof trace of its own (2^17 rows, 30 queries). Its lane is proof
system 12, with its own size cap and its own cost row.

Every key is from the public BIP39 test mnemonic. The proofs are made by
build/bin/test_qsave_factor; this test makes five (four Taproot, one P2WPKH),
three at a time. A Taproot proof takes about twice as long as a P2WPKH one and
about 8 GB.

Seed-proof lane:
  - a BIP86 coin spent with its seed proof: in a block, and through the mempool;
  - refused, in a block and by the mempool: the proof of another transaction;
    a P2WPKH proof (2^16 rows) made for this spend, in the Taproot lane and in
    the P2WPKH lane; the Taproot proof in the P2WPKH lane; a proof longer than
    the Taproot cap; a truncated proof;
  - a Taproot output WITH a script tree, same internal key: the statement
    covers the BIP86 output key only, so the prover cannot make a proof for
    it, and the BIP86 proof of that key bound to its spend is refused. The
    coin still goes to recovery by a factorless spend.
Recovery (route 2, PROPOSED): a BIP86 coin redirected to recovery is released
by its owner with a Taproot seed proof; the same proof on another release is
refused.
Registered lane (SLH-DSA, Profile S), two cases:
  - a registered BIP86 coin, spent by its key path with the registered factor;
  - a coin of a batch record (format 0x42), spent with the leaf's factor and
    its Merkle path; another leaf index with that path is refused.
"""
import concurrent.futures
import os

from feature_qsave_release_factors import QSAVEReleaseFactorsTest, tagged
from test_framework.key import TaggedHash, compute_xonly_pubkey, tweak_add_pubkey
from test_framework.messages import CTxInWitness, ser_string
from test_framework.qsave_factor import (
    FACTOR_ID,
    FACTOR_VERSION,
    FAMILY,
    LANE_IDS,
    REGISTERED_LANE,
    SEED_LANE,
    attach_factors,
    block_accepted,
    block_rejected,
    derive_family_key,
    encode_factor,
    factor_messages,
    factor_tool,
    factor_tool_fails,
    family_script,
    load_testtx_tool,
    mempool_rejected,
    proof_tx_for,
    sealed,
    sign_first_factor,
    spend_skeleton,
    taproot_script,
)
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, record_output, write_registry
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 112
MANDATORY_HEIGHT = 120
FUND = 100_000_000
FEE = 100_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
BAD = "qsave-proof-invalid"
BAD_REGISTERED = "qsave-registered-factor-invalid"
BAD_RELEASE = "qsave-release-proof-invalid"
P2TR_MAX_PROOF_BYTES = 326_548   # unified_seed_stark.h UNIFIED_MAX_PROOF_BYTES_P2TR
P2WPKH_MAX_PROOF_BYTES = 317_332  # UNIFIED_MAX_PROOF_BYTES
PROVERS = 3
BATCH_INDEX, BATCH_LEAF = 1, 3    # address index 1 * 64 + 3


class QSAVEP2TRSpendTest(QSAVEReleaseFactorsTest):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 1200

    def add_options(self, parser):
        pass

    def setup_network(self):
        self.add_nodes(1)
        # The registry admits single, batch and checkable records.
        art = make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894, record_formats=0x07)
        args = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), art)
        args += ["-qsaveprofile=regtest-qsave-lanes-v01", "-qsavecarrierkind=pair", f"-qsavemandatoryheight={MANDATORY_HEIGHT}", "-debug=bench"]
        self.start_node(0, args)

    # ---- seed proofs -----------------------------------------------------

    def statement(self, kind, index):
        args = dict(family=FAMILY[kind], network=3, account=0, change=0, index=index)
        info = factor_tool(self, "seed-info", **args)
        info["args"] = args
        return info

    def tr_key(self, index):
        return derive_family_key(self.tool, "p2tr", index)

    def tr_skeleton(self, index, outpoint, fee=FEE):
        return spend_skeleton("p2tr", self.tr_key(index), [outpoint], FUND, fee, RECIPIENT)

    def ppih(self, index, skel, lane, cx, script, merkle_root=b""):
        """The proof public inputs hash of the signed spend of the Taproot coin at `index`."""
        node = self.nodes[0]
        prevouts = [{"amount_sat": FUND, "scriptpubkey": script}]
        signed = sealed(node, skel, prevouts, lane, [cx], "p2tr", self.tr_key(index), FUND, merkle_root)
        return factor_messages(node, signed, prevouts, lane, [cx])["proof_public_inputs_hashes"][0]

    def carry(self, index, skel, wire, lane, cx, script, merkle_root=b""):
        """`skel` signed by the key path, carrying `wire`, with its proof transaction."""
        node = self.nodes[0]
        prevouts = [{"amount_sat": FUND, "scriptpubkey": script}]
        signed = sealed(node, skel, prevouts, lane, [cx], "p2tr", self.tr_key(index), FUND, merkle_root)
        tx, stack = attach_factors(node, signed, prevouts, lane, [cx], [wire])
        assert_equal(tx.txid_hex, signed.txid_hex)
        return tx, proof_tx_for(node, tx, stack)

    def refused_seed(self, pair, reason=BAD):
        node = self.nodes[0]
        block_rejected(node, list(pair), reason)
        mempool_rejected(node, list(pair), reason)

    # ---- recovery --------------------------------------------------------

    def redirect_tr(self, index, outpoint, merkle_root=b""):
        """Redirect one Taproot coin to recovery by a factorless key-path spend."""
        node, tool = self.nodes[0], self.tool
        key = self.tr_key(index)
        spk = taproot_script(key, merkle_root)
        out = node.gettxout(outpoint[0], outpoint[1], True)
        assert_equal(out["scriptPubKey"]["hex"], spk.hex())
        source = {"txid": outpoint[0], "vout": outpoint[1], "amount": FUND, "spk": spk, "coinbase": False,
                  "base_type": tool.BASE_TYPE_P2TR, "path_kind": tool.PATH_MARKER, "executed_path": b""}
        info = tool.node_state(node)

        def signer(tx):
            sign_first_factor(tx, "p2tr", key, FUND, merkle_root)
        tx, script, record = tool.build_redirect(info, source, fee=2_000, sign=signer)
        desc = tool.encode_source_descriptor(0, source["txid"], source["vout"], source["amount"], source["spk"],
                                             source["base_type"], tool.CLASS_UNMIGRATED, source["path_kind"],
                                             source["executed_path"], source["coinbase"])
        block_accepted(node, [tx])
        return dict(txid=tx.txid_hex, vout=0, value=tx.vout[0].nValue, spk=bytes(tx.vout[0].scriptPubKey),
                    script=script, record=record, desc=desc, source_spk=source["spk"], source_amount=source["amount"])

    # ---- the registered route ---------------------------------------------

    def registration(self, kind, index, fmt=0x41, **extra):
        args = dict(param_set=SLH_DSA_SHA2_128S, authority_profile=3, format=fmt, network=3,
                    family=FAMILY[kind], account=0, change=0, index=index, **extra)
        reg = factor_tool(self, "reg-make", **args)
        reg["args"] = args
        return reg

    def registered_spend(self, kind, key, reg, outpoint, *, fee=FEE, sign_for=None, leaf_index=None, merkle_path=b""):
        """The spend of a registered coin and its proof transaction. `sign_for`
        (a fee) makes the SLH-DSA signature over another transaction's message."""
        node = self.nodes[0]
        prevouts = [{"amount_sat": FUND, "scriptpubkey": reg["script_pub_key"]}]
        commits = [reg["commitment_root"]]

        def message(f):
            skel = spend_skeleton(kind, key, [outpoint], FUND, f, RECIPIENT)
            s = sealed(node, skel, prevouts, REGISTERED_LANE, commits, kind, key, FUND)
            return s, factor_messages(node, s, prevouts, REGISTERED_LANE, commits)["messages"][0]
        signed, msg = message(fee)
        signed_msg = msg if sign_for is None else message(sign_for)[1]
        sig = bytes.fromhex(factor_tool(self, "reg-sign", **reg["args"], factor_id=FACTOR_ID.hex(),
                                        factor_version=FACTOR_VERSION, message=signed_msg)["signature"])
        factor = encode_factor(bytes.fromhex(reg["record"]), bytes.fromhex(reg["commitment_blind"]),
                               bytes.fromhex(reg["source_proof"]), bytes.fromhex(reg["public_key"]), sig,
                               leaf_index=leaf_index, merkle_path=merkle_path)
        tx, stack = attach_factors(node, signed, prevouts, REGISTERED_LANE, commits, [factor])
        assert_equal(tx.txid_hex, signed.txid_hex)
        return tx, proof_tx_for(node, tx, stack), len(factor)

    def refused_registered(self, pair):
        node = self.nodes[0]
        block_rejected(node, list(pair), BAD_REGISTERED)
        entry = mempool_rejected(node, list(pair), BAD_REGISTERED)
        self.log.info(f"    {entry.get('reject-details', '')}")

    # ---- the test ----------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        tool = self.tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        info = node.getqsaveinfo()
        assert_equal(info["carrier_kind"], "paired_proof_tx")
        assert_equal([p["proof_system_id"] for p in info["proof_systems"]], LANE_IDS)

        self.log.info("Statements from the public test seed; the BIP86 scripts agree with an independent derivation")
        # Taproot index: 0 block; 1 mempool; 2 the same internal key under a script tree; 3 recovery and release; 4 registered.
        st = {i: self.statement("p2tr", i) for i in (0, 1, 2, 3)}
        for i in st:
            assert_equal(st[i]["script_pub_key"], family_script("p2tr", self.tr_key(i)).hex())
            assert_equal(len(st[i]["script_pub_key"]), 68)
        st_wpkh = self.statement("p2wpkh", 0)
        # One leaf, OP_TRUE: anyone can spend it by the script path.
        leaf = bytes([0x51])
        merkle_root = TaggedHash("TapLeaf", bytes([0xc0]) + ser_string(leaf))
        tree_script = taproot_script(self.tr_key(2), merkle_root)
        assert tree_script.hex() != st[2]["script_pub_key"]

        reg_tr = self.registration("p2tr", 4)
        assert_equal(reg_tr["script_pub_key"], family_script("p2tr", self.tr_key(4)).hex())
        reg_batch = self.registration("p2wpkh", BATCH_INDEX, fmt=0x42, leaf=BATCH_LEAF)
        batch_key = derive_family_key(tool, "p2wpkh", BATCH_INDEX * 64 + BATCH_LEAF)
        assert_equal(reg_batch["script_pub_key"], family_script("p2wpkh", batch_key).hex())
        assert_equal(len(reg_batch["record"]) // 2, 68)
        assert_equal(bytes.fromhex(reg_batch["record"])[4], 0x42)
        assert_equal(len(reg_batch["merkle_path"]) // 2, 6 * 32)

        self.log.info("Fund the coins; the two records before advance registration ends")
        scripts = {("tr", 0): st[0]["script_pub_key"], ("tr", 1): st[1]["script_pub_key"], ("tree", 2): tree_script.hex(),
                   ("tr", 3): st[3]["script_pub_key"], ("reg", 4): reg_tr["script_pub_key"], ("batch", 0): reg_batch["script_pub_key"]}
        coins = {}
        for name, spk in scripts.items():
            f = wallet.send_to(from_node=node, scriptPubKey=bytes.fromhex(spk), amount=FUND)
            coins[name] = (f["txid"], f["sent_vout"])
        self.generate(wallet, 110 - 1 - node.getblockcount(), sync_fun=self.no_op)
        txs = []
        for reg in (reg_tr, reg_batch):
            tx = wallet.create_self_transfer()["tx"]
            tx.vout.append(record_output(bytes.fromhex(reg["record"])))
            txs.append(tx.serialize().hex())
        self.generateblock(node, output=wallet.get_address(), transactions=txs, sync_fun=self.no_op)
        assert_equal(node.getblockcount(), 110)
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)
        for reg in (reg_tr, reg_batch):
            assert_equal(node.getqsaveanchor(reg["record"])["anchored"], True)

        self.log.info("Without a factor a Taproot key-path spend is rejected (BIP86, and with a script tree)")
        bare = self.tr_skeleton(0, coins[("tr", 0)])
        sign_first_factor(bare, "p2tr", self.tr_key(0), FUND)
        block_rejected(node, [bare], "qsave-recovery-record-missing")
        bare = self.tr_skeleton(2, coins[("tree", 2)])
        sign_first_factor(bare, "p2tr", self.tr_key(2), FUND, merkle_root)
        block_rejected(node, [bare], "qsave-recovery-record-missing")
        # The script path of that output, with no factor: refused the same way.
        bare = self.tr_skeleton(2, coins[("tree", 2)])
        xonly, _ = compute_xonly_pubkey(self.tr_key(2).get_bytes())
        _, negated = tweak_add_pubkey(xonly, TaggedHash("TapTweak", xonly + merkle_root))
        bare.wit.vtxinwit = [CTxInWitness()]
        bare.wit.vtxinwit[0].scriptWitness.stack = [leaf, bytes([0xc0 | int(negated)]) + xonly]
        block_rejected(node, [bare], "qsave-recovery-record-missing")

        self.log.info("A BIP86 coin is redirected to recovery by a factorless spend")
        rec = self.redirect_tr(3, coins[("tr", 3)])
        self.generate(node, 1, sync_fun=self.no_op)
        cap = tool.recovery_fee_cap(self.info, 300_000)
        release_fee = min(cap, 90_000)
        dest_value = rec["value"] - release_fee
        release_tx, release_msg = self.release_parts(rec, 2, dest_value)

        self.log.info("The prover has no proof for the output with a script tree")
        err = factor_tool_fails(self, "seed-prove", **st[2]["args"], amount=FUND, ppih="11" * 32, script=tree_script.hex())
        self.log.info(f"    prover: {err.strip()[:200]}")

        self.log.info(f"Five proofs, {PROVERS} at a time")
        lane = SEED_LANE["p2tr"]
        skel = {i: self.tr_skeleton(i, coins[("tr", i)]) for i in (0, 1)}
        skel_tree = self.tr_skeleton(2, coins[("tree", 2)])
        jobs = {
            "tr0": dict(**st[0]["args"], amount=FUND, ppih=self.ppih(0, skel[0], lane, st[0]["cx"], st[0]["script_pub_key"])),
            "tr1": dict(**st[1]["args"], amount=FUND, ppih=self.ppih(1, skel[1], lane, st[1]["cx"], st[1]["script_pub_key"])),
            # A P2WPKH proof by the same seed, bound to the Taproot spend as the Taproot lane states it.
            "wpkh_for_tr0": dict(**st_wpkh["args"], amount=FUND, ppih=self.ppih(0, skel[0], lane, st_wpkh["cx"], st[0]["script_pub_key"])),
            # The BIP86 proof of key 2, bound to the spend of the script-tree output of key 2.
            "tr2_for_tree": dict(**st[2]["args"], amount=FUND, ppih=self.ppih(2, skel_tree, lane, st[2]["cx"], tree_script.hex(), merkle_root)),
            "release": dict(**st[3]["args"], amount=rec["source_amount"], ppih=tagged("QSAVE/v1/seedproof-release", release_msg).hex()),
        }
        proved = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=PROVERS) as pool:
            futures = {name: pool.submit(factor_tool, self, "seed-prove", **args) for name, args in jobs.items()}
            for name, fut in futures.items():
                proved[name] = fut.result()
                self.log.info(f"    {name}: proof {proved[name]['proof_bytes']} bytes, proved in {proved[name]['prove_seconds']:.1f} s")
        wire = {name: bytes.fromhex(res["wire"]) for name, res in proved.items()}
        for name in ("tr0", "tr1", "tr2_for_tree", "release"):
            assert proved[name]["proof_bytes"] <= P2TR_MAX_PROOF_BYTES
        assert_equal(wire["tr0"][20:24], b"QSP\x09")

        pair0 = self.carry(0, skel[0], wire["tr0"], lane, st[0]["cx"], st[0]["script_pub_key"])
        self.log.info(f"    spend weight {pair0[0].get_weight()}, proof transaction weight {pair0[1].get_weight()}")

        self.log.info("Negative: the proof of another transaction")
        other = self.tr_skeleton(0, coins[("tr", 0)], fee=FEE + 1)
        self.refused_seed(self.carry(0, other, wire["tr0"], lane, st[0]["cx"], st[0]["script_pub_key"]))

        self.log.info("Negative: the proof of another Taproot address")
        self.refused_seed(self.carry(1, skel[1], wire["tr0"], lane, st[0]["cx"], st[1]["script_pub_key"]))
        self.refused_seed(self.carry(1, skel[1], wire["tr0"], lane, st[1]["cx"], st[1]["script_pub_key"]))

        self.log.info("Negative: a P2WPKH proof presented for the Taproot coin")
        self.refused_seed(self.carry(0, skel[0], wire["wpkh_for_tr0"], lane, st_wpkh["cx"], st[0]["script_pub_key"]))
        self.refused_seed(self.carry(0, skel[0], wire["wpkh_for_tr0"], lane, st[0]["cx"], st[0]["script_pub_key"]))
        self.refused_seed(self.carry(0, skel[0], wire["wpkh_for_tr0"], SEED_LANE["p2wpkh"], st_wpkh["cx"], st[0]["script_pub_key"]))
        # The Taproot coin's own proof under the P2WPKH lane (the descriptor names the other shape).
        self.refused_seed(self.carry(0, skel[0], wire["tr0"], SEED_LANE["p2wpkh"], st[0]["cx"], st[0]["script_pub_key"]))

        self.log.info("Negative: oversize and truncated")
        # Longer than the Taproot cap (the honest proof with bytes after it), and
        # between the 2^16 cap and the Taproot cap (refused as a proof, not by its length).
        over = wire["tr0"] + bytes(20 + P2TR_MAX_PROOF_BYTES + 1 - len(wire["tr0"]))
        assert_equal(len(over), 20 + P2TR_MAX_PROOF_BYTES + 1)
        self.refused_seed(self.carry(0, skel[0], over, lane, st[0]["cx"], st[0]["script_pub_key"]))
        mid = wire["tr0"] + bytes(20 + P2WPKH_MAX_PROOF_BYTES + 1 - len(wire["tr0"]))
        self.refused_seed(self.carry(0, skel[0], mid, lane, st[0]["cx"], st[0]["script_pub_key"]))
        self.refused_seed(self.carry(0, skel[0], wire["tr0"][:-1], lane, st[0]["cx"], st[0]["script_pub_key"]))
        flipped = bytearray(wire["tr0"])
        flipped[len(flipped) // 2] ^= 0x01
        self.refused_seed(self.carry(0, skel[0], bytes(flipped), lane, st[0]["cx"], st[0]["script_pub_key"]))

        self.log.info("Negative: a Taproot output with a script tree (the statement does not cover it)")
        self.refused_seed(self.carry(2, skel_tree, wire["tr2_for_tree"], lane, st[2]["cx"], tree_script.hex(), merkle_root))

        self.log.info("Positive: the BIP86 coin with its seed proof, in an accepted block")
        tx, proof = pair0
        block_rejected(node, [tx], "qsave-pair-proof-tx-missing")
        block = block_accepted(node, [tx, proof])
        assert_equal(node.gettxout(coins[("tr", 0)][0], coins[("tr", 0)][1]), None)
        assert node.gettxout(tx.txid_hex, 0) is not None
        self.log.info(f"  block {block.hash_hex} accepted at height {node.getblockcount()}")

        self.log.info("Positive through the mempool: the pair is admitted and mined from the template")
        tx, proof = self.carry(1, skel[1], wire["tr1"], lane, st[1]["cx"], st[1]["script_pub_key"])
        res = node.submitpackage([tx.serialize().hex(), proof.serialize().hex()], 0)
        assert_equal(res["package_msg"], "success")
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert tx.txid_hex in node.getblock(mined)["tx"]
        assert proof.txid_hex in node.getblock(mined)["tx"]

        self.log.info("The script-tree coin still goes to recovery")
        assert node.gettxout(coins[("tree", 2)][0], coins[("tree", 2)][1]) is not None
        rec_tree = self.redirect_tr(2, coins[("tree", 2)], merkle_root)
        assert_equal(node.gettxout(coins[("tree", 2)][0], coins[("tree", 2)][1]), None)
        assert node.gettxout(rec_tree["txid"], 0) is not None

        self.log.info("Recovery route 2: the owner releases the recovered BIP86 coin with a Taproot seed proof")
        artifact = bytes.fromhex(st[3]["cx"]) + wire["release"]
        other_tx, _ = self.release_parts(rec, 2, dest_value - 1)
        pair = self.with_artifact(other_tx, artifact)
        block_rejected(node, list(pair), BAD_RELEASE)
        mempool_rejected(node, list(pair), BAD_RELEASE)
        # The same proof on the release of the output that came from the script-tree coin.
        tree_tx, _ = self.release_parts(rec_tree, 2, rec_tree["value"] - release_fee)
        block_rejected(node, list(self.with_artifact(tree_tx, artifact)), BAD_RELEASE)
        # A spend's proof (bound as a spend, for another coin) offered as the release.
        spend_style, _ = self.release_parts(rec, 2, dest_value)
        block_rejected(node, list(self.with_artifact(spend_style, bytes.fromhex(st[1]["cx"]) + wire["tr1"])), BAD_RELEASE)
        release, proof = self.with_artifact(release_tx, artifact)
        self.log.info(f"  release weight {release.get_weight()}; proof transaction weight {proof.get_weight()}; fee {release_fee} sat (cap {cap})")
        res = node.testmempoolaccept([release.serialize().hex(), proof.serialize().hex()])
        self.log.info(f"  mempool: {[(r.get('allowed'), r.get('reject-reason')) for r in res]}")
        block_accepted(node, [release, proof])
        assert_equal(node.gettxout(rec["txid"], 0), None)
        assert node.gettxout(release.txid_hex, 0) is not None
        assert node.gettxout(rec_tree["txid"], 0) is not None

        self.log.info("Registered route: a registered BIP86 coin spent by its key path with the SLH-DSA factor")
        key4 = self.tr_key(4)
        tx, proof, _ = self.registered_spend("p2tr", key4, reg_tr, coins[("reg", 4)], sign_for=FEE + 1)
        self.refused_registered((tx, proof))
        tx, proof, size = self.registered_spend("p2tr", key4, reg_tr, coins[("reg", 4)])
        self.log.info(f"  factor {size} bytes")
        block_rejected(node, [tx], "qsave-pair-proof-tx-missing")
        block_accepted(node, [tx, proof])
        assert_equal(node.gettxout(coins[("reg", 4)][0], coins[("reg", 4)][1]), None)

        self.log.info("Registered route: a coin of a batch record (format 0x42), leaf %d" % BATCH_LEAF)
        path = bytes.fromhex(reg_batch["merkle_path"])
        tx, proof, _ = self.registered_spend("p2wpkh", batch_key, reg_batch, coins[("batch", 0)], leaf_index=BATCH_LEAF + 1, merkle_path=path)
        self.refused_registered((tx, proof))
        tx, proof, _ = self.registered_spend("p2wpkh", batch_key, reg_batch, coins[("batch", 0)], leaf_index=BATCH_LEAF, merkle_path=bytes(32) + path[32:])
        self.refused_registered((tx, proof))
        tx, proof, _ = self.registered_spend("p2wpkh", batch_key, reg_batch, coins[("batch", 0)], leaf_index=BATCH_LEAF, merkle_path=path, sign_for=FEE + 1)
        self.refused_registered((tx, proof))
        tx, proof, size = self.registered_spend("p2wpkh", batch_key, reg_batch, coins[("batch", 0)], leaf_index=BATCH_LEAF, merkle_path=path)
        self.log.info(f"  factor {size} bytes")
        res = node.submitpackage([tx.serialize().hex(), proof.serialize().hex()], 0)
        assert_equal(res["package_msg"], "success")
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert tx.txid_hex in node.getblock(mined)["tx"]
        assert_equal(node.gettxout(coins[("batch", 0)][0], coins[("batch", 0)][1]), None)


if __name__ == '__main__':
    QSAVEP2TRSpendTest(__file__).main()
