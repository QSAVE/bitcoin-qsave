#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: a pay-to-anchor output is spent with no second factor.

A pay-to-anchor output, exactly OP_1 <0x4e73>, holds no key and anyone can
spend it today. Its input is outside the second-factor scope and does not go
to recovery, so fee bumping through an anchor works in the mandatory stage.
Only that exact script: every other input of a transaction keeps its own rule.

One node, the regtest default profile (the paired proof transaction), the
registered route, standard relay policy.

Accepted:
  - a transaction that spends only a pay-to-anchor output: mempool, mined;
  - a registered spend with an anchor output and its proof transaction, as a
    package; then a child that spends only the anchor (its fee is the
    anchor's value); the three are mined in one block, the proof transaction
    immediately after its spend;
  - the same parent bumped by a child that spends the anchor and a registered
    coin of its own (the child is itself a spend with a proof transaction):
    four transactions, mined in one block.
What does not work, shown:
  - a parent of version 3 (the relay rules of BIP 431): the proof transaction
    is version 2 and a version 3 transaction may have one unconfirmed child
    that is also version 3, so the pair is not relayed. A block holds it.
  - a parent that pays no fee, sent with its proof transaction and a child in
    one package: the package is not a child with its parents.
  - a transfer to recovery with an anchor output (an output a transfer may
    not have), and one with an anchor input.
Refused, by the mempool and by a block:
  - an anchor input beside a factorless input of another owner;
  - a script that resembles pay-to-anchor and is not it: OP_1 <0x4e74>, and
    OP_1 <0x4e73> inside P2SH.
"""
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, tx_from_hex
from test_framework.qsave_factor import (
    REGISTERED_LANE,
    block_accepted,
    derive_family_key,
    hash160,
    load_testtx_tool,
    proof_tx_for,
    spend_skeleton,
    submit_block,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.script import CScript, OP_EQUAL, OP_HASH160, OP_RETURN, SIGHASH_ALL, SegwitV0SignatureHash
from test_framework.script_util import keyhash_to_p2pkh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 112  # the height at which advance registration ends
MANDATORY_HEIGHT = 120
FUND = 1_000_000
ANCHOR_VALUE = 240
P2A = bytes([0x51, 0x02, 0x4e, 0x73])
LOOKALIKE = bytes([0x51, 0x02, 0x4e, 0x74])
RECIPIENT = bytes([0x00, 0x14]) + bytes([0x77]) * 20
NO_FACTOR = "qsave-recovery-record-missing"


class QSAVEAnchorTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.rpc_timeout = 600

    def setup_network(self):
        self.add_nodes(1)
        reg_args = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.start_node(0, reg_args + ["-qsavecarrierkind=pair", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"])

    def registered_pair(self, outpoints, outputs, *, version=2, extra_inputs=()):
        """A registered spend of `outpoints` (at the registered address) and its
        proof transaction. `extra_inputs`: (txid, vout, amount, script) spent
        after them with no factor claimed (pay-to-anchor outputs)."""
        node, rs, reg = self.nodes[0], self.rs, self.reg
        tx = spend_skeleton("p2wpkh", self.reg_key, outpoints, FUND, 0, RECIPIENT)
        tx.version = version
        tx.vout = list(outputs)
        for txid, vout, _amount, _spk in extra_inputs:
            tx.vin.append(CTxIn(COutPoint(int(txid, 16), vout), b"", 0xfffffffd))
        prevouts = rs.prevouts(reg, len(outpoints)) + [{"amount_sat": a, "scriptpubkey": s.hex()} for _, _, a, s in extra_inputs]
        commits = [reg["commitment_root"]] * len(outpoints)
        claims = list(range(len(outpoints)))

        def sign(t):
            t.wit.vtxinwit = [CTxInWitness() for _ in t.vin]
            pub = self.reg_key.get_pubkey().get_bytes()
            for k in claims:
                sighash = SegwitV0SignatureHash(keyhash_to_p2pkh_script(hash160(pub)), t, k, SIGHASH_ALL, FUND)
                t.wit.vtxinwit[k].scriptWitness.stack = [self.reg_key.sign_ecdsa(sighash, rfc6979=True) + bytes([SIGHASH_ALL]), pub]
            return t
        with_carrier = sign(tx_from_hex(node.createqsavefactorspend(tx.serialize().hex(), prevouts, REGISTERED_LANE, commits, [], claims)["hex"]))
        hex_ = with_carrier.serialize().hex()
        messages = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, [], claims)["messages"]
        factors = [rs.factor(reg, rs.slh_sign(reg, m)).hex() for m in messages]
        res = node.createqsavefactorspend(hex_, prevouts, REGISTERED_LANE, commits, factors, claims)
        final = sign(tx_from_hex(res["hex"]))
        assert_equal(final.txid_hex, with_carrier.txid_hex)
        return final, proof_tx_for(node, final, [bytes.fromhex(x) for x in res["proof_witness"]])

    def refused(self, txs, reason):
        """Refused by a block with `reason` and by the mempool (its reason is logged)."""
        node = self.nodes[0]
        res = node.testmempoolaccept([t.serialize().hex() for t in txs])
        assert not any(r.get("allowed", False) for r in res), res
        mempool_reason = next((r.get("reject-reason") or r.get("package-error") for r in res
                               if r.get("reject-reason") or r.get("package-error")), None)
        tip = node.getbestblockhash()
        got, _ = submit_block(node, txs)
        assert_equal(got, reason)
        assert_equal(node.getbestblockhash(), tip)
        self.log.info(f"    refused by a block: {reason}; by the mempool: {mempool_reason}")

    def anchor_child(self, parent, vout, value):
        """A transaction that spends only an anchor: all of its value is fee."""
        tx = CTransaction()
        tx.version = parent.version
        tx.vin = [CTxIn(COutPoint(parent.txid_int, vout))]
        tx.vout = [CTxOut(0, CScript([OP_RETURN, b"QSAVE test: anchor spend, fee bump"]))]
        assert value > 0
        return tx

    def run_test(self):
        node = self.nodes[0]
        tool = self.tool = load_testtx_tool()
        rs = self.rs = RegisteredSpender(self, node, fund=FUND)
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)
        reg = self.reg = rs.registration(0)
        self.reg_key = derive_family_key(tool, "p2wpkh", 0)
        coins = rs.fund(wallet, reg, 8)
        victim_key = tool.derive_key(tool.seed_from_test_mnemonic(), 1, account=1)

        def fund(spk, amount):
            f = wallet.send_to(from_node=node, scriptPubKey=spk, amount=amount)
            return f["txid"], f["sent_vout"]
        victims = [fund(tool.p2wpkh_script(victim_key), FUND) for _ in range(3)]
        p2sh_lookalike = bytes(CScript([OP_HASH160, hash160(P2A), OP_EQUAL]))
        anchors = [fund(P2A, 5_000) for _ in range(3)]
        lookalike = fund(LOOKALIKE, 5_000)
        wrapped = fund(p2sh_lookalike, 5_000)
        self.generate(wallet, 1, sync_fun=self.no_op)
        rs.mine_records(wallet, [reg])
        assert node.getblockcount() <= CUTOFF
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)

        # ---------------- the anchor alone ----------------
        self.log.info("A transaction that spends only a pay-to-anchor output, with no factor")
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(anchors[0][0], 16), anchors[0][1]))]
        tx.vout = [CTxOut(4_000, CScript(RECIPIENT))]
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"], True)
        node.sendrawtransaction(tx.serialize().hex())
        mined = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert tx.txid_hex in node.getblock(mined)["tx"]
        self.log.info("  accepted by the mempool and mined")

        self.log.info("Scripts that resemble pay-to-anchor are still in scope")
        for name, (txid, vout), script_sig in (("OP_1 <0x4e74>", lookalike, b""), ("OP_1 <0x4e73> inside P2SH", wrapped, bytes(CScript([P2A])))):
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), script_sig)]
            tx.vout = [CTxOut(4_000, CScript(RECIPIENT))]
            self.log.info(f"  {name}")
            self.refused([tx], NO_FACTOR)

        self.log.info("An anchor input does not cover another owner's factorless input")
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(anchors[1][0], 16), anchors[1][1])), CTxIn(COutPoint(int(victims[0][0], 16), victims[0][1]))]
        tx.vout = [CTxOut(FUND - 2_000, CScript(RECIPIENT))]
        tool.sign_p2wpkh(tx, 1, victim_key, FUND)
        self.refused([tx], NO_FACTOR)

        # ---------------- fee bumping a registered spend ----------------
        self.log.info("A registered spend with an anchor output, bumped by a child that spends only the anchor")
        parent_fee = 3_000
        outputs = [CTxOut(FUND - parent_fee - ANCHOR_VALUE, CScript(RECIPIENT)), CTxOut(ANCHOR_VALUE, CScript(P2A))]
        parent, proof = self.registered_pair([coins[0]], outputs)
        assert_equal(bytes(parent.vout[1].scriptPubKey), P2A)
        assert_equal(node.submitpackage([parent.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        before = node.getmempoolentry(parent.txid_hex)["fees"]["descendant"]
        child = self.anchor_child(parent, 1, ANCHOR_VALUE)
        node.sendrawtransaction(child.serialize().hex())
        entry = node.getmempoolentry(parent.txid_hex)
        self.log.info(f"  the pair is in the mempool; the child adds {ANCHOR_VALUE} sat: descendant fees {before} -> {entry['fees']['descendant']} BTC, "
                      f"{entry['descendantcount']} transactions")
        assert_equal(entry["descendantcount"], 3)
        block = node.getblock(self.generate(node, 1, sync_fun=self.no_op)[0])["tx"]
        assert_equal(block.index(proof.txid_hex), block.index(parent.txid_hex) + 1)
        assert block.index(child.txid_hex) > block.index(parent.txid_hex)
        self.log.info("  mined in one block: the spend, its proof transaction immediately after it, the child")

        self.log.info("The same, bumped by a child that spends the anchor and a registered coin of its own")
        parent, proof = self.registered_pair([coins[1]], outputs)
        assert_equal(node.submitpackage([parent.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        child_fee = 60_000
        child, child_proof = self.registered_pair([coins[2]], [CTxOut(FUND + ANCHOR_VALUE - child_fee, CScript(RECIPIENT))],
                                                  extra_inputs=[(parent.txid_hex, 1, ANCHOR_VALUE, P2A)])
        assert_equal(len(child.vin), 2)
        res = node.submitpackage([child.serialize().hex(), child_proof.serialize().hex()], 0)
        assert_equal(res["package_msg"], "success")
        entry = node.getmempoolentry(parent.txid_hex)
        assert_equal(entry["descendantcount"], 4)
        self.log.info(f"  four transactions in the mempool; the parent's descendant fees are {entry['fees']['descendant']} BTC "
                      f"(its own fee {parent_fee} sat, the child's {child_fee} sat)")
        block = node.getblock(self.generate(node, 1, sync_fun=self.no_op)[0])["tx"]
        for spend, pr in ((parent, proof), (child, child_proof)):
            assert_equal(block.index(pr.txid_hex), block.index(spend.txid_hex) + 1)
        assert block.index(child.txid_hex) > block.index(proof.txid_hex)
        self.log.info("  mined in one block: each proof transaction immediately after its spend, the child's pair after the parent's")

        self.log.info("What does not work: a parent of version 3")
        parent3, proof3 = self.registered_pair([coins[3]], outputs, version=3)
        res = node.submitpackage([parent3.serialize().hex(), proof3.serialize().hex()], 0)
        assert res["package_msg"] != "success", res
        errors = sorted({r.get("error", "") for r in res.get("tx-results", {}).values() if r.get("error")})
        self.log.info(f"  the pair is not admitted to the mempool: {res['package_msg']}; {errors}")
        assert parent3.txid_hex not in node.getrawmempool()
        block_accepted(node, [parent3, proof3])
        self.log.info("  a block that holds the pair is valid")

        self.log.info("What does not work: a parent with no fee, its proof transaction and a child in one package")
        zero_outputs = [CTxOut(FUND - ANCHOR_VALUE, CScript(RECIPIENT)), CTxOut(ANCHOR_VALUE, CScript(P2A))]
        parent0, proof0 = self.registered_pair([coins[4]], zero_outputs)
        child0 = self.anchor_child(parent0, 1, ANCHOR_VALUE)
        try:
            res = node.submitpackage([parent0.serialize().hex(), proof0.serialize().hex(), child0.serialize().hex()], 0)
            outcome = res["package_msg"]
            assert outcome != "success", res
        except Exception as e:  # the RPC refuses the shape outright
            outcome = str(e)
        assert parent0.txid_hex not in node.getrawmempool()
        self.log.info(f"  not admitted: {outcome}")

        # ---------------- transfers to recovery ----------------
        self.log.info("A transfer to recovery may not have an anchor output, nor an anchor input")
        src = tool.p2wpkh_source_from_node(node, victims[1][0], victims[1][1], victim_key)

        def sign_victim(t):
            tool.sign_p2wpkh(t, 0, victim_key, FUND)
        with_anchor_out, _, _ = tool.build_redirect(self.info, src, fee=2_000, extra_output=CTxOut(ANCHOR_VALUE, CScript(P2A)), sign=sign_victim)
        self.refused([with_anchor_out], "qsave-recovery-forbidden-output")
        plain, _, _ = tool.build_redirect(self.info, src, fee=2_000)
        plain.vin.append(CTxIn(COutPoint(int(anchors[2][0], 16), anchors[2][1])))
        plain.wit.vtxinwit.append(CTxInWitness())
        sign_victim(plain)
        self.refused([plain], "qsave-recovery-entry-anchor-input")
        good, _, _ = tool.build_redirect(self.info, src, fee=2_000, sign=sign_victim)
        assert_equal(node.testmempoolaccept([good.serialize().hex()])[0]["allowed"], True)
        self.log.info("  the transfer without either is accepted")


if __name__ == '__main__':
    QSAVEAnchorTest(__file__).main()
