#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: a failing proof transaction does not keep the owner's spend out of a node.

A spend is public. Anyone can pair it with a proof transaction of the right
shape whose bundle fails, and relay the two. The failure is a fact about the
pair. If it were recorded against the spend's wtxid as a consensus failure,
the node's recent-rejects filter would drop the owner's own spend on arrival
until the next block, and the owner's valid pair would never be assembled
there.

node0 is the owner's node, node1 the node under attack; they are connected.

  1. Control: a valid pair submitted on node0 reaches node1.
  2. The attacker, a P2P peer of node1, sends a proof transaction whose factor
     has one byte changed, is asked for its parent, and sends the owner's
     spend byte for byte. node1 refuses the pair.
  3. testmempoolaccept on node1 for the same two transactions: the spend is
     refused with the factor's reason, and so is the proof transaction, under
     its own wtxid.
  4. The owner submits the valid pair on node0. It reaches node1's mempool.
  5. The attacker sends the failing proof transaction again: node1 does not
     ask for it, and the owner's pair stays.
"""
import time

from test_framework.messages import CInv, MSG_WTX, msg_inv, msg_tx
from test_framework.p2p import NONPREF_PEER_TX_DELAY, P2PInterface, TXID_RELAY_DELAY
from test_framework.qsave_factor import (
    REGISTERED_LANE,
    attach_factors,
    derive_family_key,
    factor_messages,
    proof_tx_for,
    sealed,
    sign_first_factor,
    spend_skeleton,
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

CUTOFF = 111
RECORD_HEIGHT = 110
MANDATORY_HEIGHT = 120
FUND = 100_000_000
FEE = 1_000_000
BAD_FACTOR = "qsave-registered-factor-invalid"


class QSAVEPairRejectFilterTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-qsavecarrierkind=pair", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]] * 2

    def setup_nodes(self):
        registry = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.extra_args = [a + registry for a in self.extra_args]
        super().setup_nodes()

    def bad_proof_for(self, rs, reg, outpoint):
        """The owner's spend of `outpoint` and a proof transaction whose bundle
        is built around the owner's factor with its last byte changed."""
        node = rs.node
        key = derive_family_key(rs.tool, reg["kind"], reg["index"])
        prevouts, commits = rs.prevouts(reg), [reg["commitment_root"]]
        skel = spend_skeleton(reg["kind"], key, [outpoint], FUND, FEE, rs.recipient)
        skel = sealed(node, skel, prevouts, REGISTERED_LANE, commits, reg["kind"], key, FUND)
        msgs = factor_messages(node, skel, prevouts, REGISTERED_LANE, commits)
        factors = [rs.factor(reg, rs.slh_sign(reg, m)) for m in msgs["messages"]]
        bad = [f[:-1] + bytes([f[-1] ^ 0xff]) for f in factors]
        tx, stack = attach_factors(node, skel, prevouts, REGISTERED_LANE, commits, bad)
        sign_first_factor(tx, reg["kind"], key, FUND)
        return tx, proof_tx_for(node, tx, stack)

    def run_test(self):
        owner, victim = self.nodes
        wallet = MiniWallet(owner)
        rs = RegisteredSpender(self, owner, fund=FUND, fee=FEE)
        reg = rs.registration(0)
        both = lambda: self.sync_blocks(self.nodes)
        self.generate(wallet, 105, sync_fun=both)
        coins = rs.fund(wallet, reg, 3)
        self.generate(wallet, RECORD_HEIGHT - 1 - owner.getblockcount(), sync_fun=both)
        txs = [rs.record_tx_hex(wallet, [reg])]
        self.generateblock(owner, output=wallet.get_address(), transactions=txs, sync_fun=both)
        self.generate(wallet, MANDATORY_HEIGHT - owner.getblockcount(), sync_fun=both)
        assert_equal(victim.getqsaveinfo()["mandatory_active"], True)
        assert_equal(victim.getqsaveanchor(reg["record"])["anchored"], True)

        self.log.info("Control: a valid pair submitted on the owner's node reaches the other node")
        c_spend, c_proof = rs.spend(reg, [coins[0]])
        assert_equal(owner.submitpackage([c_spend.serialize().hex(), c_proof.serialize().hex()], 0)["package_msg"], "success")
        self.wait_until(lambda: c_spend.txid_hex in victim.getrawmempool() and c_proof.txid_hex in victim.getrawmempool(), timeout=120)

        self.log.info("The owner's next spend, paired by a third party with a proof transaction that fails")
        spend, proof = rs.spend(reg, [coins[1]])
        same_spend, bad_proof = self.bad_proof_for(rs, reg, coins[1])
        assert_equal(same_spend.wtxid_hex, spend.wtxid_hex)
        assert_equal(bad_proof.txid_hex, proof.txid_hex)
        assert bad_proof.wtxid_hex != proof.wtxid_hex

        victim.setmocktime(int(time.time()))
        attacker = victim.add_p2p_connection(P2PInterface())
        attacker.send_and_ping(msg_inv([CInv(t=MSG_WTX, h=bad_proof.wtxid_int)]))
        victim.bumpmocktime(NONPREF_PEER_TX_DELAY)
        attacker.wait_for_getdata([bad_proof.wtxid_int])
        attacker.send_and_ping(msg_tx(bad_proof))           # an orphan: its parent is the owner's spend
        victim.bumpmocktime(NONPREF_PEER_TX_DELAY + TXID_RELAY_DELAY)
        attacker.wait_for_getdata([spend.txid_int])
        with victim.assert_debug_log([BAD_FACTOR]):
            attacker.send_and_ping(msg_tx(spend))           # the owner's own spend, byte for byte
        assert spend.txid_hex not in victim.getrawmempool()
        assert bad_proof.txid_hex not in victim.getrawmempool()

        self.log.info("Both transactions of the failing pair carry the reason; the proof transaction under its own wtxid")
        res = victim.testmempoolaccept([spend.serialize().hex(), bad_proof.serialize().hex()])
        assert_equal([r.get("allowed", False) for r in res], [False, False])
        assert_equal(res[0]["reject-reason"], BAD_FACTOR)
        assert_equal(res[1]["wtxid"], bad_proof.wtxid_hex)
        assert_equal(res[1]["reject-reason"], BAD_FACTOR)

        self.log.info("The owner broadcasts the valid pair: it reaches the node that saw the failing one")
        assert_equal(owner.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")

        def arrived():
            victim.bumpmocktime(60)
            pool = victim.getrawmempool()
            return spend.txid_hex in pool and proof.txid_hex in pool
        self.wait_until(arrived, timeout=180)
        assert_equal(victim.getmempoolentry(proof.txid_hex)["wtxid"], proof.wtxid_hex)

        self.log.info("The failing proof transaction is not asked for again")
        attacker.last_message.pop("getdata", None)
        attacker.send_and_ping(msg_inv([CInv(t=MSG_WTX, h=bad_proof.wtxid_int)]))
        victim.bumpmocktime(NONPREF_PEER_TX_DELAY + TXID_RELAY_DELAY)
        attacker.sync_with_ping()
        assert "getdata" not in attacker.last_message
        assert_equal(victim.getmempoolentry(proof.txid_hex)["wtxid"], proof.wtxid_hex)

        self.log.info("A third pair, never touched, also arrives; then all three are mined")
        k_spend, k_proof = rs.spend(reg, [coins[2]])
        assert_equal(owner.submitpackage([k_spend.serialize().hex(), k_proof.serialize().hex()], 0)["package_msg"], "success")

        def third_arrived():
            victim.bumpmocktime(60)
            return k_spend.txid_hex in victim.getrawmempool()
        self.wait_until(third_arrived, timeout=180)
        victim.setmocktime(0)
        block = self.generate(owner, 1, sync_fun=both)[0]
        mined = set(victim.getblock(block)["tx"])
        for t in (c_spend, c_proof, spend, proof, k_spend, k_proof):
            assert t.txid_hex in mined


if __name__ == '__main__':
    QSAVEPairRejectFilterTest(__file__).main()
