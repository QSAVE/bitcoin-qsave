#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE wallet PSBT: the completion gate of walletprocesspsbt and finalizepsbt,
and of the wallet's send RPCs.

Once the mandatory stage applies to the next block, the two RPCs hand out a
completed transaction only when the rule in force can accept it
(psbt.cpp CheckQSAVECompletion):

  - the consensus structure check accepts the transaction on its own: no
    input is in scope, or it is a valid entry to protective recovery; or
  - the caller gives the paired proof transaction (argument proof_tx) and it
    pairs with the spend by shape. The factor in it is not verified here.

Anything else is refused with a message that names those two ways forward.

  - Before the mandatory stage: both RPCs complete an ordinary PSBT.
  - With the mandatory stage in force for the next block:
      - an ordinary spend with no second factor is refused by both RPCs;
        with sign=false, and with finalize=false, the wallet still updates
        and signs, reports complete=false and returns no transaction; the
        node refuses the transaction itself;
      - a spend to protective recovery is completed by both RPCs, and the
        node accepts it;
      - a registered spend is refused without its proof transaction and
        completed with it, by both RPCs, and the node accepts the pair; a
        proof transaction of another spend is refused, and so is one that
        has the shape and an unreadable witness;
      - a bare multisig output is in scope, as it is in a block: its ordinary
        spend is refused by both RPCs and by the node, and its spend to
        recovery is completed and accepted.

finalizepsbt applies the gate where a transaction is handed out: with
extract=false it returns the finalized PSBT for inspection, in the mandatory
stage too, and with extract=true the same PSBT is refused.

The wallet's send RPCs (sendtoaddress, sendmany, send, sendall, bumpfee) run
the same gate before the transaction is committed. Before the mandatory stage
sendtoaddress sends. With the mandatory stage in force each of them is refused
with the gate's message, and the wallet is as it was: the same unspent coins,
no new wallet transaction, no locked coin, and nothing in the mempool.
A send that commits nothing (add_to_wallet=false, or psbt=true) returns the
finalized PSBT and the txid and leaves out the network transaction.
descriptorprocesspsbt is refused where finalizepsbt is.
signrawtransactionwithwallet is not gated: it is the raw tool the tests use to
make the refused transaction, and the node refuses what it signs.

The node runs the regtest default profile (regtest-qsave-default-v01, the
paired proof transaction is the carrier) with a registry in force. Advance
registration ends at height 112 (inclusive); mandatory height 120.
"""

import copy
from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.messages import COIN, CTxInWitness, tx_from_hex
from test_framework.qsave_factor import derive_family_key
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet
from test_framework.wallet_util import bytes_to_wif, generate_keypair

CUTOFF = 112
QSAVE_MANDATORY_HEIGHT = 120
NO_FACTOR = "spends an output that needs a second factor and carries none (qsave-recovery-record-missing)"
WAYS = ("Two ways forward: send every output to protective recovery with its entry record, "
        "or pass the paired proof transaction that carries the second factor (argument proof_tx)")
NOT_THE_PAIR = "the proof transaction given is not the pair of this transaction"


class QSAVEWalletPSBTTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.add_nodes(1)
        self.start_node(0, RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF) + [
            f"-qsavemandatoryheight={QSAVE_MANDATORY_HEIGHT}",
        ])
        self.import_deterministic_coinbase_privkeys()

    def funded_psbt(self, node):
        return node.walletcreatefundedpsbt(inputs=[], outputs=[{node.getnewaddress(): Decimal("1.0")}])["psbt"]

    def refused_by_both(self, node, psbt, message, *proof):
        """Both RPCs refuse to complete `psbt`. Returns the PSBT the wallet signed."""
        assert_raises_rpc_error(-4, message, node.walletprocesspsbt, psbt, True, "ALL", True, True, *proof)
        signed = node.walletprocesspsbt(psbt=psbt, sign=True, finalize=False)
        assert_equal(signed["complete"], False)
        assert "hex" not in signed
        assert_raises_rpc_error(-26, message, node.finalizepsbt, signed["psbt"], True, *proof)
        return signed["psbt"]

    def completed_by_both(self, node, psbt, *proof):
        """Both RPCs complete `psbt`. Returns the transaction hex."""
        processed = node.walletprocesspsbt(psbt, True, "ALL", True, True, *proof)
        assert_equal(processed["complete"], True)
        signed = node.walletprocesspsbt(psbt=psbt, sign=True, finalize=False)
        final = node.finalizepsbt(signed["psbt"], True, *proof)
        assert_equal(final["complete"], True)
        assert_equal(final["hex"], processed["hex"])
        return processed["hex"]

    def recovery_psbt(self, node, txid, vout, amount_sat, script_hex):
        # The test builder reads the txid in internal byte order and makes the
        # record of a coin that is not a coinbase output.
        entry = node.createqsaverecovery(bytes.fromhex(txid)[::-1].hex(), vout, amount_sat, script_hex, 1000)
        return node.converttopsbt(entry["hex"])

    def run_test(self):
        node = self.nodes[0]
        mini = MiniWallet(node)
        self.generate(node, 3)
        self.generate(mini, 105)
        assert_equal(node.getqsaveinfo()["enabled"], True)
        assert_equal(node.getqsaveinfo()["carrier_kind"], "paired_proof_tx")
        assert_equal(node.getqsavewalletinfo()["mandatory_active_next_block"], False)

        self.log.info("The wallet takes the registered key and a bare multisig key")
        rs = RegisteredSpender(self, node)
        reg = rs.registration(0)
        reg_key = derive_family_key(rs.tool, "p2wpkh", 0)
        ms_priv, ms_pub = generate_keypair(wif=True)
        res = node.importdescriptors([
            {"desc": descsum_create(f"wpkh({bytes_to_wif(reg_key.get_bytes())})"), "timestamp": "now"},
            {"desc": descsum_create(f"multi(1,{ms_priv})"), "timestamp": "now"},
        ])
        assert_equal([r["success"] for r in res], [True, True])
        ms_script = bytes([0x51, 0x21]) + ms_pub + bytes([0x51, 0xae])

        self.log.info("Funding: two registered coins, one bare multisig coin, the record")
        reg_coins = rs.fund(mini, reg, 2)
        ms_fund = mini.send_to(from_node=node, scriptPubKey=ms_script, amount=COIN)
        ms_coin = (ms_fund["txid"], ms_fund["sent_vout"])
        own_address = node.getnewaddress()
        # Before the mandatory stage the wallet sends.
        own_txid = node.sendtoaddress(own_address, 2)
        assert own_txid in node.getrawmempool()
        assert_equal(node.gettransaction(own_txid)["confirmations"], 0)
        self.generate(mini, 1)
        rs.mine_records(mini, [reg])
        assert node.getblockcount() <= CUTOFF

        self.log.info("Before the mandatory stage walletprocesspsbt and finalizepsbt complete a PSBT")
        psbt = self.funded_psbt(node)
        processed = node.walletprocesspsbt(psbt=psbt)
        assert_equal(processed["complete"], True)
        assert "hex" in processed
        assert_equal(node.testmempoolaccept(rawtxs=[processed["hex"]])[0]["allowed"], True)
        signed = node.walletprocesspsbt(psbt=psbt, sign=True, finalize=False)
        final = node.finalizepsbt(signed["psbt"])
        assert_equal(final["complete"], True)
        assert "hex" in final

        self.log.info("Mining to the block before the mandatory height")
        # One wallet transaction is sent now and left unmined (the blocks to
        # the boundary are mined empty): bumpfee is tried on it below.
        self.generate(node, QSAVE_MANDATORY_HEIGHT - 3 - node.getblockcount())
        unmined_txid = node.sendtoaddress(address=node.getnewaddress(), amount=1, replaceable=True)
        for _ in range(2):
            self.generateblock(node, output=mini.get_address(), transactions=[])
        assert_equal(node.getblockcount(), QSAVE_MANDATORY_HEIGHT - 1)
        assert_equal(node.getqsavewalletinfo()["mandatory_active_next_block"], True)
        # The rule in force refuses it for the next block, so it left the mempool.
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.gettransaction(unmined_txid)["confirmations"], 0)

        self.log.info("The wallet's send RPCs are refused before anything is committed")

        def wallet_state():
            return dict(
                unspent=sorted((u["txid"], u["vout"]) for u in node.listunspent(0)),
                txcount=node.getwalletinfo()["txcount"],
                txids=sorted({t["txid"] for t in node.listtransactions("*", 10000)}),
                locked=node.listlockunspent(),
                replaced_by=node.gettransaction(unmined_txid).get("replaced_by_txid"),
            )
        before = wallet_state()
        assert before["unspent"]
        to = node.getnewaddress()
        sends = [
            ("sendtoaddress", lambda: node.sendtoaddress(to, 1)),
            ("sendmany", lambda: node.sendmany("", {to: 1})),
            ("send", lambda: node.send(outputs=[{to: 1}])),
            ("sendall", lambda: node.sendall(recipients=[to])),
            ("bumpfee", lambda: node.bumpfee(unmined_txid)),
        ]
        for name, call in sends:
            self.log.info(f"  {name}")
            assert_raises_rpc_error(-4, NO_FACTOR, call)
            assert_raises_rpc_error(-4, WAYS, call)
            assert_equal(wallet_state(), before)
            assert_equal(node.getrawmempool(), [])
        # A send that commits nothing still answers, with the finalized PSBT
        # and the txid (what building the proof transaction needs) and without
        # the network transaction, which finalizepsbt hands out given proof_tx.
        for options in ({"add_to_wallet": False}, {"psbt": True}):
            uncommitted = node.send(outputs=[{to: 1}], options=options)
            assert_equal(uncommitted["complete"], True)
            assert "psbt" in uncommitted
            assert "txid" in uncommitted
            assert "hex" not in uncommitted
            assert_raises_rpc_error(-26, NO_FACTOR, node.finalizepsbt, uncommitted["psbt"])
            assert_equal(wallet_state(), before)
        # The unmined transaction is given up, so its coins are the wallet's again.
        node.abandontransaction(unmined_txid)

        self.log.info("An ordinary spend with no second factor: refused, and the message names the two ways forward")
        psbt = self.funded_psbt(node)
        assert_raises_rpc_error(-4, NO_FACTOR, node.walletprocesspsbt, psbt)
        assert_raises_rpc_error(-4, WAYS, node.walletprocesspsbt, psbt)
        updated = node.walletprocesspsbt(psbt=psbt, sign=False)
        assert_equal(updated["complete"], False)
        assert "hex" not in updated
        signed_psbt = self.refused_by_both(node, psbt, NO_FACTOR)
        assert_raises_rpc_error(-26, WAYS, node.finalizepsbt, signed_psbt)

        self.log.info("finalizepsbt with extract=false returns the finalized PSBT; with extract=true it is refused")
        inspected = node.finalizepsbt(signed_psbt, False)
        assert_equal(inspected["complete"], True)
        assert "psbt" in inspected
        assert "hex" not in inspected
        assert_raises_rpc_error(-26, NO_FACTOR, node.finalizepsbt, signed_psbt, True)
        assert_raises_rpc_error(-26, NO_FACTOR, node.finalizepsbt, inspected["psbt"], True)
        assert_raises_rpc_error(-26, NO_FACTOR, node.finalizepsbt, inspected["psbt"])
        # descriptorprocesspsbt finalizes too, and is refused in the same way;
        # with finalize=false it returns the PSBT, still not final.
        assert_raises_rpc_error(-26, NO_FACTOR, node.descriptorprocesspsbt, signed_psbt, [])
        assert_raises_rpc_error(-26, NO_FACTOR, node.descriptorprocesspsbt, inspected["psbt"], [], "DEFAULT", True, False)
        unfinished = node.descriptorprocesspsbt(signed_psbt, [], "DEFAULT", True, False)
        assert_equal(unfinished["complete"], False)
        assert "hex" not in unfinished

        self.log.info("The node refuses the transaction itself")
        coin = [u for u in node.listunspent() if u["txid"] == own_txid and u["address"] == own_address][0]
        raw = node.createrawtransaction(
            [{"txid": coin["txid"], "vout": coin["vout"]}],
            [{node.getnewaddress(): coin["amount"] - Decimal("0.0001")}],
        )
        tx = node.signrawtransactionwithwallet(raw)
        assert_equal(tx["complete"], True)
        result = node.testmempoolaccept(rawtxs=[tx["hex"]], maxfeerate=0)
        assert_equal(result[0]["allowed"], False)
        assert_equal(result[0]["reject-reason"], "qsave-recovery-record-missing")

        self.log.info("A spend to protective recovery: completed by both RPCs, accepted by the node")
        psbt = self.recovery_psbt(node, coin["txid"], coin["vout"], int(coin["amount"] * COIN), coin["scriptPubKey"])
        entry_hex = self.completed_by_both(node, psbt)
        assert_equal(node.testmempoolaccept(rawtxs=[entry_hex], maxfeerate=0)[0]["allowed"], True)

        self.log.info("A recovery entry with one output changed is an ordinary spend again: refused")
        changed = tx_from_hex(entry_hex)
        changed.wit.vtxinwit = []
        changed.vout[0].nValue -= 1
        self.refused_by_both(node, node.converttopsbt(changed.serialize().hex()), "second factor")

        self.log.info("A registered spend: refused without its proof transaction, completed with it")
        spend, proof = rs.spend(reg, [reg_coins[0]])
        other_spend, other_proof = rs.spend(reg, [reg_coins[1]])
        proof_hex = proof.serialize().hex()
        unsigned = copy.deepcopy(spend)
        unsigned.wit.vtxinwit = []
        psbt = node.converttopsbt(unsigned.serialize().hex())
        # qsave-pair-proof-tx-missing: the spend has its carrier output and nothing spends it.
        self.refused_by_both(node, psbt, "qsave-pair-proof-tx-missing")
        self.refused_by_both(node, psbt, WAYS)
        spend_hex = self.completed_by_both(node, psbt, proof_hex)
        assert_equal(tx_from_hex(spend_hex).txid_hex, spend.txid_hex)
        accepted = node.testmempoolaccept(rawtxs=[spend_hex, proof_hex], maxfeerate=0)
        assert_equal([r["allowed"] for r in accepted], [True, True])

        self.log.info("A proof transaction that is not this spend's pair: refused")
        self.refused_by_both(node, psbt, NOT_THE_PAIR, other_proof.serialize().hex())
        # The right outpoint and shape, a witness that does not read as chunks or records.
        unreadable = copy.deepcopy(proof)
        unreadable.wit.vtxinwit = [CTxInWitness()]
        unreadable.wit.vtxinwit[0].scriptWitness.stack = [b"\x01\x02\x03"]
        self.refused_by_both(node, psbt, NOT_THE_PAIR, unreadable.serialize().hex())
        assert_raises_rpc_error(-22, "proof_tx decode failed", node.walletprocesspsbt, psbt, True, "ALL", True, True, "00")
        # The gate checks the pair by shape and no more: a proof transaction
        # with one factor byte changed pairs, and the node refuses the pair.
        tampered = copy.deepcopy(proof)
        item = bytearray(tampered.wit.vtxinwit[0].scriptWitness.stack[1])
        item[len(item) // 2] ^= 0xFF
        tampered.wit.vtxinwit[0].scriptWitness.stack[1] = bytes(item)
        tampered_hex = tampered.serialize().hex()
        self.completed_by_both(node, psbt, tampered_hex)
        rej = node.testmempoolaccept(rawtxs=[spend_hex, tampered_hex], maxfeerate=0)[0]
        assert not rej.get("allowed", False)
        assert_equal(rej.get("reject-reason", rej.get("package-error")), "qsave-registered-factor-invalid")

        self.log.info("A bare multisig output is in scope: its ordinary spend is refused")
        ms_amount = Decimal(1)
        psbt = node.createpsbt([{"txid": ms_coin[0], "vout": ms_coin[1]}],
                               [{node.getnewaddress(): ms_amount - Decimal("0.0001")}])
        self.refused_by_both(node, psbt, NO_FACTOR)
        raw = node.createrawtransaction([{"txid": ms_coin[0], "vout": ms_coin[1]}],
                                        [{node.getnewaddress(): ms_amount - Decimal("0.0001")}])
        tx = node.signrawtransactionwithwallet(raw)
        assert_equal(tx["complete"], True)
        result = node.testmempoolaccept(rawtxs=[tx["hex"]], maxfeerate=0)
        assert_equal(result[0]["allowed"], False)
        assert_equal(result[0]["reject-reason"], "qsave-recovery-record-missing")

        self.log.info("The bare multisig output to protective recovery: completed, accepted by the node")
        psbt = self.recovery_psbt(node, ms_coin[0], ms_coin[1], COIN, ms_script.hex())
        entry_hex = self.completed_by_both(node, psbt)
        assert_equal(node.testmempoolaccept(rawtxs=[entry_hex], maxfeerate=0)[0]["allowed"], True)
        assert_equal(node.getrawmempool(), [])


if __name__ == '__main__':
    QSAVEWalletPSBTTest(__file__).main()
