#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE paired proof transaction: an unmodified node accepts blocks that
contain pairs.

Needs a bitcoind and bitcoin-cli built from the upstream commit this fork is
based on, with no QSAVE code, passed as --oldbindir=<dir>. Without it the test
is skipped.

node0 is an upgraded node on the regtest default profile with a registry
(advance registration ends at height 111; the registration record is mined at height 110). Its valid spends
are registered coins spent on the SLH-DSA registered route
(test_framework/qsave_registered_spender.py). The old node is started by hand
from the given directory, on its own data directory, and connects to node0
over the peer-to-peer network.

  1. node0 builds a chain into the mandatory window with a block that holds
     two pairs (admitted to its mempool as packages and mined by its own block
     assembler), and blocks after it.
  2. The old node downloads that chain from node0 and reaches the same tip.
     It has the payments and does not have the carrier outputs.
  3. A block that node0 rejects (a spend without its proof transaction) is
     accepted by the old node: the rules are a tightening, and an old node
     does not enforce them.
  4. On the old node only, the carrier output left by that block is spent by a
     transaction in the proof-transaction shape whose witness holds one item
     of 317,332 bytes: accepted. An old node puts no limit on the size of a
     witness item of an undefined witness version.
"""

import os
import subprocess
import time
import json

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
)
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, p2p_port, rpc_port
from test_framework.wallet import MiniWallet

CUTOFF = 111
RECORD_HEIGHT = 110
OPTIONAL_HEIGHT = 112
MANDATORY_HEIGHT = 120
FUND = 100_000_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
BIG_ITEM = 317_332


class QSAVEPairOldNodeTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--oldbindir", dest="oldbindir", default=None,
                            help="Directory with bitcoind and bitcoin-cli built from the fork's upstream base commit")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-qsavecarrierkind=pair",
            f"-qsaveoptionalheight={OPTIONAL_HEIGHT}",
            f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
        ]]

    def setup_nodes(self):
        registry = RegisteredSpender.registry_args(self.options.tmpdir, CUTOFF)
        self.extra_args = [args + registry for args in self.extra_args]
        super().setup_nodes()

    # ---- the old node ----------------------------------------------------

    def old_cli(self, *args, stdin=None):
        cmd = [os.path.join(self.options.oldbindir, "bitcoin-cli"), "-regtest", f"-datadir={self.old_datadir}",
               f"-rpcport={self.old_rpc_port}"]
        if stdin is not None:
            cmd.append("-stdin")
        cmd += list(args)
        res = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=120)
        if res.returncode != 0:
            raise AssertionError(f"old bitcoin-cli {args[0]} failed: {res.stderr.strip()}")
        return res.stdout.strip()

    def old_submitblock(self, block):
        return self.old_cli("submitblock", stdin=block.serialize().hex() + "\n")

    def start_old_node(self):
        self.old_datadir = os.path.join(self.options.tmpdir, "oldnode")
        os.makedirs(self.old_datadir)
        self.old_rpc_port = rpc_port(self.num_nodes + 1)
        cmd = [os.path.join(self.options.oldbindir, "bitcoind"), "-regtest", f"-datadir={self.old_datadir}",
               f"-rpcport={self.old_rpc_port}", f"-port={p2p_port(self.num_nodes + 1)}", "-listen=0",
               f"-connect=127.0.0.1:{p2p_port(0)}", "-debug=net", "-printtoconsole=0"]
        self.old_proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(120):
            try:
                self.old_cli("getblockcount")
                return
            except (AssertionError, subprocess.TimeoutExpired):
                time.sleep(0.5)
        raise AssertionError("old node did not start")

    def stop_old_node(self):
        try:
            self.old_cli("stop")
            self.old_proc.wait(timeout=60)
        except Exception:
            self.old_proc.kill()

    # ---- helpers -------------------------------------------------------

    def block_on(self, parent_hash, height, ntime, txs):
        block = create_block(int(parent_hash, 16), create_coinbase(height), ntime=ntime, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def make_pair(self, outpoint, fee=1_000_000):
        return self.rs.spend(self.reg, [outpoint], fee=fee)

    def run_test(self):
        if not self.options.oldbindir:
            raise SkipTest("--oldbindir not given")
        node = self.nodes[0]
        wallet = MiniWallet(node)
        self.rs = RegisteredSpender(self, node, fund=FUND, recipient=RECIPIENT)
        self.reg = self.rs.registration(0)
        self.generate(wallet, 105)
        outs = self.rs.fund(wallet, self.reg, 3)
        self.generate(wallet, RECORD_HEIGHT - 1 - node.getblockcount())
        self.rs.mine_records(wallet, [self.reg])
        assert_equal(node.getblockcount(), RECORD_HEIGHT)
        self.generate(wallet, MANDATORY_HEIGHT - node.getblockcount())
        info = node.getqsaveinfo()
        assert_equal(info["mandatory_active"], True)

        self.log.info("node0: two pairs through the mempool into a block, then three more blocks")
        pairs = [self.make_pair(outs[0]), self.make_pair(outs[1], fee=2_000_000)]
        for spend, proof in pairs:
            assert_equal(node.submitpackage([spend.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        pair_block = self.generate(node, 1)[0]
        assert_equal(len(node.getblock(pair_block)["tx"]), 5)
        self.generate(node, 3)
        tip = node.getbestblockhash()
        height = node.getblockcount()

        self.log.info("old node: download the chain from node0")
        self.start_old_node()
        try:
            version = json.loads(self.old_cli("getnetworkinfo"))["subversion"]
            self.log.info(f"  old node is {version}")
            for _ in range(240):
                if self.old_cli("getbestblockhash") == tip:
                    break
                time.sleep(0.5)
            assert_equal(self.old_cli("getbestblockhash"), tip)
            assert_equal(int(self.old_cli("getblockcount")), height)
            old_block = json.loads(self.old_cli("getblock", pair_block))
            assert_equal(old_block["tx"], node.getblock(pair_block)["tx"])
            assert_equal(old_block["confirmations"], 4)
            for spend, proof in pairs:
                # The payment exists on the old node; the carrier output does not.
                assert self.old_cli("gettxout", spend.txid_hex, "0") != ""
                assert_equal(self.old_cli("gettxout", spend.txid_hex, str(len(spend.vout) - 1)), "")
            assert_equal(json.loads(self.old_cli("gettxoutsetinfo"))["txouts"], node.gettxoutsetinfo()["txouts"])

            self.log.info("a block node0 rejects is accepted by the old node")
            spend_c, proof_c = self.make_pair(outs[2])
            ntime = node.getblockheader(tip)["mediantime"] + 1
            lone = self.block_on(tip, height + 1, ntime, [spend_c])
            assert_equal(node.submitblock(lone.serialize().hex()), "qsave-pair-proof-tx-missing")
            assert_equal(node.getbestblockhash(), tip)
            # node0 announces a block that extends its tip before it has
            # validated it (upstream compact-block behaviour), so the old node
            # may already hold this one: "duplicate" then, "" otherwise.
            res = self.old_submitblock(lone)
            assert res in ("", "duplicate"), res
            self.log.info(f"  old node submitblock result: {res!r}")
            for _ in range(60):
                if self.old_cli("getbestblockhash") == lone.hash_hex:
                    break
                time.sleep(0.5)
            assert_equal(self.old_cli("getbestblockhash"), lone.hash_hex)
            assert_equal(node.getbestblockhash(), tip)
            carrier_vout = len(spend_c.vout) - 1
            assert self.old_cli("gettxout", spend_c.txid_hex, str(carrier_vout)) != ""

            self.log.info(f"old node: the carrier output spent with a {BIG_ITEM}-byte witness item")
            big = CTransaction()
            big.version = 2
            big.vin = [CTxIn(COutPoint(spend_c.txid_int, carrier_vout), b"", 0xffffffff)]
            big.vout = [CTxOut(0, bytes.fromhex(info["pair_proof_output_script"]))]
            big.wit.vtxinwit = [CTxInWitness()]
            big.wit.vtxinwit[0].scriptWitness.stack = [proof_c.wit.vtxinwit[0].scriptWitness.stack[0], bytes(BIG_ITEM)]
            self.log.info(f"  transaction weight {big.get_weight()}")
            later = self.block_on(lone.hash_hex, height + 2, ntime + 1, [big])
            assert_equal(self.old_submitblock(later), "")
            assert_equal(self.old_cli("getbestblockhash"), later.hash_hex)
            assert_equal(self.old_cli("gettxout", spend_c.txid_hex, str(carrier_vout)), "")
        finally:
            self.stop_old_node()


if __name__ == '__main__':
    QSAVEPairOldNodeTest(__file__).main()
