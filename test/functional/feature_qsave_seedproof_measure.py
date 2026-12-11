#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE integration: measure block validation with seed-proof pairs.

In the runner's EXTENDED list, not the default one: it makes ten proofs
(three provers at a time) and takes tens of minutes.

PROVISIONAL: the BIP drafts do not yet fix the carrier; it may change. This test
uses the paired proof transaction.

Three unconnected nodes on one chain:
  node0  -qsaveproofthreads=1   proofs of a block verified in series
  node1  -par=8                 verified on 8 threads
  node2  -par=8                 the pairs enter the mempool first
For a block with 1 pair and for a full block (the profile's per-block cost
ceiling: 8 P2WPKH pairs, or with --kind=p2tr the Taproot shape's count): the wall time of submitblock, the node's own
"Connect block" bench line, resident memory before and at its sampled peak
(ps, every 50 ms), and the load average. A block with one pair more than the
ceiling allows is refused. On node2 the same full block connects from the
proof cache.
"""
import concurrent.futures
import json
import os
import re
import subprocess
import threading
import time

from test_framework.qsave_factor import (
    FAMILY,
    SEED_LANE,
    attach_factors,
    block_with,
    derive_family_key,
    factor_messages,
    factor_tool,
    load_testtx_tool,
    proof_tx_for,
    sign_first_factor,
    spend_skeleton,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

MANDATORY_HEIGHT = 120
FUND = 100_000_000
FEE = 100_000
RECIPIENT = bytes([0x00, 0x14]) + bytes(20)
PROVERS = 3
THREADS = 8


class QSAVESeedProofMeasure(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--out", dest="out", default="", help="write the figures to this file (JSON)")
        parser.add_argument("--kind", dest="kind", default="p2wpkh", help="the source family measured: p2wpkh (2^16 rows) or p2tr (2^17 rows)")
        parser.add_argument("--full", dest="full", type=int, default=0,
                            help="pairs in a full block: the per-block cost ceiling over the family's cost row (default 8 for p2wpkh, 4 for p2tr)")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.rpc_timeout = 1200
        common = ["-qsavecarrierkind=pair", "-qsaveseedlane=1", f"-qsavemandatoryheight={MANDATORY_HEIGHT}", "-debug=bench"]
        self.extra_args = [common + ["-qsaveproofthreads=1"], common + [f"-par={THREADS}"], common + [f"-par={THREADS}"]]

    def rss_kb(self, node):
        out = subprocess.run(["ps", "-o", "rss=", "-p", str(node.process.pid)], capture_output=True, text=True).stdout.strip()
        return int(out) if out else 0

    def measured_submit(self, node, block):
        raw = block.serialize().hex()
        before = self.rss_kb(node)
        peak = [before]
        stop = threading.Event()

        def sample():
            while not stop.is_set():
                peak[0] = max(peak[0], self.rss_kb(node))
                time.sleep(0.05)
        t = threading.Thread(target=sample)
        t.start()
        load_before = os.getloadavg()
        t0 = time.time()
        res = node.submitblock(raw)
        wall = time.time() - t0
        stop.set()
        t.join()
        fig = dict(wall_seconds=round(wall, 3), rss_before_kb=before, rss_peak_kb=peak[0],
                   load_before=[round(x, 1) for x in load_before], load_after=[round(x, 1) for x in os.getloadavg()],
                   block_weight=block.get_weight(), transactions=len(block.vtx))
        log = os.path.join(node.datadir_path, self.chain, "debug.log")
        with open(log, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.search(r"- Connect block: ([0-9.]+)ms", line)
                if m:
                    fig["connect_block_ms"] = float(m.group(1))
        return res, fig

    def run_test(self):
        n_single, n_par, n_pool = self.nodes
        tool = load_testtx_tool()
        KIND = self.options.kind
        FULL = self.options.full or {"p2wpkh": 8, "p2tr": 4}[KIND]  # SEED_LANE_MAX_BLOCK_COST / the family's cost row
        wallet = MiniWallet(n_single)
        self.generate(wallet, 105)
        st = factor_tool(self, "seed-info", family=FAMILY[KIND], network=3, account=0, change=0, index=0)
        args = dict(family=FAMILY[KIND], network=3, account=0, change=0, index=0)
        key = derive_family_key(tool, KIND, 0)
        prevouts = [{"amount_sat": FUND, "scriptpubkey": st["script_pub_key"]}]
        coins = []
        for _ in range(FULL + 2):
            f = wallet.send_to(from_node=n_single, scriptPubKey=bytes.fromhex(st["script_pub_key"]), amount=FUND)
            coins.append((f["txid"], f["sent_vout"]))
        self.generate(wallet, MANDATORY_HEIGHT - 1 - n_single.getblockcount())
        self.sync_blocks()
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(1, 2)
        for n in self.nodes:
            assert_equal(n.getqsaveinfo()["mandatory_active"], True)

        skels = [spend_skeleton(KIND, key, [c], FUND, FEE, RECIPIENT) for c in coins]
        ppihs = [factor_messages(n_single, s, prevouts, SEED_LANE[KIND], [st["cx"]])["proof_public_inputs_hashes"][0] for s in skels]

        def prove(ppih):
            return factor_tool(self, "seed-prove", **args, amount=FUND, ppih=ppih)
        self.log.info(f"Proving {len(skels)} spends, {PROVERS} provers at a time; load {os.getloadavg()}")
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=PROVERS) as pool:
            results = list(pool.map(prove, ppihs))
        self.log.info(f"  proved in {time.time() - t0:.0f} s wall; each {[round(r['prove_seconds']) for r in results]} s")

        pairs = []
        for skel, r in zip(skels, results):
            tx, stack = attach_factors(n_single, skel, prevouts, SEED_LANE[KIND], [st["cx"]], [bytes.fromhex(r["wire"])])
            sign_first_factor(tx, KIND, key, FUND)
            pairs.append((tx, proof_tx_for(n_single, tx, stack)))

        out = {"kind": KIND, "threads": THREADS, "full_block_pairs": FULL, "proof_bytes": [r["proof_bytes"] for r in results],
               "prove_seconds": [round(r["prove_seconds"]) for r in results], "load_at_start": os.getloadavg()}

        self.log.info("A block with 1 pair: in series, then on 8 threads (one job, so the same)")
        block1 = block_with(n_single, list(pairs[0]))
        for name, node in (("one_pair_series", n_single), ("one_pair_parallel", n_par), ("one_pair_third_node", n_pool)):
            res, fig = self.measured_submit(node, block1)
            assert_equal(res, None)
            out[name] = fig
            self.log.info(f"  {name}: {json.dumps(fig)}")

        self.log.info("One pair more than the per-block cost ceiling allows: refused")
        over = block_with(n_single, [t for pair in pairs[1:2 + FULL] for t in pair])
        t0 = time.time()
        assert_equal(n_single.submitblock(over.serialize().hex()), "qsave-consensus-cost-exceeded")
        out["over_ceiling"] = dict(pairs=FULL + 1, result="qsave-consensus-cost-exceeded", wall_seconds=round(time.time() - t0, 3))
        self.log.info(f"  {json.dumps(out['over_ceiling'])}")

        self.log.info("The pairs of the full block enter the third node's mempool first")
        t0 = time.time()
        for tx, proof in pairs[1:1 + FULL]:
            assert_equal(n_pool.submitpackage([tx.serialize().hex(), proof.serialize().hex()], 0)["package_msg"], "success")
        out["mempool_admission_of_full_block_pairs_seconds"] = round(time.time() - t0, 3)

        self.log.info(f"A full block ({FULL} pairs)")
        full = block_with(n_single, [t for pair in pairs[1:1 + FULL] for t in pair])
        for name, node in (("full_series", n_single), ("full_parallel", n_par), ("full_from_cache", n_pool)):
            res, fig = self.measured_submit(node, full)
            assert_equal(res, None)
            fig["pairs"] = FULL
            out[name] = fig
            self.log.info(f"  {name}: {json.dumps(fig)}")
        assert_equal(len({n.getbestblockhash() for n in self.nodes}), 1)

        if self.options.out:
            with open(self.options.out, "w", encoding="utf-8") as f:
                json.dump(out, f, indent=1)


if __name__ == '__main__':
    QSAVESeedProofMeasure(__file__).main()
