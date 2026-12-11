#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""contrib/qsave-wallet/qsave-wallet (a TEST wallet), run as a command, end to end.

Node 0 runs -qsaveprofile=regtest-qsave-lanes-v01: the registered lane (8), the
four seed lanes (9 to 12), the paired proof transaction, a registry whose
advance registration ends at height 112, and the mandatory height 120. The wallet's seed is new, from OS entropy.

  - init: 24 words by default, 12 with --words 12; a mnemonic is imported from
    a file or from standard input and is refused as an argument;
  - status: the registry's entry from getqsaveregistry; address; balance; list;
  - register: the payer. With no coin at an address whose key is public the
    command refuses; --allow-expose consents; a Taproot coin pays without
    consent; --fund-from names the payer. One transaction holds the records
    of the addresses that hold coins, of its own change address and of two
    spare change addresses. After advance registration ends the wallet refuses;
  - to-recovery of a P2PKH coin in the OPTIONAL stage, and its release, in the
    optional stage, by a second wallet directory made from the same mnemonic,
    which builds the release from getqsaverecoveryentry alone;
  - send by the registered route from a P2WPKH, a P2PKH and a Taproot coin:
    the fee from estimateqsavepair at --fee-rate, the change at a registered
    address each time;
  - to-recovery of a P2WPKH coin with the node's reply lost, of a P2SH-P2WPKH
    coin with the request lost and sent again, and of a Taproot coin; release
    of each by the registered route, the Taproot one to a P2WSH destination;
  - send by seed proof from a P2WPKH coin and (unless --skip-taproot) a
    Taproot coin; with --more-proofs also from a P2PKH and a P2SH-P2WPKH
    coin, and a release of a P2WPKH source by seed proof; with
    --recovery-proof a P2PKH coin to recovery and its release by seed proof;
    with --skip-proofs no seed proof at all;
  - negatives: --route registered for a coin whose address is not registered
    is refused by the wallet; a forced factorless send is refused by the node;
    a destination with a mainnet prefix is refused.

Node 1 runs -qsaveprofile=regtest-recovery-v01 with the paired carrier and a
registry whose one entry is SLH-DSA-SHA2-128f: no seed lane, another parameter
set. A wallet imports the public BIP39 test mnemonic there (its first BIP84
address is the BIP84 test vector's). It registers one address under the
registry's entry and spends from it. Its other coins have no second factor:
`send` is refused by the wallet with a message, and with --force-no-factor by
the node.

One seed proof takes one to two minutes on a quiet machine and about 4 GB.
The refusal to run against a mainnet node is tool_qsave_wallet_mainnet.py.
"""

import hashlib
import http.server
import json
import math
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

from test_framework.qsave_factor import LANE_IDS
from test_framework.qsave_registered import SLH_DSA_SHA2_128F, SLH_DSA_SHA2_128S, make_registry, write_registry
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than_or_equal
from test_framework.wallet import MiniWallet

CUTOFF = 112
MANDATORY_HEIGHT = 120
CUTOFF_1 = 104
FUND = 100_000_000
WALLET = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "contrib", "qsave-wallet", "qsave-wallet")
PUBLIC_TEST_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
# m/84'/1'/0'/0/0 of that mnemonic: the BIP84 test vector's key.
TEST_PUBKEY_HASH = "d0c4a3ef09e997b6e99e397e518fe3e41a118ca1"
DEST = encode_segwit_address("bcrt", 0, bytes([0x44]) * 20)   # an address of no relation to any seed here
DEST_SPK = "0014" + "44" * 20
# A P2WSH destination whose witness script is OP_1.
WSH_SCRIPT = "51"
WSH_PROGRAM = hashlib.sha256(bytes.fromhex(WSH_SCRIPT)).digest()
WSH_DEST = encode_segwit_address("bcrt", 0, WSH_PROGRAM)
NO_FACTOR = "qsave-recovery-record-missing"


MANY_ADDRESS = ("p2wpkh", 0)          # registered; three more coins are sent to it
MANY_PATH = "m/84'/1'/0'/0/0"

class LossyProxy(http.server.ThreadingHTTPServer):
    """A loopback proxy in front of a node's RPC port that loses one method's
    traffic. mode "reply": the request reaches the node and the answer is
    dropped. mode "request": the request never reaches the node."""

    def __init__(self, node_url, method, mode):
        parts = urllib.parse.urlparse(node_url)
        self.target = f"http://{parts.hostname}:{parts.port}"
        self.method, self.mode, self.lost = method, mode, 0
        super().__init__(("127.0.0.1", 0), LossyHandler)
        self.url = f"http://{parts.username}:{parts.password}@127.0.0.1:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, daemon=True).start()


class LossyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        lose = json.loads(body).get("method") == self.server.method
        if lose and self.server.mode == "request":
            self.server.lost += 1
            self.close_connection = True
            return
        req = urllib.request.Request(self.server.target, data=body,
                                     headers={"Authorization": self.headers["Authorization"], "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=1200) as r:
                code, data = r.status, r.read()
        except urllib.error.HTTPError as e:
            code, data = e.code, e.read()
        if lose:
            self.server.lost += 1
            self.close_connection = True
            return
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class QSAVEWalletToolTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.rpc_timeout = 1200

    def add_options(self, parser):
        parser.add_argument("--skip-taproot", dest="skip_taproot", action="store_true", help="no Taproot seed proof")
        parser.add_argument("--skip-proofs", dest="skip_proofs", action="store_true", help="no seed proof at all")
        parser.add_argument("--more-proofs", dest="more_proofs", action="store_true",
                            help="also: seed-proof sends from P2PKH and P2SH-P2WPKH, and a release by seed proof (three more proofs)")
        parser.add_argument("--recovery-proof", dest="recovery_proof", action="store_true",
                            help="also: a P2PKH coin to recovery and its release by seed proof (one more proof)")

    def setup_network(self):
        self.add_nodes(2)
        art = make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3_894)
        args0 = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), art)
        args0 += ["-qsaveprofile=regtest-qsave-lanes-v01", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"]
        self.start_node(0, args0)
        # No seed lane, and a registry of another parameter set: a profile on
        # which an unregistered coin has no second factor.
        art1 = make_registry(CUTOFF_1, parameter_set=SLH_DSA_SHA2_128F, verify_cost=100_000)
        args1 = write_registry(os.path.join(self.options.tmpdir, "registry1.bin"), art1)
        args1 += ["-qsaveprofile=regtest-recovery-v01", "-qsavecarrierkind=pair", "-qsaveoptionalheight=1", "-qsavemandatoryheight=115"]
        self.start_node(1, args1)
        # The two nodes enforce different profiles and are not connected.

    # ---- the command -------------------------------------------------------

    def run_wallet(self, node, wallet_dir, *args, expect=0, stdin=None, url=None, both=False):
        """Run the wallet. Returns the parsed JSON (exit 0) or standard error
        (any other exit); with `both`, the two."""
        tool = os.path.join(self.config["environment"]["BUILDDIR"], "bin", "qsave-wallet-tool")
        cmd = [sys.executable, WALLET, "--wallet-dir", wallet_dir, "--tool", tool, "--rpctimeout", "1200", *args]
        env = dict(os.environ)
        env.pop("QSAVE_WALLET_RPCURL", None)
        if url is not None or node is not None:
            env["QSAVE_WALLET_RPCURL"] = url or node.url
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=4 * 3600, env=env, input=stdin)
        if res.returncode != expect:
            raise AssertionError(f"qsave-wallet {' '.join(args)}: exit {res.returncode}, expected {expect}\n{res.stdout}\n{res.stderr}")
        out = json.loads(res.stdout) if expect == 0 else res.stderr
        return (out, res.stderr) if both else out

    def w(self, *args, **kwargs):
        return self.run_wallet(self.nodes[0], self.dir0, *args, **kwargs)

    def coin(self, path, wallet_dir=None):
        """The one coin at `path`, from `list`."""
        rows = [c for c in self.run_wallet(self.nodes[0], wallet_dir or self.dir0, "list")["coins"] if c["path"] == path]
        assert_equal(len(rows), 1)
        return rows[0]

    def mined(self, *txids):
        block = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
        txs = self.nodes[0].getblock(block)["tx"]
        for txid in txids:
            assert txid in txs, f"{txid} was not mined"
        return block

    def pays(self, txid, amount_sat, spk=DEST_SPK):
        out = self.nodes[0].gettxout(txid, 0)
        assert_equal(out["scriptPubKey"]["hex"], spk)
        assert_equal(int(round(out["value"] * 100_000_000)), amount_sat)

    def report(self, what, res):
        parts = [f"route {res['route']}", f"factor {res['factor_bytes']} bytes in {res['factor_seconds']} s"]
        if "prover_seconds" in res:
            parts.append(f"prover {res['prover_seconds']} s, proof {res['proof_bytes']} bytes")
        parts.append(f"spend weight {res['spend_weight']}, proof transaction {res['proof_tx_bytes']} bytes, weight {res['proof_tx_weight']}")
        parts.append(f"pair {res['pair_vsize']} vB, fee {res['fee']}")
        if "estimated_pair_vsize" in res:
            parts.append(f"counted before the factor: {res['estimated_pair_vsize']} vB at {res['fee_rate']} sat/vB")
        self.log.info(f"  {what}: " + "; ".join(parts))

    def fee_covers(self, res):
        """The fee was fixed on a size counted before the factor existed: the
        count is not below the real pair, and the rate asked for is paid."""
        assert_greater_than_or_equal(res["estimated_pair_vsize"], res["pair_vsize"])
        assert_greater_than_or_equal(res["fee"], math.ceil(res["fee_rate"] * res["pair_vsize"]))

    # ---- the test ----------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        tmp = self.options.tmpdir
        self.dir0 = os.path.join(tmp, "wallet0")
        miner = self.miner = MiniWallet(node)
        self.generate(miner, 105, sync_fun=self.no_op)

        self.log.info("init: 24 words from OS entropy by default; files are 0600; a second init is refused")
        out = self.run_wallet(None, self.dir0, "init")
        assert_equal((out["seed"], out["words"], out["entropy_bits"]), ("generated", 24, 256))
        assert "mnemonic" not in out
        for name in ("mnemonic.txt", "seed.hex", "state.json"):
            assert_equal(os.stat(os.path.join(self.dir0, name)).st_mode & 0o777, 0o600)
        with open(os.path.join(self.dir0, "mnemonic.txt")) as f:
            assert_equal(len(f.read().split()), 24)
        assert "never overwrites" in self.run_wallet(None, self.dir0, "init", expect=1)
        out = self.run_wallet(None, os.path.join(tmp, "wallet12"), "init", "--words", "12")
        assert_equal((out["words"], out["entropy_bits"]), (12, 128))

        self.log.info("init: a mnemonic comes from standard input or a 0600 file, never from an argument")
        assert "checksum" in self.run_wallet(None, self.dir0 + "x", "init", "--mnemonic-file", "-", stdin=" ".join(["abandon"] * 12), expect=1)
        assert "unrecognized arguments" in self.run_wallet(None, self.dir0 + "x", "init", "--mnemonic", PUBLIC_TEST_MNEMONIC, expect=2)
        assert not os.path.exists(self.dir0 + "x")
        loose = os.path.join(tmp, "loose-mnemonic.txt")
        with open(loose, "w") as f:
            f.write(PUBLIC_TEST_MNEMONIC + "\n")
        os.chmod(loose, 0o644)
        assert "readable by group or others" in self.run_wallet(None, self.dir0 + "x", "init", "--mnemonic-file", loose, expect=1)

        self.log.info("status: the registry's entry comes from getqsaveregistry")
        st = self.w("status")
        assert_equal(st["chain"], "regtest")
        assert_equal(st["profile_name"], "regtest-qsave-lanes-v01")
        assert_equal(st["mandatory_height"], MANDATORY_HEIGHT)
        assert_equal((st["optional_spend_active"], st["mandatory_active"]), (True, False))
        assert_equal(st["carrier_kind"], "paired_proof_tx")
        assert_equal(st["proof_systems"], LANE_IDS)
        assert_equal(st["registry_cutoff_height"], CUTOFF)
        assert_equal(st["registry_network_id"], 3)
        assert_equal(st["registration_open"], True)
        assert_equal(len(st["recovery_profile_id"]), 64)
        entry = node.getqsaveregistry()["entries"][0]
        assert_equal(st["registry_entries"][0]["parameter_set_name"], "SLH-DSA-SHA2-128s")
        assert_equal(st["registry_entries"][0]["signature_bytes"], entry["signature_bytes"])
        assert_equal(st["registers_under_authority_profile"], entry["authority_profile"])
        # The optional stage is enforced by consensus on this profile: a coin may go to recovery now.
        assert_equal(st["to_recovery_allowed"], True)
        self.log.info(f"  default fee rate {st['fee_rate_default']} sat/vB")

        self.log.info("address: the four types; the node agrees with each")
        addr = {}
        prefix = {"p2wpkh": "bcrt1q", "p2tr": "bcrt1p", "p2pkh": ("m", "n"), "p2sh-p2wpkh": "2"}
        for kind, count in (("p2wpkh", 5), ("p2pkh", 4), ("p2sh-p2wpkh", 2), ("p2tr", 3)):
            for i in range(count):
                a = self.w("address", "--type", kind, "--index", str(i))
                assert a["address"].startswith(prefix[kind])
                assert_equal(node.validateaddress(a["address"])["scriptPubKey"], a["scriptPubKey"])
                addr[(kind, i)] = a
        assert_equal(addr[("p2tr", 1)]["path"], "m/86'/1'/0'/0/1")
        assert_equal(self.w("address", "--type", "p2wpkh")["path"], "m/84'/1'/0'/0/5")
        assert_equal(self.w("balance")["coins"], 0)

        def fund(keys, amount=FUND):
            for key in keys:
                miner.send_to(from_node=node, scriptPubKey=bytes.fromhex(addr[key]["scriptPubKey"]), amount=amount)

        self.log.info("Fund the addresses to be registered")
        registered = [("p2wpkh", 0), ("p2wpkh", 2), ("p2pkh", 0), ("p2pkh", 2), ("p2sh-p2wpkh", 0), ("p2tr", 1), ("p2tr", 2)]
        fund(registered)
        fund([("p2wpkh", 4)], amount=2 * FUND)   # the coin named as the payer of the registration
        rows = self.w("list")["coins"]
        assert_equal(len(rows), 8)
        assert all(not r["confirmed"] for r in rows)
        payer_wallet = self.payer_setup()
        self.generate(miner, 1, sync_fun=self.no_op)
        bal = self.w("balance")
        assert_equal(bal["confirmed_sat"], 9 * FUND)
        assert_equal(bal["by_type_sat"]["p2wpkh"], 4 * FUND)
        rows = self.w("list")["coins"]
        assert all(r["second_factor"] == "seed-proof capable" for r in rows)
        # A Taproot output holds its public key; no other address of a new wallet is exposed.
        assert all(r["public_key_exposed"] == (r["type"] == "p2tr") for r in rows)

        self.log.info("register: --fund-from names the payer; the records, the change address and two spare change addresses")
        payer = self.coin("m/84'/1'/0'/0/4")
        reg = self.w("register", "--fund-from", payer["outpoint"], "--change-addresses", "2", "--fee-rate", "2")
        # The eight addresses that hold coins, the address the change of this
        # transaction goes to, and two unused change addresses.
        assert_equal(len(reg["registered"]), 11)
        assert_equal([r["path"] for r in reg["registered"][-3:]], ["m/84'/1'/0'/1/0", "m/84'/1'/0'/1/1", "m/84'/1'/0'/1/2"])
        assert_equal(reg["spare_change_addresses"], ["m/84'/1'/0'/1/1", "m/84'/1'/0'/1/2"])
        assert_equal(reg["change"]["path"], "m/84'/1'/0'/1/0")
        assert_equal(reg["funding_coin"], payer["outpoint"])
        assert_equal(reg["exposes"], [payer["address"]])
        assert_equal(reg["registry_entry"], {"authority_profile": entry["authority_profile"], "parameter_set": SLH_DSA_SHA2_128S,
                                             "parameter_set_name": "SLH-DSA-SHA2-128s", "record_format": 0x41})
        for r in reg["registered"]:
            assert_equal(len(r["record"]) // 2, 68)
            assert_equal(r["public_key_bytes"], entry["public_key_bytes"])
        regtx = node.getmempoolentry(reg["txid"])
        assert abs(reg["fee"] - 2 * regtx["vsize"]) <= 2, reg   # fixed on a first signed copy; a signature may differ by a byte
        self.log.info(f"  registration: 11 records, {regtx['vsize']} vB, fee {reg['fee']}")
        self.payer_first(payer_wallet)
        self.mined(reg["txid"])
        for r in reg["registered"]:
            assert_equal(node.getqsaveanchor(r["record"])["anchored"], True)
        assert "nothing to register" in self.w("register", expect=1)
        self.payer_second(payer_wallet)
        assert node.getblockcount() <= CUTOFF

        rows = {r["path"]: r for r in self.w("list")["coins"]}

        def outpoint(kind, i):
            return rows[addr[(kind, i)]["path"]]["outpoint"]

        self.optional_stage_recovery(outpoint("p2pkh", 2), payer_wallet)

        self.log.info("Fund the addresses that stay unregistered; pass the end of advance registration and reach the mandatory height")
        unregistered = [("p2wpkh", 1), ("p2wpkh", 3), ("p2tr", 0), ("p2pkh", 1), ("p2pkh", 3), ("p2sh-p2wpkh", 1)]
        fund(unregistered)
        # Three more coins at a registered address, for the transfer of several
        # coins of one address. An address is registered, not a coin.
        fund([MANY_ADDRESS] * 3)
        # Five more unregistered P2WPKH coins, for the mover-tag cases (funded
        # here: after the mandatory height the miner's spends need a factor).
        self.mover_coins = []
        # (The fourth and fifth are at ONE address: they go to recovery together.)
        for i in (20, 21, 22, 23, 23, 25):
            a = self.w("address", "--type", "p2wpkh", "--index", str(i))
            f = miner.send_to(from_node=node, scriptPubKey=bytes.fromhex(a["scriptPubKey"]), amount=FUND)
            self.mover_coins.append(f"{f['txid']}:{f['sent_vout']}")
        self.generate(miner, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        st = self.w("status")
        assert_equal((st["mandatory_active"], st["registration_open"]), (True, False))
        assert "advance registration ended at height 112" in self.w("register", "--type", "p2wpkh", "--index", "1", expect=1)

        self.log.info("list: the second factor of each coin")
        rows = {r["path"]: r for r in self.w("list")["coins"]}
        still_registered = [k for k in registered if k != ("p2pkh", 2)]
        for kind, i in still_registered:
            row = rows[addr[(kind, i)]["path"]]
            assert_equal((row["type"], row["second_factor"], row["routes"], row["confirmed"]), (kind, "registered", ["registered", "seedproof"], True))
        for kind, i in unregistered:
            row = rows[addr[(kind, i)]["path"]]
            assert_equal((row["type"], row["second_factor"], row["routes"]), (kind, "seed-proof capable", ["seedproof"]))
        # The change of the registration transaction is at an address that transaction registered.
        assert_equal(rows["m/84'/1'/0'/1/0"]["second_factor"], "registered")

        self.log.info("Negative: a mainnet destination is refused before anything else")
        for bad in ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"):
            assert "refusing a mainnet address" in self.w("send", "--to", bad, "--amount", "0.1", expect=1)
        assert "another network" in self.w("send", "--to", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "--amount", "0.1", expect=1)

        self.log.info("Negative: the registered route for a coin whose address is not registered is refused by the wallet")
        err = self.w("send", "--to", DEST, "--amount", "0.5", "--route", "registered", "--coin", outpoint("p2wpkh", 1), expect=1)
        assert "has the registered route available: nothing is sent" in err

        self.log.info("Negative: a forced factorless send is refused by the node")
        err = self.w("send", "--to", DEST, "--amount", "0.5", "--force-no-factor", "--coin", outpoint("p2wpkh", 3), expect=1)
        assert "the node refuses the transaction" in err and NO_FACTOR in err, err
        assert node.gettxout(*self.split(outpoint("p2wpkh", 3))) is not None

        self.log.info("send by the registered route: P2WPKH, P2PKH, Taproot; the fee from estimateqsavepair; the change at a registered address")
        # The two spare change addresses, then, with none left after
        # advance registration ends, the address the coin was at.
        expect_change = {"p2wpkh": "m/84'/1'/0'/1/1", "p2pkh": "m/84'/1'/0'/1/2", "p2tr": "m/86'/1'/0'/0/1"}
        fee_args = {"p2wpkh": ["--fee-rate", "5"], "p2pkh": [], "p2tr": ["--fee", "5000"]}
        for kind in ("p2wpkh", "p2pkh", "p2tr"):
            i = 1 if kind == "p2tr" else 0
            res = self.w("send", "--to", DEST, "--amount", "0.25", "--coin", outpoint(kind, i), *fee_args[kind])
            assert_equal(res["route"], "registered")
            self.report(kind, res)
            if kind == "p2tr":
                assert_equal(res["fee"], 5000)
                assert "returns to the address the coin was at" in res["change"]["note"]
            else:
                rate = 5 if kind == "p2wpkh" else st["fee_rate_default"]
                est = node.estimateqsavepair("registered", kind, 1, 2, rate)
                assert_equal((res["fee_rate"], res["fee"], res["estimated_pair_vsize"]), (rate, est["fee_sat"], est["pair_vsize"]))
                self.fee_covers(res)
                assert_greater_than_or_equal(est["proof_tx_weight"], res["proof_tx_weight"])
            assert_equal((res["change"]["path"], res["change"]["second_factor"]), (expect_change[kind], "registered"))
            assert_equal(res["change"]["amount_sat"], FUND - 25_000_000 - res["fee"])
            self.mined(res["txid"], res["proof_txid"])
            self.pays(res["txid"], 25_000_000)
            assert node.gettxout(*self.split(outpoint(kind, i))) is None
            change = self.coin(expect_change[kind])
            assert_equal((change["outpoint"], change["second_factor"]), (f"{res['txid']}:1", "registered"))

        self.recovery_and_release(outpoint)
        self.many_to_recovery(outpoint)
        self.mover_tags(payer_wallet)
        self.asset_coin_alone()
        self.no_factor_on_node1()

        proofs = [("p2wpkh", 1)] + ([] if self.options.skip_taproot else [("p2tr", 0)])
        if self.options.more_proofs:
            proofs += [("p2pkh", 1), ("p2sh-p2wpkh", 1)]
        if self.options.skip_proofs:
            self.log.info("--skip-proofs: no seed proof is made")
            return
        self.log.info(f"send by seed proof: {', '.join(k for k, _ in proofs)}")
        for kind, i in proofs:
            res = self.w("send", "--to", DEST, "--amount", "0.25", "--coin", outpoint(kind, i))
            assert_equal(res["route"], "seedproof")
            self.report(kind, res)
            # The estimate counts the proof at the size cap of its family.
            est = node.estimateqsavepair("seed", kind, 1, 2, st["fee_rate_default"])
            extra = 12 if kind == "p2tr" else 3 if kind == "p2pkh" else 1 if kind == "p2sh-p2wpkh" else 0   # the change output beyond a P2WPKH one
            assert_equal(res["estimated_pair_vsize"], est["pair_vsize"] + extra)
            self.fee_covers(res)
            assert_greater_than_or_equal(est["proof_tx_weight"], res["proof_tx_weight"])
            assert_equal(res["change"]["second_factor"], "seed-proof capable")
            self.mined(res["txid"], res["proof_txid"])
            self.pays(res["txid"], 25_000_000)
            assert node.gettxout(*self.split(outpoint(kind, i))) is None

        releases = ([("p2wpkh", 3)] if self.options.more_proofs else []) + ([("p2pkh", 3)] if self.options.recovery_proof else [])
        for kind, i in releases:
            self.log.info(f"to-recovery of an unregistered {kind} coin, then release by seed proof")
            rec = self.w("to-recovery", "--coin", outpoint(kind, i))
            self.mined(rec["txid"])
            assert "has not the registered route" in self.w("release", "--coin", rec["recovery_outpoint"], "--to", DEST, "--route", "registered", expect=1)
            res = self.w("release", "--coin", rec["recovery_outpoint"], "--to", DEST)
            assert_equal(res["route"], "seedproof")
            self.report(f"release ({kind})", res)
            self.fee_covers(res)
            self.mined(res["txid"], res["proof_txid"])
            self.pays(res["txid"], rec["amount_sat"] - res["fee"])

    @staticmethod
    def split(outpoint):
        txid, vout = outpoint.split(":")
        return txid, int(vout)

    # ---- who pays for a registration ---------------------------------------

    def payer_setup(self):
        """A second wallet on node 0, with one coin at one P2WPKH address."""
        node = self.nodes[0]
        wdir = os.path.join(self.options.tmpdir, "walletP")
        self.run_wallet(None, wdir, "init", "--words", "12")
        a = {}
        for kind, i in (("p2wpkh", 0), ("p2wpkh", 1), ("p2tr", 0)):
            a[(kind, i)] = self.run_wallet(node, wdir, "address", "--type", kind, "--index", str(i))
        self.miner.send_to(from_node=node, scriptPubKey=bytes.fromhex(a[("p2wpkh", 0)]["scriptPubKey"]), amount=FUND)
        return wdir, a

    def payer_first(self, payer_wallet):
        node = self.nodes[0]
        wdir, a = payer_wallet
        self.log.info("register: with no coin at an address whose key is public, the wallet refuses and names the address")
        err = self.run_wallet(node, wdir, "register", expect=1)
        assert "reveals that address's public key" in err and "Nothing is sent" in err, err
        assert a[("p2wpkh", 0)]["address"] in err and "--allow-expose" in err and "--fund-from" in err
        assert "not this wallet's" in self.run_wallet(node, wdir, "register", "--allow-expose", DEST, expect=1)
        assert_equal(len(node.getrawmempool()), 1)   # the first wallet's registration only
        self.log.info("register --allow-expose ADDRESS: the consent; the output says which address is exposed")
        reg = self.run_wallet(node, wdir, "register", "--allow-expose", a[("p2wpkh", 0)]["address"], "--change-addresses", "0")
        assert_equal(reg["exposes"], [a[("p2wpkh", 0)]["address"]])
        assert_equal([r["path"] for r in reg["registered"]], ["m/84'/1'/0'/0/0", "m/84'/1'/0'/1/0"])
        self.payer_reg = reg

    def payer_second(self, payer_wallet):
        node = self.nodes[0]
        wdir, a = payer_wallet
        assert_equal(node.getqsaveanchor(self.payer_reg["registered"][0]["record"])["anchored"], True)
        self.log.info("register: a Taproot coin pays without consent (its key is in its script), though a larger coin is there")
        self.miner.send_to(from_node=node, scriptPubKey=bytes.fromhex(a[("p2wpkh", 1)]["scriptPubKey"]), amount=FUND)
        self.miner.send_to(from_node=node, scriptPubKey=bytes.fromhex(a[("p2tr", 0)]["scriptPubKey"]), amount=FUND // 2)
        self.generate(self.miner, 1, sync_fun=self.no_op)
        taproot = self.coin("m/86'/1'/0'/0/0", wdir)
        assert_equal(taproot["public_key_exposed"], True)
        assert_equal(self.coin("m/84'/1'/0'/0/1", wdir)["public_key_exposed"], False)
        reg = self.run_wallet(node, wdir, "register", "--change-addresses", "0")
        assert_equal((reg["funding_coin"], reg["exposes"]), (taproot["outpoint"], []))
        assert_equal([r["path"] for r in reg["registered"]], ["m/86'/1'/0'/0/0", "m/84'/1'/0'/0/1", "m/86'/1'/0'/1/0"])
        self.mined(reg["txid"])
        for r in reg["registered"]:
            assert_equal(node.getqsaveanchor(r["record"])["anchored"], True)

    # ---- recovery ----------------------------------------------------------

    def optional_stage_recovery(self, coin, payer_wallet):
        """A registered P2PKH coin goes to recovery in the optional stage and
        is released there by another wallet directory of the same seed."""
        node = self.nodes[0]
        assert_equal(node.getqsaveinfo()["mandatory_active"], False)
        self.log.info("to-recovery of a P2PKH coin in the optional stage: the release rule is in force, so the wallet sends it")
        rec = self.w("to-recovery", "--coin", coin, "--fee-rate", "2")
        # The fee is fixed on a first signed copy; a signature may differ by a byte.
        assert abs(rec["fee"] - 2 * math.ceil(rec["weight"] / 4)) <= 2, rec
        self.check_transfer_lock(node, rec)
        self.mined(rec["txid"])
        assert_equal(node.gettxout(rec["txid"], 0)["scriptPubKey"]["hex"], rec["recovery_script_pub_key"])

        self.log.info("release of a recovery output the wallet did not make: built from getqsaverecoveryentry")
        other = os.path.join(self.options.tmpdir, "wallet0b")
        out = self.run_wallet(None, other, "init", "--mnemonic-file", os.path.join(self.dir0, "mnemonic.txt"))
        assert_equal((out["seed"], out["words"]), ("imported", 24))
        with open(os.path.join(other, "state.json")) as f:
            assert_equal(json.load(f)["recovery"], {})
        # A wallet of another seed: the node describes the output, and its source is not that wallet's.
        err = self.run_wallet(node, payer_wallet[0], "release", "--coin", rec["recovery_outpoint"], "--to", DEST, expect=1)
        assert "was not at an address of this wallet" in err, err
        assert "an outpoint is written TXID:VOUT" in self.run_wallet(node, other, "release", "--coin", "nothing", "--to", DEST, expect=1)
        err = self.run_wallet(node, other, "release", "--coin", f"{rec['txid']}:1", "--to", DEST, expect=1)
        assert "the node does not have it" in err, err   # the record's carrier output
        ordinary = self.coin("m/84'/1'/0'/1/0")["outpoint"]
        err = self.run_wallet(node, other, "release", "--coin", ordinary, "--to", DEST, expect=1)
        assert "did not make that recovery output and the node does not describe it" in err, err
        res = self.run_wallet(node, other, "release", "--coin", rec["recovery_outpoint"], "--to", DEST, "--route", "registered", "--fee-rate", "3")
        assert_equal((res["route"], res["made_by"], res["source"]["path"]), ("registered", "the node", "m/44'/1'/0'/0/2"))
        self.report("release (p2pkh, optional stage, from the node's answer)", res)
        self.fee_covers(res)
        assert_equal(res["fee"], 3 * res["estimated_pair_vsize"])
        self.mined(res["txid"], res["proof_txid"])
        self.pays(res["txid"], rec["amount_sat"] - res["fee"])
        assert_equal(node.getqsaveinfo()["mandatory_active"], False)
        # The wallet that made the output still lists its entry; the output is spent.
        assert_equal(self.w("list")["in_recovery"], [])
        assert "spent already" in self.w("release", "--coin", rec["recovery_outpoint"], "--to", DEST, expect=1)

    def recovery_and_release(self, outpoint):
        node = self.nodes[0]
        self.log.info("to-recovery with a lost reply (P2WPKH), a lost request sent again (P2SH-P2WPKH), and of a Taproot coin; release by the registered route")
        for kind, i in (("p2wpkh", 2), ("p2sh-p2wpkh", 0), ("p2tr", 2)):
            coin = outpoint(kind, i)
            if kind == "p2wpkh":
                # The node takes the transaction and its answer is lost.
                proxy = LossyProxy(node.url, "sendrawtransaction", "reply")
                self.w("to-recovery", "--coin", coin, expect=1, url=proxy.url)
                proxy.shutdown()
                assert_greater_than_or_equal(proxy.lost, 1)
                assert_equal(len(node.getrawmempool()), 1)
                listed, notes = self.w("list", both=True)
                assert "prepared in an earlier run with no reply recorded; the node has it" in notes, notes
                assert_equal(len(listed["in_recovery"]), 1)
                rec = {"txid": node.getrawmempool()[0], "recovery_outpoint": listed["in_recovery"][0]["outpoint"],
                       "amount_sat": listed["in_recovery"][0]["amount_sat"], "fee": FUND - listed["in_recovery"][0]["amount_sat"]}
                assert_equal(rec["recovery_outpoint"], f"{rec['txid']}:0")
                rec["recovery_script_pub_key"] = node.gettxout(rec["txid"], 0, True)["scriptPubKey"]["hex"]
            elif kind == "p2sh-p2wpkh":
                # The transaction never reaches the node.
                proxy = LossyProxy(node.url, "sendrawtransaction", "request")
                self.w("to-recovery", "--coin", coin, expect=1, url=proxy.url)
                proxy.shutdown()
                assert_greater_than_or_equal(proxy.lost, 1)
                assert_equal(node.getrawmempool(), [])
                listed, notes = self.w("list", both=True)
                assert "the node does not have it" in notes and "sends the same transaction again" in notes, notes
                assert_equal([r["second_factor"] for r in listed["in_recovery"]], ["prepared, not seen by the node"])
                assert coin in [r["outpoint"] for r in listed["coins"]]
                prepared = listed["in_recovery"][0]["outpoint"]
                rec = self.w("to-recovery", "--coin", coin)
                assert_equal((rec["sent_again"], rec["recovery_outpoint"]), (True, prepared))
            else:
                rec = self.w("to-recovery", "--coin", coin)
                assert_equal(rec["sent_again"], False)
            assert_equal(rec["amount_sat"], FUND - rec["fee"])
            self.mined(rec["txid"])
            assert_equal(node.gettxout(rec["txid"], 0)["scriptPubKey"]["hex"], rec["recovery_script_pub_key"])
            assert_equal(node.gettxout(rec["txid"], 0)["scriptPubKey"]["type"], "witness_v0_scripthash")
            assert node.gettxout(*self.split(coin)) is None
            listed = [r for r in self.w("list")["in_recovery"] if r["outpoint"] == rec["recovery_outpoint"]]
            assert_equal((listed[0]["source_type"], listed[0]["second_factor"], listed[0]["made_by"]), (kind, "in recovery", "this wallet"))
            assert_equal(self.w("balance")["in_recovery_sat"], rec["amount_sat"])
            to, spk, extra = DEST, DEST_SPK, []
            if kind == "p2tr":
                self.log.info("release to a P2WSH destination: refused without its witness script, or with another; sent with it")
                to, spk = WSH_DEST, "0020" + WSH_PROGRAM.hex()
                err = self.w("release", "--coin", rec["recovery_outpoint"], "--to", to, expect=1)
                assert "a P2WSH destination needs its witness script" in err, err
                err = self.w("release", "--coin", rec["recovery_outpoint"], "--to", to, "--dest-witness-script", "52", expect=1)
                assert "does not hash to that P2WSH address" in err, err
                err = self.w("release", "--coin", rec["recovery_outpoint"], "--to", DEST, "--dest-witness-script", WSH_SCRIPT, expect=1)
                assert "for a P2WSH destination only" in err, err
                extra = ["--dest-witness-script", WSH_SCRIPT, "--fee-rate", "3"]
            res = self.w("release", "--coin", rec["recovery_outpoint"], "--to", to, *extra)
            assert_equal((res["route"], res["made_by"]), ("registered", "this wallet"))
            self.report(f"release ({kind})", res)
            self.fee_covers(res)
            self.mined(res["txid"], res["proof_txid"])
            self.pays(res["txid"], rec["amount_sat"] - res["fee"], spk)
            assert_equal(self.w("list")["in_recovery"], [])
            assert "spent already" in self.w("release", "--coin", rec["recovery_outpoint"], "--to", DEST, expect=1)

    def check_transfer_lock(self, node, rec):
        """A transfer to recovery carries the lock time under which no block
        below the height that protects a recovery output can include it,
        and on every input the sequence that makes it effective."""
        info = node.getqsaveinfo()
        relay_only = "relay" in (info.get("optional_stage_mode"), info["deployment_profile"].get("optional_stage_mode"))
        protected_from = info["mandatory_height"] if relay_only else info["optional_spend_height"]
        tx = node.getrawtransaction(rec["txid"], True)
        if protected_from <= 1:
            assert_equal((rec["lock_time"], tx["locktime"]), (0, 0))
            return
        assert_equal((rec["lock_time"], tx["locktime"]), (protected_from - 1, protected_from - 1))
        assert_equal([i["sequence"] for i in tx["vin"]], [0xfffffffe] * len(tx["vin"]))

    def many_to_recovery(self, outpoint):
        """to-recovery --coins: three coins of ONE address in one transaction,
        each to its own recovery output, each released on its own. The wallet
        and the node refuse coins of different addresses in one transfer."""
        node = self.nodes[0]
        self.log.info("to-recovery --coins: three coins of one registered P2WPKH address in one transaction")
        coins = [r for r in self.w("list")["coins"] if r["path"] == MANY_PATH]
        assert_equal(len(coins), 3)
        names = [c["outpoint"] for c in coins]
        assert "two or more different coins" in self.w("to-recovery", "--coins", names[0], expect=1)
        assert "two or more different coins" in self.w("to-recovery", "--coins", f"{names[0]},{names[0]}", expect=1)
        assert "not both" in self.w("to-recovery", "--coin", names[0], "--coins", ",".join(names), expect=1)
        assert "needs --coin" in self.w("to-recovery", expect=1)
        # Coins at two addresses are not moved together.
        elsewhere = self.coin("m/86'/1'/0'/0/1")["outpoint"]   # the change of the Taproot send
        err = self.w("to-recovery", "--coins", f"{names[0]},{elsewhere}", expect=1)
        assert "coins of ONE address, nothing is sent" in err, err
        err = self.w("to-recovery", "--coins", ",".join(names), "--fee", "90000", expect=1)
        assert "caps what each of these 3 coins pays" in err and "nothing is sent" in err, err
        assert_equal(node.getrawmempool(), [])
        # A coin that may carry an inscription or Runes is not moved beside others.
        err = self.w("to-recovery", "--coins", ",".join(names), "--asset-coin", names[1], expect=1)
        assert "goes to recovery alone, nothing is sent" in err and names[1] in err and names[0] not in err.split("Move each")[0], err
        err = self.w("to-recovery", "--coins", ",".join(names), "--assume-assets", expect=1)
        assert all(n in err for n in names) and "goes to recovery alone" in err, err
        assert "is not a coin of this transfer" in self.w("to-recovery", "--coins", ",".join(names), "--asset-coin", "00" * 32 + ":0", expect=1)
        assert_equal(node.getrawmempool(), [])
        rec = self.w("to-recovery", "--coins", ",".join(names), "--fee-rate", "2")
        assert_equal((rec["sent_again"], len(rec["recovery_outputs"])), (False, 3))
        tx = node.getrawtransaction(rec["txid"], True)
        assert_equal(len(tx["vin"]), 3)
        self.check_transfer_lock(node, rec)
        self.mined(rec["txid"])
        outs = rec["recovery_outputs"]
        share = outs[0]["fee"]
        assert_equal(rec["fee"], 3 * share)
        scripts = set()
        for i, (coin, out) in enumerate(zip(coins, outs)):
            # Output i is input i's: its own script, its coin's value less an equal share of the fee.
            assert_equal((out["recovery_outpoint"], out["source"], out["fee"]), (f"{rec['txid']}:{i}", coin["outpoint"], share))
            assert_equal(tx["vin"][i]["txid"] + ":" + str(tx["vin"][i]["vout"]), coin["outpoint"])
            assert_equal(out["amount_sat"], coin["amount_sat"] - share)
            utxo = node.gettxout(rec["txid"], i)
            assert_equal((utxo["scriptPubKey"]["hex"], utxo["scriptPubKey"]["type"]), (out["recovery_script_pub_key"], "witness_v0_scripthash"))
            assert node.gettxout(*self.split(coin["outpoint"])) is None
            scripts.add(out["recovery_script_pub_key"])
            e = node.getqsaverecoveryentry(rec["txid"], i)
            assert_equal((e["entry_inputs"], e["recovery_vouts"], len(e["sources"])), (3, [i], 1))
            assert_equal(e["sources"][0]["txid"] + ":" + str(e["sources"][0]["vout"]), coin["outpoint"])
        # One address, three coins: three different recovery scripts (each names its own source coin).
        assert_equal(len(scripts), 3)
        mine = [o["recovery_outpoint"] for o in outs]
        listed = {r["outpoint"]: r for r in self.w("list")["in_recovery"]}
        assert all(o in listed for o in mine)

        self.log.info("  each output is released on its own; the others stay in recovery")
        # Another wallet directory of the same seed releases the first from the node's answer alone.
        other = os.path.join(self.options.tmpdir, "wallet0b")
        res = self.run_wallet(node, other, "release", "--coin", outs[0]["recovery_outpoint"], "--to", DEST, "--route", "registered")
        assert_equal((res["route"], res["made_by"], res["source"]["path"]), ("registered", "the node", MANY_PATH))
        self.fee_covers(res)
        self.mined(res["txid"], res["proof_txid"])
        self.pays(res["txid"], outs[0]["amount_sat"] - res["fee"])
        for k in (1, 2):
            still = [r["outpoint"] for r in self.w("list")["in_recovery"]]
            assert all(o in still for o in mine[k:]) and mine[k - 1] not in still
            res = self.w("release", "--coin", outs[k]["recovery_outpoint"], "--to", DEST)
            assert_equal((res["route"], res["made_by"]), ("registered", "this wallet"))
            self.report(f"release (output {k + 1} of three coins of one address)", res)
            self.fee_covers(res)
            self.mined(res["txid"], res["proof_txid"])
            self.pays(res["txid"], outs[k]["amount_sat"] - res["fee"])
        assert not any(o in [r["outpoint"] for r in self.w("list")["in_recovery"]] for o in mine)

    def asset_coin_alone(self):
        """A coin that may carry an inscription or Runes
        goes to recovery alone, and the wallet says which satoshis pay the fee."""
        node = self.nodes[0]
        coin = self.mover_coins[5]
        self.log.info("to-recovery of a coin flagged as one that may carry an inscription or Runes: alone")
        assert "is not a coin of this transfer" in self.w("to-recovery", "--coin", coin, "--asset-coin", "00" * 32 + ":0", expect=1)
        rec = self.w("to-recovery", "--coin", coin, "--asset-coin", coin, "--fee-rate", "2")
        tx = node.getrawtransaction(rec["txid"], True)
        # One input: the coin. Its recovery output first, holding everything
        # but the fee; every other output holds nothing and is OP_RETURN with
        # a data push (6a then a push opcode, never 6a5d, the runestone mark).
        assert_equal([i["txid"] + ":" + str(i["vout"]) for i in tx["vin"]], [coin])
        values = [int(round(o["value"] * 100_000_000)) for o in tx["vout"]]
        assert_equal((values[0], sum(values[1:])), (FUND - rec["fee"], 0))
        assert_equal(tx["vout"][0]["scriptPubKey"]["hex"], rec["recovery_script_pub_key"])
        for o in tx["vout"][1:]:
            spk = o["scriptPubKey"]["hex"]
            assert spk.startswith("6a") and not spk.startswith("6a5d"), spk
        kept = FUND - rec["fee"]
        assert_equal(rec["asset_coin"]["kept_satoshis"], f"0 to {kept - 1} of the coin, in the recovery output")
        assert_equal(rec["asset_coin"]["fee_satoshis"], f"{kept} to {FUND - 1} of the coin (the last {rec['fee']})")
        assert "first" in rec["asset_coin"]["note"] and "Runes" in rec["asset_coin"]["note"]
        self.mined(rec["txid"])
        assert coin not in [r["outpoint"] for r in self.w("list")["coins"]]

    def mover_tags(self, payer_wallet):
        """Proof of who moved a coin to recovery. The
        mover's tag is the entry record's nonce; the claim is signed with the
        mover's SLH-DSA key. `payer_wallet` is a wallet of another seed: the
        operator with a key of its own, and the third party that verifies."""
        node = self.nodes[0]
        other = payer_wallet[0]
        coins = self.mover_coins

        def verify(claim, wallet_dir=other):
            return self.run_wallet(node, wallet_dir, "mover-verify", "--claim-file", "-", stdin=json.dumps(claim))

        def refused(claim, why):
            res = verify(claim)
            assert_equal(res["valid"], False)
            assert why in res["reason"], res

        key_a = self.w("mover-key")["public_key"]
        key_p = self.run_wallet(node, other, "mover-key")["public_key"]
        assert key_a != key_p and len(key_a) == 64
        assert_equal(self.w("mover-key")["public_key"], key_a)

        self.log.info("to-recovery --mover-key: the entry's nonce is the tag; the mover's claim verifies")
        t1 = self.w("to-recovery", "--coin", coins[0], "--mover-key")
        self.mined(t1["txid"])
        m1 = t1["mover"]
        assert_equal((m1["public_key"], m1["key_from"]), (key_a, "this wallet"))
        assert_equal(m1["tag"], hashlib.sha256(b"QSAVE/v1/mover" + bytes([3]) + bytes.fromhex(key_a) + bytes.fromhex(m1["random"])).hexdigest())
        assert_equal(node.getqsaverecoveryentry(t1["txid"], 0)["recovery_nonce"], m1["tag"])
        payee = "a7" * 32
        claim1 = self.w("mover-claim", "--coin", t1["recovery_outpoint"], "--payee", payee)
        assert_equal((claim1["txid"], claim1["vout"], claim1["public_key"], claim1["random"], claim1["payee"]),
                     (t1["txid"], 0, key_a, m1["random"], payee))
        assert_equal(len(claim1["signature"]) // 2, 7856)
        res = verify(claim1)
        assert_equal((res["valid"], res["payee"], res["amount_sat"]), (True, payee, t1["amount_sat"]))
        assert_equal(verify(claim1, self.dir0)["valid"], True)

        self.log.info("  refused: an altered payee, another network, a signature cut short")
        refused(dict(claim1, payee="a8" * 32), "signature")
        refused(dict(claim1, network_id="00" * 32), "another network")
        refused(dict(claim1, signature=claim1["signature"][:-2]), "signature")
        assert "does not hold a claim" in self.run_wallet(node, other, "mover-verify", "--claim-file", "-", stdin="{}", expect=1)

        self.log.info("  a second transfer by the same mover has an unrelated tag; the first claim does not fit it")
        t2 = self.w("to-recovery", "--coin", coins[1], "--mover-key")
        self.mined(t2["txid"])
        m2 = t2["mover"]
        assert_equal(m2["public_key"], key_a)
        assert m2["random"] != m1["random"] and m2["tag"] != m1["tag"]
        refused(dict(claim1, txid=t2["txid"]), "tag")
        assert_equal(verify(self.w("mover-claim", "--coin", t2["recovery_outpoint"]))["valid"], True)

        self.log.info("  refused: a claim with another key for the first transfer")
        claim_p = self.run_wallet(node, other, "mover-claim", "--coin", t1["recovery_outpoint"], "--random", m1["random"], "--payee", payee)
        assert_equal(claim_p["public_key"], key_p)
        refused(claim_p, "tag")
        # The other key's signature under the mover's public key and random bytes: the tag fits, the signature does not.
        refused(dict(claim1, signature=claim_p["signature"]), "signature")

        self.log.info("to-recovery with no mover key: no mover tag, and the transfer works as before")
        t3 = self.w("to-recovery", "--coin", coins[2])
        assert_equal(t3["mover"], "no mover tag")
        self.mined(t3["txid"])
        assert_equal(node.gettxout(t3["txid"], 0)["scriptPubKey"]["hex"], t3["recovery_script_pub_key"])
        assert "no mover tag" in self.w("mover-claim", "--coin", t3["recovery_outpoint"], expect=1)
        refused(dict(claim1, txid=t3["txid"]), "tag")
        forced = self.w("mover-claim", "--coin", t3["recovery_outpoint"], "--random", "11" * 32)
        refused(forced, "tag")

        self.log.info("to-recovery --coins --mover-pubkey-file: an operator's own key; one tag for the transaction, a claim for each output")
        key_file = os.path.join(self.options.tmpdir, "mover.pub")
        with open(key_file, "w") as f:
            f.write(key_p + "\n")
        assert "not both" in self.w("to-recovery", "--coins", f"{coins[3]},{coins[4]}", "--mover-key", "--mover-pubkey-file", key_file, expect=1)
        t4 = self.w("to-recovery", "--coins", f"{coins[3]},{coins[4]}", "--mover-pubkey-file", key_file)
        self.mined(t4["txid"])
        m4 = t4["mover"]
        assert_equal((m4["public_key"], m4["key_from"]), (key_p, "a key file"))
        for i in (0, 1):
            assert_equal(node.getqsaverecoveryentry(t4["txid"], i)["recovery_nonce"], m4["tag"])
        err = self.w("mover-claim", "--coin", f"{t4['txid']}:0", expect=1)
        assert "the holder of that key makes the claim" in err, err
        assert "give the 32 random bytes" in self.run_wallet(node, other, "mover-claim", "--coin", f"{t4['txid']}:0", expect=1)
        claims = [self.run_wallet(node, other, "mover-claim", "--coin", f"{t4['txid']}:{i}", "--random", m4["random"]) for i in (0, 1)]
        for claim in claims:
            assert_equal(verify(claim, self.dir0)["valid"], True)
        # The two outputs share the tag; a claim is for one output and does not fit the other.
        refused(dict(claims[0], vout=1), "signature")
        # The wallet that made the transfer holds another key: its own claim does not fit.
        refused(self.w("mover-claim", "--coin", f"{t4['txid']}:0", "--random", m4["random"]), "tag")

        assert len(self.w("list")["in_recovery"]) >= 5
        if self.options.skip_proofs:
            return
        self.log.info("  a tagged recovery output is released by its owner as any other (seed proof)")
        res = self.w("release", "--coin", t1["recovery_outpoint"], "--to", DEST)
        assert_equal(res["route"], "seedproof")
        self.fee_covers(res)
        self.mined(res["txid"], res["proof_txid"])
        self.pays(res["txid"], t1["amount_sat"] - res["fee"])
        refused(claim1, "does not describe that output")

    # ---- node 1 ------------------------------------------------------------

    def no_factor_on_node1(self):
        node = self.nodes[1]
        wdir = os.path.join(self.options.tmpdir, "wallet1")
        self.log.info("Node 1 (no seed lane, an SLH-DSA-SHA2-128f registry): the public test mnemonic imported from standard input")
        out = self.run_wallet(None, wdir, "init", "--mnemonic-file", "-", stdin=PUBLIC_TEST_MNEMONIC + "\n")
        assert_equal((out["seed"], out["words"], out["entropy_bits"]), ("imported", 12, 128))
        a = self.run_wallet(node, wdir, "address", "--type", "p2wpkh", "--index", "0")
        b = self.run_wallet(node, wdir, "address", "--type", "p2wpkh", "--index", "1")
        assert_equal(a["scriptPubKey"], "0014" + TEST_PUBKEY_HASH)
        self.generatetoaddress(node, 2, a["address"], sync_fun=self.no_op)
        self.generatetoaddress(node, 100, b["address"], sync_fun=self.no_op)

        self.log.info("  register under the registry's entry, as getqsaveregistry gives it")
        st = self.run_wallet(node, wdir, "status")
        assert_equal(st["registry_entries"][0]["parameter_set"], SLH_DSA_SHA2_128F)
        assert_equal(st["registry_entries"][0]["parameter_set_name"], "SLH-DSA-SHA2-128f")
        assert 9 not in st["proof_systems"]
        assert "--allow-expose" in self.run_wallet(node, wdir, "register", expect=1)
        reg = self.run_wallet(node, wdir, "register", "--type", "p2wpkh", "--index", "0", "--allow-expose", a["address"], "--change-addresses", "1")
        assert_equal(reg["registry_entry"]["parameter_set_name"], "SLH-DSA-SHA2-128f")
        assert_equal([r["path"] for r in reg["registered"]], ["m/84'/1'/0'/0/0", "m/84'/1'/0'/1/0", "m/84'/1'/0'/1/1"])
        self.generatetoaddress(node, 1, b["address"], sync_fun=self.no_op)
        assert node.getblockcount() <= CUTOFF_1
        for r in reg["registered"]:
            assert_equal(node.getqsaveanchor(r["record"])["anchored"], True)
        self.generatetoaddress(node, 116 - node.getblockcount(), b["address"], sync_fun=self.no_op)

        st = self.run_wallet(node, wdir, "status")
        assert_equal(st["mandatory_active"], True)
        rows = self.run_wallet(node, wdir, "list")["coins"]
        bare = [r for r in rows if r["path"] == "m/84'/1'/0'/0/1"]
        assert_equal(len(bare), 114)
        assert all(r["second_factor"] == "recovery only" and r["routes"] == [] for r in bare)
        assert all(r["second_factor"] == "registered" and r["routes"] == ["registered"] for r in rows if r["path"] != "m/84'/1'/0'/0/1")
        spendable = [r for r in bare if r["confirmations"] > 100][0]["outpoint"]
        tip = node.getbestblockhash()
        err = self.run_wallet(node, wdir, "send", "--to", DEST, "--amount", "1", "--coin", spendable, expect=1)
        self.log.info(f"  the wallet: {err.strip()}")
        assert "has a second factor available: nothing is sent" in err
        assert_equal(node.getrawmempool(), [])
        err = self.run_wallet(node, wdir, "send", "--to", DEST, "--amount", "1", "--force-no-factor", "--coin", spendable, expect=1)
        self.log.info(f"  the node, when forced: {err.strip()}")
        assert "the node refuses the transaction" in err and NO_FACTOR in err, err
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getbestblockhash(), tip)

        self.log.info("  send by the registered route with the registry's parameter set")
        res = self.run_wallet(node, wdir, "send", "--to", DEST, "--amount", "1", "--fee-rate", "2")
        assert_equal(res["route"], "registered")
        self.report("p2wpkh (SLH-DSA-SHA2-128f)", res)
        self.fee_covers(res)
        assert_greater_than_or_equal(res["factor_bytes"], st["registry_entries"][0]["signature_bytes"])
        assert_equal((res["change"]["path"], res["change"]["second_factor"]), ("m/84'/1'/0'/1/1", "registered"))
        block = self.generatetoaddress(node, 1, b["address"], sync_fun=self.no_op)[0]
        assert res["txid"] in node.getblock(block)["tx"] and res["proof_txid"] in node.getblock(block)["tx"]
        assert_equal(node.gettxout(res["txid"], 0)["scriptPubKey"]["hex"], DEST_SPK)


if __name__ == '__main__':
    QSAVEWalletToolTest(__file__).main()
