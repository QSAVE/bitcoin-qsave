#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""contrib/qsave-wallet/qsave-wallet refuses mainnet.

One node on the main chain, with no connections (the test framework starts it
with -connect=0), at the genesis block. Every command of the wallet that talks
to a node is refused with the chain named, nothing is written to the node, and
no address is printed. A destination with a mainnet prefix is refused without
a node. The second-factor tool refuses QD4 network id 0. An RPC endpoint that
is not on the loopback interface is refused before a connection is made.

Also here, because they need no chain: a password or a mnemonic on the command
line is refused; the table of stages in which a coin may go to recovery; the
check of a release destination.
"""

import hashlib
import os
import subprocess
import sys
import types
import urllib.parse

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

WALLET = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "contrib", "qsave-wallet", "qsave-wallet")
PUBLIC_TEST_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
REFUSED = "refusing to run against chain 'main'"
MAIN_ADDRESSES = ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
                  "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy")


class QSAVEWalletMainnetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.chain = ""  # main

    def wallet(self, *args, url=None, expect=1, stdin=None):
        tool = os.path.join(self.config["environment"]["BUILDDIR"], "bin", "qsave-wallet-tool")
        cmd = [sys.executable, WALLET, "--wallet-dir", self.dir, "--tool", tool, *args]
        env = dict(os.environ)
        env.pop("QSAVE_WALLET_RPCURL", None)
        if url is not None:
            env["QSAVE_WALLET_RPCURL"] = url
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env, input=stdin)
        assert_equal(res.returncode, expect)
        return res.stdout, res.stderr

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockchaininfo()["chain"], "main")
        self.dir = os.path.join(self.options.tmpdir, "wallet")
        self.wallet("init", "--mnemonic-file", "-", expect=0, stdin=PUBLIC_TEST_MNEMONIC + "\n")

        self.log.info("Every command that talks to the node is refused on the main chain")
        commands = (["status"], ["address", "--type", "p2wpkh"], ["address", "--type", "p2tr", "--index", "0"], ["balance"], ["list"],
                    ["register"], ["send", "--to", "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq3xueyj", "--amount", "1"],
                    ["send", "--to", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx", "--amount", "1", "--force-no-factor"],
                    ["to-recovery", "--coin", "00" * 32 + ":0"],
                    ["release", "--coin", "00" * 32 + ":0", "--to", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"])
        for args in commands:
            out, err = self.wallet(*args, url=node.url)
            assert REFUSED in err, err
            assert_equal(out, "")
        assert_equal(node.getrawmempool(), [])
        assert_equal(node.getblockcount(), 0)

        self.log.info("A destination with a mainnet prefix is refused with no node at all")
        for address in MAIN_ADDRESSES:
            for args in (["send", "--to", address, "--amount", "1"], ["release", "--coin", "00" * 32 + ":0", "--to", address]):
                out, err = self.wallet(*args)
                assert "refusing a mainnet address" in err, err
                assert_equal(out, "")

        self.log.info("An RPC endpoint off the loopback interface is refused before a connection is made")
        _, err = self.wallet("status", url="http://user:password@192.0.2.1:8332")
        assert "not on the loopback interface" in err, err
        assert "192.0.2.1" not in err and "password" not in err

        self.log.info("A password or a mnemonic on the command line is refused")
        _, err = self.wallet("--rpcurl", "http://user:hunter2@127.0.0.1:8332", "status")
        assert "--rpcurl holds a password" in err and "hunter2" not in err, err
        # With no password the URL is taken; the password then has to come from somewhere else.
        port = urllib.parse.urlparse(node.url).port
        _, err = self.wallet("--rpcurl", f"http://127.0.0.1:{port}", "status")
        assert "has no user and password" in err, err
        secret = os.path.join(self.options.tmpdir, "rpcurl.txt")
        with open(secret, "w") as f:
            f.write(node.url + "\n")
        os.chmod(secret, 0o644)
        _, err = self.wallet("--rpcurl-file", secret, "status")
        assert "readable by group or others" in err, err
        os.chmod(secret, 0o600)
        _, err = self.wallet("--rpcurl-file", secret, "status")
        assert REFUSED in err, err
        out, err = self.wallet("init", "--mnemonic", PUBLIC_TEST_MNEMONIC, expect=2)
        assert "unrecognized arguments" in err and out == ""

        self.log.info("to-recovery follows the rule in force: the stage table, with no node")
        wallet = types.ModuleType("qsave_wallet")
        wallet.__file__ = WALLET
        with open(WALLET) as f:
            exec(compile(f.read(), WALLET, "exec"), wallet.__dict__)
        base = {"activation": {"status": "flag_height"}, "mandatory_height": 120}
        table = (
            ({"optional_spend_active": False, "mandatory_active": False}, False, "before the optional height"),
            ({"optional_spend_active": True, "mandatory_active": False}, True, None),
            ({"optional_spend_active": True, "mandatory_active": False, "optional_stage_mode": "consensus"}, True, None),
            ({"optional_spend_active": True, "mandatory_active": False, "optional_stage_mode": "relay"}, False, "by relay only"),
            ({"optional_spend_active": True, "mandatory_active": False, "deployment_profile": {"optional_stage_mode": "relay"}}, False, "by relay only"),
            ({"optional_spend_active": True, "mandatory_active": True, "optional_stage_mode": "relay"}, True, None),
            ({"optional_spend_active": True, "mandatory_active": True}, True, None),
        )
        for stage, allowed, why in table:
            got, reason = wallet.recovery_entry_allowed(dict(base, **stage))
            assert_equal(got, allowed)
            assert (reason is None) if why is None else (why in reason and "nothing is sent" in reason), reason

        self.log.info("A release destination: P2WSH with its witness script and no other")
        script = bytes.fromhex("51")
        wsh = bytes([0x00, 0x20]) + hashlib.sha256(script).digest()
        assert_equal(wallet.release_destination(wsh, script, b"\x52"), script)
        assert_equal(wallet.release_destination(bytes.fromhex("0014" + "44" * 20), b"", b"\x52"), b"")
        for dest, given, why in ((wsh, b"", "needs its witness script"), (wsh, b"\x52", "does not hash"),
                                 (bytes.fromhex("0014" + "44" * 20), script, "P2WSH destination only"),
                                 (wsh, script, "the recovery output itself"), (bytes.fromhex("6a0101"), b"", "admits"),
                                 (bytes.fromhex("5220" + "44" * 32), b"", "admits")):
            try:
                wallet.release_destination(dest, given, script if "itself" in why else b"\x53")
                raise AssertionError(f"not refused: {why}")
            except wallet.WalletError as e:
                assert why in str(e), str(e)

        self.log.info("The second-factor tool refuses QD4 network id 0")
        tool = os.path.join(self.config["environment"]["BUILDDIR"], "bin", "qsave-wallet-tool")
        seed_file = os.path.join(self.dir, "seed.hex")
        for command, extra in (("seed-info", []), ("reg-make", ["param_set=20", "authority_profile=3", "format=65"])):
            res = subprocess.run([tool, command, f"seed_file={seed_file}", "family=2", "network=0", "account=0", "change=0", "index=0", *extra],
                                 capture_output=True, text=True, timeout=600)
            assert_equal(res.returncode, 1)
            assert "refusing network id 0 (mainnet)" in res.stderr, res.stderr
            assert_equal(res.stdout, "")
        # The same call on the regtest id answers.
        res = subprocess.run([tool, "seed-info", f"seed_file={seed_file}", "family=2", "network=3", "account=0", "change=0", "index=0"],
                             capture_output=True, text=True, timeout=600)
        assert_equal(res.returncode, 0)
        os.chmod(seed_file, 0o644)
        res = subprocess.run([tool, "seed-info", f"seed_file={seed_file}", "family=2", "network=3", "account=0", "change=0", "index=0"],
                             capture_output=True, text=True, timeout=600)
        assert_equal(res.returncode, 1)
        assert "readable by group or others" in res.stderr
        _, err = self.wallet("status", url=node.url)
        assert "readable by group or others" in err
        os.chmod(seed_file, 0o600)


if __name__ == '__main__':
    QSAVEWalletMainnetTest(__file__).main()
