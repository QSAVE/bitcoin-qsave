#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""contrib/qsave-devnet/qsave_testtx.py, run as a command against a regtest node.

- address: the BIP84 test-network address of the public BIP39 test mnemonic;
- redirect: refused before the mandatory stage is in force; built, accepted
  and mined once it is;
- factor-skeleton: the unsigned skeleton; with a factor file, the factor is
  attached through the carrier interface and the ordinary signature added.
  The factor files here are test doubles, so the node's answer is the
  expected refusal, with its reason;
- refusals: a seed other than the public test mnemonic, an output that does
  not pay the test key.

The node runs -qsaveprofile=regtest-recovery-v01 (the OP_RETURN carrier, which
is the carrier the tool's factor-file double frames for) with a
registered-route registry in force: that profile does not load without one.
No registered spend is made here.
"""

import importlib.util
import json
import os
import subprocess
import sys

from test_framework.messages import tx_from_hex
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

MANDATORY_HEIGHT = 115
# The registry loader wants the mandatory height more than 6 blocks above the height at which advance registration ends.
REGISTRY_CUTOFF = 100
TOOL = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "contrib", "qsave-devnet", "qsave_testtx.py")
# m/84'/1'/0'/0/0 of the BIP39 test mnemonic: the BIP84 test vector's key.
TEST_PUBKEY_HASH = "d0c4a3ef09e997b6e99e397e518fe3e41a118ca1"


def load_testtx():
    spec = importlib.util.spec_from_file_location("qsave_testtx", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class QSAVETestTxToolTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def setup_network(self):
        self.extra_args = [RegisteredSpender.registry_args(self.options.tmpdir, REGISTRY_CUTOFF) + [
            "-qsaveprofile=regtest-recovery-v01",
            "-qsaveoptionalheight=1",
            f"-qsavemandatoryheight={MANDATORY_HEIGHT}",
        ]]
        super().setup_network()

    def tool(self, *args, expect=0):
        cmd = [sys.executable, TOOL, "--rpcurl", self.nodes[0].url, *args]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        assert_equal(res.returncode, expect)
        return json.loads(res.stdout) if expect == 0 else res.stderr

    def run_test(self):
        node = self.nodes[0]
        tt = load_testtx()

        self.log.info("address")
        out = self.tool("address")
        assert_equal(out["path"], "m/84'/1'/0'/0/0")
        assert_equal(out["scriptPubKey"], "0014" + TEST_PUBKEY_HASH)
        addr = out["address"]
        assert addr.startswith("bcrt1q")
        assert_equal(node.validateaddress(addr)["scriptPubKey"], out["scriptPubKey"])
        other = self.tool("--index", "1", "address")
        assert other["address"] != addr

        self.log.info("Only the public test mnemonic is accepted")
        try:
            tt.seed_from_test_mnemonic("legal winner thank year wave sausage worth useful legal winner thank yellow")
            raise AssertionError("another mnemonic was accepted")
        except tt.ToolError as e:
            assert "test seeds only" in str(e)

        self.generatetoaddress(node, 104, addr)
        cb = [node.getblock(node.getblockhash(h), 2)["tx"][0]["txid"] for h in (1, 2, 3, 4)]
        amount = int(round(node.gettxout(cb[0], 0)["value"] * 100_000_000))

        self.log.info("redirect is refused before enforcement")
        err = self.tool("redirect", "--txid", cb[0], "--vout", "0", expect=1)
        assert "refusing to build a redirection" in err
        assert "activation status: flag_height" in err

        self.log.info("redirect --allow-inactive builds, and warns on stderr")
        res = subprocess.run([sys.executable, TOOL, "--rpcurl", node.url, "redirect", "--txid", cb[3], "--vout", "0",
                              "--allow-inactive"], capture_output=True, text=True, timeout=120)
        assert_equal(res.returncode, 0)
        assert "WARNING: the node reports the mandatory stage NOT in force" in res.stderr
        assert_equal(json.loads(res.stdout)["testmempoolaccept"]["allowed"], True)

        self.log.info("redirect refuses an output that does not pay the test key")
        err = self.tool("--index", "5", "redirect", "--txid", cb[0], "--vout", "0", "--allow-inactive", expect=1)
        assert "does not pay the selected test key" in err

        self.log.info("factor-skeleton without a factor: the unsigned skeleton")
        dest = "0014" + "22" * 20
        out = self.tool("factor-skeleton", "--txid", cb[1], "--vout", "0", "--to-spk", dest,
                        "--amount", "100000", "--fee", "1000")
        skeleton = tx_from_hex(out["skeleton_hex"])
        assert_equal(len(skeleton.vin), 1)
        assert_equal([o.nValue for o in skeleton.vout], [100000, amount - 100000 - 1000])
        assert_equal(skeleton.vout[0].scriptPubKey.hex(), dest)
        assert_equal(skeleton.vout[1].scriptPubKey.hex(), "0014" + TEST_PUBKEY_HASH)
        assert skeleton.wit.is_null()  # unsigned

        self.log.info("factor-skeleton with a factor file, before enforcement: carrier attached, signature valid")
        factor_path = os.path.join(self.options.tmpdir, "factor-double.txt")
        with open(factor_path, "w") as f:
            f.write("6a0c746573742d646f75626c6531\n6a0c746573742d646f75626c6532\n")
        out = self.tool("factor-skeleton", "--txid", cb[1], "--vout", "0", "--to-spk", dest,
                        "--amount", "100000", "--fee", "1000", "--factor-file", factor_path)
        tx = tx_from_hex(out["hex"])
        assert_equal(len(tx.vout), 4)
        assert_equal([o.nValue for o in tx.vout[2:]], [0, 0])
        assert_equal(tx.vout[2].scriptPubKey.hex(), "6a0c746573742d646f75626c6531")
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack), 2)
        # Not yet mandatory: the transaction is an ordinary valid spend.
        assert_equal(out["testmempoolaccept"]["allowed"], True)
        with_double_factor = out["hex"]

        self.log.info("A factor file that is not carrier outputs is refused by the tool")
        bad_path = os.path.join(self.options.tmpdir, "factor-bad.txt")
        with open(bad_path, "w") as f:
            f.write("0014" + "33" * 20 + "\n")
        err = self.tool("factor-skeleton", "--txid", cb[1], "--vout", "0", "--to-spk", dest,
                        "--amount", "100000", "--fee", "1000", "--factor-file", bad_path, expect=1)
        assert "is not an OP_RETURN script" in err

        self.log.info("Enforcement")
        self.generatetoaddress(node, MANDATORY_HEIGHT - 1 - node.getblockcount(), addr)
        assert_equal(node.getqsaveinfo()["mandatory_active"], True)

        self.log.info("The test-double factor proves nothing: the node asks for a redirection")
        res = node.testmempoolaccept([with_double_factor])[0]
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "qsave-recovery-record-missing")
        err = self.tool("factor-skeleton", "--txid", cb[1], "--vout", "0", "--to-spk", dest, "--amount", "100000",
                        "--fee", "1000", "--factor-file", factor_path, "--broadcast", expect=1)
        assert "the node refuses the transaction: qsave-recovery-record-missing" in err

        self.log.info("A malformed carrier in the reserved namespace is refused by the node")
        info = node.getqsaveinfo()
        import hashlib
        tag = hashlib.sha256(b"QSAVE/v1/spend-magic").digest()
        magic = hashlib.sha256(tag + tag + bytes.fromhex(info["network_id"])[::-1] +
                               bytes.fromhex(info["activation_id"])[::-1] +
                               bytes.fromhex(info["carrier_format_id"])[::-1]).digest()[:16]
        payload = bytes([len(magic)]) + magic + bytes.fromhex("deadbeef")
        malformed_path = os.path.join(self.options.tmpdir, "factor-malformed.txt")
        with open(malformed_path, "w") as f:
            f.write((bytes([0x6a, len(payload)]) + payload).hex() + "\n")
        out = self.tool("factor-skeleton", "--txid", cb[1], "--vout", "0", "--to-spk", dest,
                        "--amount", "100000", "--fee", "1000", "--factor-file", malformed_path)
        assert_equal(out["testmempoolaccept"], {"allowed": False, "reject-reason": "malformed-qsave-carrier"})

        self.log.info("redirect: built, accepted, broadcast, mined")
        out = self.tool("redirect", "--txid", cb[0], "--vout", "0", "--broadcast")
        assert_equal(out["testmempoolaccept"]["allowed"], True)
        assert_equal(out["broadcast_txid"], out["txid"])
        tx = tx_from_hex(out["hex"])
        # Every satoshi less the fee goes to one recovery output; the rest are records.
        assert_equal([o.nValue for o in tx.vout[1:]], [0] * (len(tx.vout) - 1))
        fee = amount - tx.vout[0].nValue
        assert 0 < fee <= tt.recovery_fee_cap(info, out["weight"])
        self.generatetoaddress(node, 1, addr)
        assert out["txid"] in node.getblock(node.getbestblockhash())["tx"]
        assert_equal(node.gettxout(cb[0], 0), None)

        self.log.info("redirect with a fee above the recovery cap is refused by the tool")
        err = self.tool("redirect", "--txid", cb[2], "--vout", "0", "--fee", "200000", expect=1)
        assert "exceeds the recovery fee cap" in err

        self.log.info("redirect of a spent output is refused by the tool")
        err = self.tool("redirect", "--txid", cb[0], "--vout", "0", expect=1)
        assert "is not an unspent output on the node" in err


if __name__ == '__main__':
    QSAVETestTxToolTest(__file__).main()
