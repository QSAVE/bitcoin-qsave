#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE wallet: listqsavevulnerable.

The wallet registers no second factor and holds no registration. The RPC
lists every unspent output the wallet owns of a script type the QSAVE rule
covers, and identifies each one: txid, vout, amount, confirmations, address,
QSAVE script type, and the output script with verbose=true.

  - Ordinary addresses of each type (legacy, p2sh-segwit, bech32, bech32m)
    are funded and listed with the node's script type name. Each has a
    factor path (factor_path "single_key").
  - Outputs of classes no verifier takes are listed as recovery only
    (factor_path "none", recovery_only true): P2PK, bare multisig and a P2WSH
    output whose script is not a multisignature script. getqsaveutxostatus
    says the same of them and of an output of an unknown witness version.
  - A spent output is not listed.
  - minconf is honoured; a negative minconf is refused.
  - verbose adds script_pub_key and nothing else.
  - The result and the help text carry none of the removed words, and the
    result has no field beyond the ones named above.
  - getqsavewalletinfo reports the profile and the stage, and nothing else.
  - The RPCs of the removed STK1 wallet do not exist, and the send RPCs take
    no qsave option.

The node runs with no QSAVE option: a regtest node then loads the default
profile regtest-qsave-default-v01.
"""

from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.messages import COIN, CTransaction, CTxOut
from test_framework.segwit_addr import encode_segwit_address
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet_util import generate_keypair

ROW_KEYS = ["address", "amount", "confirmations", "factor_path", "recovery_only", "script_type", "txid", "vout"]
VERBOSE_ROW_KEYS = sorted(ROW_KEYS + ["script_pub_key"])
REMOVED_WORDS = ("rotat", "freeze", "urgency")
REMOVED_WALLET_RPCS = (
    "getnewqsaveaddress",
    "walletcreateqsaveproof",
    "walletprocessqsavepsbt",
    "qsavebackup",
    "qsaverestore",
    "qsaverecoverrecords",
    "exportqsaverecords",
    "importqsaverecords",
    "listqsaveutxos",
    "qsaverotate",
)


class QSAVEWalletVulnerableTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def find_row(self, rows, txid, vout):
        matches = [r for r in rows if r["txid"] == txid and r["vout"] == vout]
        assert_equal(len(matches), 1)
        return matches[0]

    def assert_no_removed_words(self, text):
        lowered = text.lower()
        for word in REMOVED_WORDS:
            assert word not in lowered, f"removed word {word!r} appears in: {text}"

    def run_test(self):
        node = self.nodes[0]
        default = node.get_wallet_rpc(self.default_wallet_name)

        self.log.info("A regtest node with no QSAVE option loads the default profile")
        assert_equal(node.getqsaveinfo()["enabled"], True)

        self.log.info("Maturing funds in the default wallet")
        self.generate(node, 110)

        self.log.info("An empty wallet lists nothing")
        node.createwallet(wallet_name="coins")
        coins = node.get_wallet_rpc("coins")
        assert_equal(coins.listqsavevulnerable(), [])
        assert_equal(coins.listqsavevulnerable(True, 0), [])

        self.log.info("Funding one address of each type")
        expected_type = {
            "legacy": "P2PKH",
            "p2sh-segwit": "P2SH_P2WPKH",
            "bech32": "P2WPKH",
            "bech32m": "P2TR",
        }
        addresses = {t: coins.getnewaddress(address_type=t) for t in expected_type}
        for address in addresses.values():
            default.sendtoaddress(address, Decimal("1.0"))
        # A fifth output, spent below.
        spend_address = coins.getnewaddress(address_type="bech32")
        default.sendtoaddress(spend_address, Decimal("2.0"))
        self.generate(node, 1)

        self.log.info("Every unspent output is listed with its script type and identification")
        rows = coins.listqsavevulnerable()
        assert_equal(len(rows), 5)
        assert_equal(len(rows), len(coins.listunspent()))
        for address_type, address in addresses.items():
            utxos = coins.listunspent(1, 9999999, [address])
            assert_equal(len(utxos), 1)
            row = self.find_row(rows, utxos[0]["txid"], utxos[0]["vout"])
            assert_equal(sorted(row), ROW_KEYS)
            assert_equal(row["script_type"], expected_type[address_type])
            # One of the four single-key families: a second factor exists for it.
            assert_equal(row["factor_path"], "single_key")
            assert_equal(row["recovery_only"], False)
            status = node.getqsaveutxostatus(row["txid"], row["vout"])
            # The node sees a P2SH output; the wallet knows the redeem script.
            assert_equal(status["factor_path"], "depends_on_redeem_script" if address_type == "p2sh-segwit" else "single_key")
            assert_equal(status["recovery_only"], False)
            assert_equal(row["address"], address)
            assert_equal(row["amount"], Decimal("1.0"))
            assert_equal(row["confirmations"], 1)

        self.log.info("Rows are sorted by outpoint")
        # The wallet compares the transaction id in its internal byte order,
        # which is the reverse of the hex shown.
        keys = [(bytes.fromhex(r["txid"])[::-1], r["vout"]) for r in rows]
        assert_equal(keys, sorted(keys))

        self.log.info("verbose adds the output script and nothing else")
        verbose_rows = coins.listqsavevulnerable(True)
        assert_equal(len(verbose_rows), len(rows))
        for row in verbose_rows:
            assert_equal(sorted(row), VERBOSE_ROW_KEYS)
            assert_equal(row["script_pub_key"], coins.getaddressinfo(row["address"])["scriptPubKey"])

        self.log.info("A spent output is not listed; its change output is")
        spend_utxo = coins.listunspent(1, 9999999, [spend_address])[0]
        spent = coins.send(
            outputs=[{default.getnewaddress(): Decimal("0.5")}],
            options={"inputs": [{"txid": spend_utxo["txid"], "vout": spend_utxo["vout"]}],
                     "add_inputs": False},
        )
        assert_equal(spent["complete"], True)
        # Before the spend confirms: the spent output is gone at once, and the
        # change output shows at minconf=0 only.
        rows = coins.listqsavevulnerable()
        assert_equal(len(rows), 4)
        assert not [r for r in rows if r["txid"] == spend_utxo["txid"] and r["vout"] == spend_utxo["vout"]]
        rows_unconfirmed = coins.listqsavevulnerable(False, 0)
        assert_equal(len(rows_unconfirmed), 5)
        change = [r for r in rows_unconfirmed if r["txid"] == spent["txid"]]
        assert_equal(len(change), 1)
        assert_equal(change[0]["confirmations"], 0)
        self.generate(node, 1)
        rows = coins.listqsavevulnerable()
        assert_equal(len(rows), 5)
        assert not [r for r in rows if r["txid"] == spend_utxo["txid"] and r["vout"] == spend_utxo["vout"]]
        assert_equal(self.find_row(rows, spent["txid"], change[0]["vout"])["confirmations"], 1)
        assert_equal(len(rows), len(coins.listunspent()))

        self.log.info("minconf is honoured")
        default.sendtoaddress(addresses["legacy"], Decimal("0.3"))  # unconfirmed
        assert_equal(len(coins.listqsavevulnerable()), 5)
        assert_equal(len(coins.listqsavevulnerable(False, 1)), 5)
        assert_equal(len(coins.listqsavevulnerable(False, 0)), 6)
        assert_equal(len(coins.listqsavevulnerable(minconf=0)), 6)
        # The four typed outputs have two confirmations, the change output one.
        assert_equal(len(coins.listqsavevulnerable(False, 2)), 4)
        assert_equal(coins.listqsavevulnerable(False, 1000), [])
        assert_raises_rpc_error(-8, "minconf must be non-negative", coins.listqsavevulnerable, False, -1)
        self.generate(node, 1)
        assert_equal(len(coins.listqsavevulnerable()), 6)

        self.log.info("None of the removed words appears in the result or in the help text")
        for verbose in (False, True):
            for row in coins.listqsavevulnerable(verbose, 0):
                for key, value in row.items():
                    self.assert_no_removed_words(key)
                    if key == "script_type":
                        self.assert_no_removed_words(value)
                for key in ("freeze_class", "exposure", "urgency", "qsave_bound", "commitment_id"):
                    assert key not in row
        help_text = node.help("listqsavevulnerable")
        self.assert_no_removed_words(help_text)
        for name in ("ROTATE_NOW", "ROTATE_BEFORE_MANDATORY", "ALREADY_QSAVE_BOUND", "freeze_class", "commitment"):
            assert name not in help_text
        assert "This wallet holds no registrations" in help_text
        self.assert_no_removed_words(node.help("getqsavewalletinfo"))

        self.log.info("getqsavewalletinfo reports the profile and the stage, and nothing else")
        info = coins.getqsavewalletinfo()
        assert_equal(sorted(info), ["last_block_height", "mandatory_active_next_block", "qsave_profile_loaded"])
        assert_equal(info["qsave_profile_loaded"], True)
        assert_equal(info["mandatory_active_next_block"], node.getqsaveinfo()["mandatory_active"])
        assert_equal(info["last_block_height"], node.getblockcount())

        self.log.info("The RPCs of the removed STK1 wallet do not exist")
        listing = node.help()
        for name in REMOVED_WALLET_RPCS:
            assert name not in listing
            assert_raises_rpc_error(-32601, "Method not found", getattr(coins, name))

        self.log.info("The send RPCs take no qsave option")
        assert_raises_rpc_error(-3, "Unexpected key qsave", coins.send,
                                outputs=[{default.getnewaddress(): Decimal("0.1")}], options={"qsave": "off"})
        assert_raises_rpc_error(-8, "Unknown named parameter qsave", coins.sendtoaddress,
                                address=default.getnewaddress(), amount=Decimal("0.1"), qsave="off")

        self.log.info("Classes no verifier takes are reported as recovery only")
        assert_equal(node.getqsaveinfo()["recovery_only_classes"][0], "P2PK")
        assert "P2WSH" in node.getqsaveinfo()["recovery_only_classes"]
        assert_equal(node.getqsaveinfo()["multisig_only_classes"], [])
        keys = [generate_keypair(wif=True) for _ in range(3)]
        res = coins.importdescriptors([
            {"desc": descsum_create(f"pk({keys[0][0]})"), "timestamp": "now"},
            {"desc": descsum_create(f"multi(1,{keys[1][0]})"), "timestamp": "now"},
            {"desc": descsum_create(f"wsh(pk({keys[2][0]}))"), "timestamp": "now"},
        ])
        assert_equal([r["success"] for r in res], [True, True, True])
        p2pk = bytes([0x21]) + keys[0][1] + bytes([0xac])
        bare_multisig = bytes([0x51, 0x21]) + keys[1][1] + bytes([0x51, 0xae])
        p2wsh_address = node.deriveaddresses(descsum_create(f"wsh(pk({keys[2][1].hex()}))"))[0]
        p2wsh = bytes.fromhex(node.validateaddress(p2wsh_address)["scriptPubKey"])
        witness_v2 = bytes.fromhex(node.validateaddress(encode_segwit_address("bcrt", 2, bytes(range(32))))["scriptPubKey"])
        tx = CTransaction()
        tx.vout = [CTxOut(COIN // 10, script) for script in (p2pk, bare_multisig, p2wsh, witness_v2)]
        funded = default.fundrawtransaction(tx.serialize().hex(), {"changePosition": 4})
        txid = default.sendrawtransaction(default.signrawtransactionwithwallet(funded["hex"])["hex"])
        self.generate(node, 1)
        rows = coins.listqsavevulnerable(True)
        expected = {0: ("P2PK", p2pk), 1: ("BARE_MULTISIG", bare_multisig), 2: ("P2WSH", p2wsh)}
        for vout, (script_type, script) in expected.items():
            row = self.find_row(rows, txid, vout)
            assert_equal(row["script_type"], script_type)
            assert_equal(row["script_pub_key"], script.hex())
            assert_equal(row["factor_path"], "none")
            assert_equal(row["recovery_only"], True)
        # The node says the same of each, and of the unknown witness version (not the wallet's).
        assert not [r for r in rows if r["txid"] == txid and r["vout"] == 3]
        for vout in range(4):
            status = node.getqsaveutxostatus(txid, vout)
            assert_equal(status["in_scope"], True)
            assert_equal(status["factor_path"], "none")
            assert_equal(status["recovery_only"], True)
        assert_equal(node.getqsaveutxostatus(txid, 0)["prevout_script_type"], "P2PK")
        self.log.info(f"  the unknown witness version is class {node.getqsaveutxostatus(txid, 3)['prevout_script_type']}")
        assert node.getqsaveutxostatus(txid, 3)["prevout_script_type"].startswith("UNKNOWN_")
        # The auth-mode table permits no mode for P2PK.
        assert_equal(node.getqsaveutxostatus(txid, 0)["permitted_auth_modes"], [])
        # Bare multisig has no auth mode in consensus, and the node reports none
        # (the list is taken from the consensus rule). P2WSH keeps its one mode;
        # the unknown witness version has none.
        assert_equal(node.getqsaveutxostatus(txid, 1)["prevout_script_type"], "BARE_MULTISIG")
        assert_equal(node.getqsaveutxostatus(txid, 1)["permitted_auth_modes"], [])
        assert_equal(node.getqsaveutxostatus(txid, 2)["permitted_auth_modes"], ["SCRIPT_POLICY_ROOT"])
        assert_equal(node.getqsaveutxostatus(txid, 3)["permitted_auth_modes"], [])
        # Every other row of the wallet is of a single-key family.
        for row in rows:
            if row["txid"] != txid:
                assert_equal(row["factor_path"], "single_key")
                assert_equal(row["recovery_only"], False)


if __name__ == '__main__':
    QSAVEWalletVulnerableTest(__file__).main()
