#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE: what a wallet that is not the node's own asks of a node.

Three read-only RPCs:

getqsaveregistry. The registry in force in full: the height at which advance
registration ends, and for each
entry the profile byte, the parameter set, the record formats and the source
profiles. Checked against the registry file the node was started with.

getqsaverecoveryentry. For an output held in protective recovery: the
witness script, the nonce of the entry record and the source descriptors,
rebuilt by the node from the block of the redirection and its undo data. The
test redirects a coin with the test tool, compares what the RPC returns with
what the tool knew when it made the redirection, then FORGETS the tool's
values and builds the release from the RPC's answer alone; the release (route
1, the SLH-DSA factor) is accepted in a block. An ordinary output, an output
that does not exist and a released output are refused.

estimateqsavepair. The weight of a spend with its proof transaction, as an
upper bound. For the registered route the estimate is compared with real
pairs of one and of two inputs: it is never below the real weight and is
within a few bytes of it. For the seed route the estimate counts the size cap
of the family's proof; it is checked for the lanes the profile has, and
refused for a lane it has not.
"""
import os
import types

from feature_qsave_release_factors import CUTOFF, DEST, FUND, MANDATORY_HEIGHT, QSAVEReleaseFactorsTest
from test_framework.qsave_factor import FAMILY, block_accepted, factor_tool, load_testtx_tool
from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, record_output, write_registry
from test_framework.qsave_registered_spender import RegisteredSpender
from test_framework.util import assert_equal, assert_greater_than_or_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

VERIFY_COST = 3_894
RELEASE_FEE = 2_000
SEED_LANES = {"p2wpkh": 9, "p2pkh": 10, "p2sh-p2wpkh": 11, "p2tr": 12}


class QSAVEWalletSupportTest(QSAVEReleaseFactorsTest):
    """The redirection and release builders are those of the release test."""

    def set_test_params(self):
        super().set_test_params()

    def setup_network(self):
        self.add_nodes(1)
        art = make_registry(CUTOFF, parameter_set=SLH_DSA_SHA2_128S, verify_cost=VERIFY_COST)
        reg_args = write_registry(os.path.join(self.options.tmpdir, "registry.bin"), art)
        self.start_node(0, reg_args + ["-qsavecarrierkind=pair", "-qsaveseedlane=1", f"-qsavemandatoryheight={MANDATORY_HEIGHT}"])

    def registry(self):
        node = self.nodes[0]
        self.log.info("getqsaveregistry")
        reg = node.getqsaveregistry()
        anchor = node.getqsaveanchor()
        assert_equal(reg["registry_in_force"], True)
        assert_equal(reg["registry_hash"], anchor["registry_hash"])
        assert_equal(reg["network_id"], 3)
        assert_equal(reg["cutoff_height"], CUTOFF)
        assert_equal(reg["cutoff_inclusive"], True)
        assert_equal(reg["last_indexed_height"], CUTOFF)
        assert_equal(reg["successor_rule"], "none")
        assert_equal(reg["duplicate_rule"], "each_accepted")
        assert_equal(reg["release_rule"], "single_source")
        assert_equal(len(reg["entries"]), 1)
        entry = reg["entries"][0]
        assert_equal(entry["authority_profile"], 3)
        assert_equal(entry["kind"], "signature_authority")
        assert_equal(entry["parameter_set"], SLH_DSA_SHA2_128S)
        assert_equal(entry["parameter_set_name"], "SLH-DSA-SHA2-128s")
        assert_equal(entry["verifier"], "slh_dsa_pure")
        assert_equal(entry["record_formats"], [0x41, 0x43])
        assert_equal(entry["source_profiles"], [1])
        assert_equal(entry["public_key_bytes"], 32)
        assert_equal(entry["signature_bytes"], 7856)
        assert_equal(entry["verify_cost"], VERIFY_COST)
        self.log.info(f"  entry: {entry}")
        return entry

    def recovery_entry(self, made, reg, ordinary):
        """`made` is what the tool knew when it made the redirection."""
        node = self.nodes[0]
        self.log.info("getqsaverecoveryentry: the node's answer is what the maker of the redirection knew")
        e = node.getqsaverecoveryentry(made["txid"], made["vout"])
        assert_equal(e["txid"], made["txid"])
        assert_equal(e["vout"], made["vout"])
        assert_equal(e["amount_sat"], made["value"])
        assert_equal(e["scriptPubKey"], made["spk"].hex())
        assert_equal(e["witness_script"], bytes(made["script"]).hex())
        assert_equal(e["recovery_nonce"], made["record"].recovery_nonce.hex())
        assert_equal(e["recovery_id"], made["record"].recovery_id.hex())
        assert_equal(e["source_set_hash"], made["record"].source_set_hash.hex())
        assert_equal(e["recovery_vouts"], [0])
        assert_equal(e["confirmations"], node.getblockcount() - e["height"] + 1)
        assert_equal(len(e["sources"]), 1)
        source = e["sources"][0]
        assert_equal(source["descriptor"], made["desc"].hex())
        assert_equal(source["scriptPubKey"], made["source_spk"].hex())
        assert_equal(source["amount_sat"], made["source_amount"])
        assert_equal(source["input_index"], 0)
        assert_equal(source["coinbase"], False)
        assert_equal(source["classification"], "unmigrated_two_factor_required")

        self.log.info("  refused: an output that is not there, a carrier output, an ordinary output")
        assert_raises_rpc_error(-8, "not an unspent confirmed output", node.getqsaverecoveryentry, "00" * 32, 0)
        assert_raises_rpc_error(-8, "not an unspent confirmed output", node.getqsaverecoveryentry, made["txid"], 1)
        no_entry = "carries no recovery entry record"
        assert node.gettxout(ordinary[0], ordinary[1]) is not None
        assert_raises_rpc_error(-8, no_entry, node.getqsaverecoveryentry, ordinary[0], ordinary[1])
        coinbase = node.getblock(node.getbestblockhash())["tx"][0]
        assert_raises_rpc_error(-8, no_entry, node.getqsaverecoveryentry, coinbase, 0)

        self.log.info("  a release built from the node's answer alone is accepted")
        coin = dict(
            txid=e["txid"], vout=e["vout"], value=e["amount_sat"], spk=bytes.fromhex(e["scriptPubKey"]),
            script=bytes.fromhex(e["witness_script"]), desc=bytes.fromhex(source["descriptor"]),
            record=types.SimpleNamespace(recovery_nonce=bytes.fromhex(e["recovery_nonce"]),
                                         recovery_id=bytes.fromhex(e["recovery_id"]),
                                         source_set_hash=bytes.fromhex(e["source_set_hash"])),
        )
        tx, message = self.release_parts(coin, 1, coin["value"] - RELEASE_FEE)
        release, proof = self.with_artifact(tx, self.slh_factor(reg, message))
        block_accepted(node, [release, proof])
        assert_equal(node.gettxout(e["txid"], e["vout"]), None)
        out = node.gettxout(release.txid_hex, 0)
        assert_equal(out["scriptPubKey"]["hex"], DEST.hex())
        assert_raises_rpc_error(-8, "not an unspent confirmed output", node.getqsaverecoveryentry, e["txid"], e["vout"])

    def estimate(self, rs, reg, coins, entry):
        node = self.nodes[0]
        self.log.info("estimateqsavepair: the registered route against real pairs")
        for outpoints in ([coins[0]], [coins[1], coins[2]]):
            n = len(outpoints)
            spend, proof = rs.spend(reg, outpoints)
            est = node.estimateqsavepair("registered", "p2wpkh", n, len(spend.vout) - 1, 5)
            self.log.info(f"  {n} input(s): spend {spend.get_weight()} (estimate {est['spend_weight']}), "
                          f"proof transaction {proof.get_weight()} (estimate {est['proof_tx_weight']})")
            assert_equal(est["proof_system_id"], 8)
            assert_equal(est["carrier_kind"], "paired_proof_tx")
            assert_equal(est["carrier_outputs"], 1)
            assert_equal(est["aggregation_mode"], "per_transaction" if n == 1 else "per_auth_group")
            # An upper bound, and a close one: the record counted at 80 bytes
            # (this one is 68) and each signature at its largest size.
            for real, bound, slack in ((spend.get_weight(), est["spend_weight"], 3 * n),
                                       (proof.get_weight(), est["proof_tx_weight"], 16 * n)):
                assert_greater_than_or_equal(bound, real)
                assert_greater_than_or_equal(real + slack, bound)
            assert_equal(est["pair_weight"], est["spend_weight"] + est["proof_tx_weight"])
            assert_equal(est["pair_vsize"], (est["spend_weight"] + 3) // 4 + (est["proof_tx_weight"] + 3) // 4)
            assert_equal(est["verify_cost"], n * entry["verify_cost"])
            assert_equal(est["fee_rate"], 5)
            assert_equal(est["fee_sat"], 5 * est["pair_vsize"])
            assert_equal(est["standard"], True)
            # The real pair is valid, and a fee from the estimate is enough for it.
            accepted = node.testmempoolaccept([spend.serialize().hex(), proof.serialize().hex()])
            assert_equal([r["allowed"] for r in accepted], [True, True])
        default = node.estimateqsavepair("registered", "p2wpkh")
        assert_equal(default["inputs"], 1)
        assert_equal(default["outputs"], 2)
        assert_greater_than_or_equal(default["fee_sat"], 1)
        assert_equal(node.estimateqsavepair("registered", "p2wpkh", 1, 2, 5, 3)["factor_bytes"], default["factor_bytes"])
        assert_raises_rpc_error(-8, "no entry for that authority profile", node.estimateqsavepair, "registered", "p2wpkh", 1, 2, 5, 9)
        for kind in ("p2pkh", "p2sh-p2wpkh", "p2tr"):
            other = node.estimateqsavepair("registered", kind)
            assert_greater_than_or_equal(other["proof_tx_weight"], entry["signature_bytes"])
            self.log.info(f"  registered {kind}: spend {other['spend_weight']}, proof transaction {other['proof_tx_weight']}")

        self.log.info("estimateqsavepair: the seed route, at the size cap of each family's proof")
        lanes = {p["proof_system_id"] for p in node.getqsaveinfo()["proof_systems"]}
        for kind, lane in SEED_LANES.items():
            if lane not in lanes:
                assert_raises_rpc_error(-1, "this route is not open for this script type", node.estimateqsavepair, "seed", kind)
                self.log.info(f"  seed {kind}: the profile has no lane {lane}")
                continue
            est = node.estimateqsavepair("seed", kind)
            self.log.info(f"  seed {kind}: proof counted {est['factor_bytes']} bytes, proof transaction {est['proof_tx_weight']}, "
                          f"verify cost {est['verify_cost']} of {est['max_verify_cost_per_block']} a block")
            assert_equal(est["proof_system_id"], lane)
            assert_greater_than_or_equal(est["proof_tx_weight"], est["factor_bytes"])
            assert_greater_than_or_equal(est["factor_bytes"], 274_356)  # the largest P2WPKH proof seen in the measurements
            assert_equal(est["standard"], True)
            assert_greater_than_or_equal(est["max_verify_cost_per_block"], est["verify_cost"])
        assert 9 in lanes

        self.log.info("  refused: an unknown route, an unknown script type, no inputs")
        assert_raises_rpc_error(-8, "route must be", node.estimateqsavepair, "pool", "p2wpkh")
        assert_raises_rpc_error(-8, "script_type must be", node.estimateqsavepair, "registered", "p2wsh")
        assert_raises_rpc_error(-8, "between 1 and 1000", node.estimateqsavepair, "registered", "p2wpkh", 0)

    def run_test(self):
        node = self.nodes[0]
        tool = self.tool = load_testtx_tool()
        wallet = MiniWallet(node)
        self.generate(wallet, 105, sync_fun=self.no_op)

        # Address 0, for the release: registered with the tool, as the release test does.
        args = dict(param_set=SLH_DSA_SHA2_128S, authority_profile=3, format=0x41, network=3,
                    family=FAMILY["p2wpkh"], account=0, change=0, index=0)
        reg0 = factor_tool(self, "reg-make", **args)
        reg0["args"] = args
        spk = tool.p2wpkh_script(tool.derive_key(tool.seed_from_test_mnemonic(), 0))
        funded = wallet.send_to(from_node=node, scriptPubKey=spk, amount=FUND)
        # Address 7, for the spends the estimate is compared with.
        rs = RegisteredSpender(self, node, fund=FUND)
        reg7 = rs.registration(7)
        coins = rs.fund(wallet, reg7, 3)
        tx = wallet.create_self_transfer()["tx"]
        tx.vout.append(record_output(bytes.fromhex(reg0["record"])))
        self.generateblock(node, output=wallet.get_address(), transactions=[tx.serialize().hex()], sync_fun=self.no_op)
        rs.mine_records(wallet, [reg7])
        assert node.getblockcount() <= CUTOFF
        self.generate(wallet, MANDATORY_HEIGHT - 1 - node.getblockcount(), sync_fun=self.no_op)
        self.info = node.getqsaveinfo()
        assert_equal(self.info["mandatory_active"], True)

        entry = self.registry()
        made = self.redirect(0, (funded["txid"], funded["sent_vout"]))
        self.generate(node, 1, sync_fun=self.no_op)
        self.recovery_entry(made, reg0, coins[0])
        self.estimate(rs, reg7, coins, entry)


if __name__ == '__main__':
    QSAVEWalletSupportTest(__file__).main()
