#!/usr/bin/env python3
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""QSAVE readiness / dormant / successor measurement.

Implements the Readiness Measurement Protocol of the QSAVE protocol
specification ("Readiness Measurement Protocol" section) against a running
full node:

  - QSAVE_READY_DIRECT numerator: face value (at SAMPLE_HEIGHT_START) of
    economically active in-scope UTXOs spent during the window by a
    transaction whose confirmed, consensus-validated QSAVE bundle carries a
    claim covering that input.
  - QSAVE_UNSUPPORTED numerator: everything else in the economically active
    denominator (spent without bundle coverage, or still unspent at
    SAMPLE_HEIGHT_END). There is NO third category and NO off-chain shortcut.
  - Dormant pool: in-scope UTXOs at SAMPLE_HEIGHT_START outside the
    economically active denominator, measured with the same counting rule and
    compared against the dormant absolute caps (0.5% of supply AND the
    profile cap).
  - Successor at-risk pool (only when --sample-height-end-extended is given):
    in-scope UTXOs created during [SAMPLE_HEIGHT_START,
    SAMPLE_HEIGHT_END_EXTENDED], unspent at SAMPLE_HEIGHT_END_EXTENDED, and
    never an input to a transaction carrying a valid QSAVE bundle (vacuously
    true for a confirmed-chain UTXO that is unspent; kept as specified).

Determinism contract: two runs against the same chain with the same arguments
produce byte-identical JSON (sorted keys, integer satoshi arithmetic only, no
wall-clock data). Auditability: everything derives from getblock output plus
the node's decodeqsavebundle RPC; any full node reproduces the result.

Measurement conventions (fail-closed):
  - "Valid canonical QSAVE bundle" = the confirmed transaction's carrier
    decodes cleanly via decodeqsavebundle. Confirmation from
    optional_spend_height onward already implies the node consensus-validated
    the bundle (a present carrier is structurally validated and its proofs
    verified), so decode success on a CONFIRMED transaction is exactly "valid
    canonical bundle". A node without a loaded QSAVE profile decodes nothing:
    every spend then counts as plain (fail-closed; see node_qsave_enabled in
    the report parameters).
  - "Claims cover U" = the bundle carries a claim whose input_index equals
    the index of the input spending U.
  - The UTXO snapshot at height h is the set AFTER connecting block h; window
    spends are scanned over heights h+1..SAMPLE_HEIGHT_END.
  - "Total Bitcoin supply at height h" is measured as the total value of the
    UTXO set at h (conservative: excludes provably-lost supply, tightening
    both 0.5% caps — the fail-closed direction).
  - The genesis coinbase is not part of the UTXO set (consensus rule), and
    OP_RETURN ("nulldata") outputs never enter it (IsUnspendable).
  - In-scope mirror of consensus SelectInScopeInputs: a UTXO is in scope
    unless its scriptPubKey type, as reported by the node's Solver via
    getblock verbosity 2, is "nulldata" (PROVABLY_UNSPENDABLE) or "multisig"
    (BARE_MULTISIG). BARE_SCRIPT is unreachable from the Solver, so this
    two-type exclusion is exactly the consensus exclusion set.
  - Reduced mode set: v1 supports only SCRIPT_POLICY_ROOT (Fallback A). The
    counting rule is mode-agnostic by construction: it counts
    consensus-validated on-chain bundles, whatever auth mode they used.

Example (regtest):
  contrib/qsave/measure_readiness.py \
      --rpc-url http://user:pass@127.0.0.1:18443 \
      --sample-height-end 240 --detail
"""

import argparse
import base64
import json
import sys
import urllib.request
from decimal import Decimal
from urllib.parse import urlsplit, urlunsplit

COIN_SAT = 100_000_000
SCHEMA = "qsave-readiness-measurement-v1"
# SelectInScopeInputs exclusion mirror (src/consensus/qsave/verify.cpp:50-74
# via scripttype.cpp MapTxoutType): "nulldata" == PROVABLY_UNSPENDABLE,
# "multisig" == BARE_MULTISIG; BARE_SCRIPT is unreachable from the Solver.
OUT_OF_SCOPE_TYPES = ("multisig", "nulldata")
# Default measurement horizon: ~5 years of mainnet blocks (144 * 365 * 5).
DEFAULT_HORIZON_BLOCKS = 262800


class RpcClient:
    """Minimal deterministic JSON-RPC client (stdlib only; Decimal amounts)."""

    def __init__(self, url):
        parts = urlsplit(url)
        if parts.username is None or parts.password is None:
            raise SystemExit("--rpc-url must embed credentials: http://user:pass@host:port")
        auth = f"{parts.username}:{parts.password}".encode()
        self._auth_header = "Basic " + base64.b64encode(auth).decode()
        netloc = parts.hostname + (f":{parts.port}" if parts.port else "")
        self._endpoint = urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))
        self._id = 0

    def __call__(self, method, *params):
        self._id += 1
        payload = json.dumps({"jsonrpc": "2.0", "id": self._id,
                              "method": method, "params": list(params)}).encode()
        req = urllib.request.Request(
            self._endpoint, data=payload,
            headers={"Authorization": self._auth_header,
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as resp:
            body = json.loads(resp.read().decode(), parse_float=Decimal)
        if body.get("error") is not None:
            raise SystemExit(f"RPC {method} failed: {body['error']}")
        return body["result"]


def btc_to_sat(value):
    """Exact Decimal-BTC -> int satoshi conversion (raises on non-integral)."""
    sat = Decimal(value) * COIN_SAT
    if sat != sat.to_integral_value():
        raise SystemExit(f"non-integral satoshi amount: {value}")
    return int(sat)


def measure(rpc, chain, node_qsave_enabled, start, end, ext, horizon,
            dormant_cap_sat, successor_cap_sat, detail):
    walk_to = ext if ext is not None else end

    utxo = {}          # (txid, n) -> (value_sat, spk_type, created_height)
    supply_sat = 0
    supply_at_end = None
    supply_at_ext = None
    start_hash = end_hash = ext_hash = None
    start_set = None   # (txid, n) -> (value_sat, spk_type, created_height, active)
    decisions = {}     # (txid, n) -> (classification, decided_by)
    bundle_cache = {}  # txid -> set(input_index) | None

    def bundle_claim_indices(tx):
        """Input indices covered by the tx's valid canonical bundle, or None."""
        txid = tx["txid"]
        if txid in bundle_cache:
            return bundle_cache[txid]
        covered = None
        # Cheap prefilter: a carrier is an OP_RETURN ("nulldata") output.
        if any(v["scriptPubKey"].get("type") == "nulldata" for v in tx["vout"]):
            dec = rpc("decodeqsavebundle", tx["hex"])
            if dec.get("carrier_present") and "bundle" in dec and "error" not in dec:
                covered = {int(c["input_index"]) for c in dec["bundle"]["claims"]}
        bundle_cache[txid] = covered
        return covered

    for h in range(1, walk_to + 1):
        bhash = rpc("getblockhash", h)
        block = rpc("getblock", bhash, 2)
        for tx in block["tx"]:
            is_coinbase = "coinbase" in tx["vin"][0]
            if not is_coinbase:
                for i, vin in enumerate(tx["vin"]):
                    key = (vin["txid"], int(vin["vout"]))
                    entry = utxo.pop(key, None)
                    if entry is None:
                        continue
                    supply_sat -= entry[0]
                    if (start_set is not None and key in start_set
                            and key not in decisions and h <= end):
                        covered = bundle_claim_indices(tx)
                        if covered is not None and i in covered:
                            decisions[key] = ("QSAVE_READY_DIRECT", f"qsave-spend@{h}")
                        else:
                            decisions[key] = ("QSAVE_UNSUPPORTED", f"plain-spend@{h}")
            for v in tx["vout"]:
                spk_type = v["scriptPubKey"].get("type", "nonstandard")
                if spk_type == "nulldata":
                    continue  # never enters the UTXO set (IsUnspendable)
                value_sat = btc_to_sat(v["value"])
                utxo[(tx["txid"], int(v["n"]))] = (value_sat, spk_type, h)
                supply_sat += value_sat
        if h == start:
            start_hash = bhash
            start_set = {}
            for key, (value_sat, spk_type, created) in utxo.items():
                if spk_type in OUT_OF_SCOPE_TYPES:
                    continue
                active = (start - created) <= horizon
                start_set[key] = (value_sat, spk_type, created, active)
        if h == end:
            end_hash = bhash
            supply_at_end = supply_sat
        if ext is not None and h == ext:
            ext_hash = bhash
            supply_at_ext = supply_sat

    assert start_set is not None and supply_at_end is not None

    active_total = ready = unsupported = 0
    ready_n = unsup_n = 0
    dormant_total = dormant_unsupported = 0
    dormant_n = 0
    detail_rows = []

    for key in sorted(start_set):
        value_sat, spk_type, created, active = start_set[key]
        cls, why = decisions.get(key, ("QSAVE_UNSUPPORTED", "unspent-at-end"))
        if active:
            active_total += value_sat
            if cls == "QSAVE_READY_DIRECT":
                ready += value_sat
                ready_n += 1
            else:
                unsupported += value_sat
                unsup_n += 1
        else:
            dormant_total += value_sat
            dormant_n += 1
            # Same counting rule; only a chain-verifiable QSAVE spend removes a
            # dormant UTXO from the UNSUPPORTED pool (never off-chain claims).
            if cls != "QSAVE_READY_DIRECT":
                dormant_unsupported += value_sat
        if detail:
            detail_rows.append({
                "outpoint": f"{key[0]}:{key[1]}",
                "value_sat": value_sat,
                "script_type": spk_type,
                "created_height": created,
                "pool": "active" if active else "dormant",
                "classification": cls,
                "decided_by": why,
            })

    successor = None
    if ext is not None:
        s_sat = 0
        s_n = 0
        for key in sorted(utxo):
            value_sat, spk_type, created = utxo[key]
            if spk_type in OUT_OF_SCOPE_TYPES:
                continue
            if not (start <= created <= ext):
                continue
            # Unspent at ext (still in the set) => never an input to ANY
            # transaction, QSAVE-carrying or not (the spec's third condition,
            # vacuously satisfied on a confirmed chain).
            s_sat += value_sat
            s_n += 1
            if detail:
                detail_rows.append({
                    "outpoint": f"{key[0]}:{key[1]}",
                    "value_sat": value_sat,
                    "script_type": spk_type,
                    "created_height": created,
                    "pool": "successor",
                    "classification": "AT_RISK",
                    "decided_by": "unspent-at-end-extended",
                })
        cap_half_ext = supply_at_ext // 200
        successor = {
            "successor_at_risk_sat": s_sat,
            "successor_at_risk_utxos": s_n,
            "total_supply_sat_at_end_extended": supply_at_ext,
            "cap_half_percent_sat": cap_half_ext,
            "profile_cap_sat": successor_cap_sat,
            "condition3_successor_within_caps": s_sat <= min(cap_half_ext, successor_cap_sat),
        }

    cap_half_end = supply_at_end // 200
    c1a = active_total > 0 and ready * 100 >= active_total * 95
    c1b = active_total > 0 and unsupported * 100 < active_total * 1
    c2 = dormant_unsupported <= min(cap_half_end, dormant_cap_sat)

    report = {
        "schema": SCHEMA,
        "parameters": {
            "chain": chain,
            "node_qsave_enabled": bool(node_qsave_enabled),
            "sample_height_start": start,
            "sample_height_end": end,
            "sample_height_end_extended": ext,
            "active_horizon_blocks": horizon,
            "dormant_cap_sat": dormant_cap_sat,
            "successor_cap_sat": successor_cap_sat,
            "supply_basis": "utxo-set-total",
            "in_scope_exclusions": list(OUT_OF_SCOPE_TYPES),
            "block_hash_start": start_hash,
            "block_hash_end": end_hash,
            "block_hash_end_extended": ext_hash,
        },
        "readiness": {
            "economically_active_total_sat": active_total,
            "qsave_ready_direct_sat": ready,
            "qsave_unsupported_sat": unsupported,
            "qsave_ready_direct_utxos": ready_n,
            "qsave_unsupported_utxos": unsup_n,
            "ready_basis_points_floor": (ready * 10000) // active_total if active_total else 0,
            "no_third_category_check": ready + unsupported == active_total,
            "condition1_ready_95pct": c1a,
            "condition1_unsupported_lt_1pct": c1b,
        },
        "dormant": {
            "dormant_total_sat": dormant_total,
            "dormant_unsupported_sat": dormant_unsupported,
            "dormant_utxos": dormant_n,
            "total_supply_sat_at_end": supply_at_end,
            "cap_half_percent_sat": cap_half_end,
            "profile_cap_sat": dormant_cap_sat,
            "condition2_dormant_within_caps": c2,
        },
    }
    if successor is not None:
        report["successor"] = successor
    # Mandatory activation cannot be proposed before the successor
    # extension height is reached and measured.
    report["mandatory_activation_gate"] = bool(
        c1a and c1b and c2 and successor is not None
        and successor["condition3_successor_within_caps"])
    if detail:
        detail_rows.sort(key=lambda d: (d["outpoint"], d["pool"]))
        report["utxo_detail"] = detail_rows
    return report


def main(argv=None):
    p = argparse.ArgumentParser(
        description="QSAVE readiness/dormant/successor measurement (deterministic JSON)")
    p.add_argument("--rpc-url", required=True,
                   help="node JSON-RPC url with credentials: http://user:pass@host:port")
    p.add_argument("--sample-height-start", type=int, default=None,
                   help="SAMPLE_HEIGHT_START (default: the node's optional_spend_height "
                        "from getqsaveinfo, per the spec definition)")
    p.add_argument("--sample-height-end", type=int, required=True,
                   help="SAMPLE_HEIGHT_END (measurement deadline height)")
    p.add_argument("--sample-height-end-extended", type=int, default=None,
                   help="SAMPLE_HEIGHT_END_EXTENDED (successor measurement height, >= end)")
    p.add_argument("--active-horizon-blocks", type=int, default=DEFAULT_HORIZON_BLOCKS,
                   help="economically-active horizon in blocks (default %(default)s "
                        "~= 5 years of mainnet blocks)")
    p.add_argument("--dormant-cap-btc", type=Decimal, default=Decimal(50000),
                   help="QSAVEDormantUnsupportedCap in BTC (default %(default)s)")
    p.add_argument("--successor-cap-btc", type=Decimal, default=Decimal(50000),
                   help="QSAVESuccessorAtRiskCap in BTC (default %(default)s)")
    p.add_argument("--detail", action="store_true",
                   help="include the per-UTXO classification table (auditability)")
    p.add_argument("--output", default=None,
                   help="write the JSON report to this path (default: stdout)")
    args = p.parse_args(argv)

    rpc = RpcClient(args.rpc_url)
    info = rpc("getqsaveinfo")
    chain = rpc("getblockchaininfo")["chain"]
    tip = int(rpc("getblockcount"))

    start = args.sample_height_start
    if start is None:
        start = int(info["optional_spend_height"])
    end = args.sample_height_end
    ext = args.sample_height_end_extended
    if not (1 <= start < end):
        raise SystemExit(f"require 1 <= start < end (got start={start}, end={end})")
    if ext is not None and ext < end:
        raise SystemExit(f"require end <= end_extended (got end={end}, ext={ext})")
    if (ext if ext is not None else end) > tip:
        raise SystemExit(f"measurement height beyond chain tip {tip}")

    report = measure(rpc, chain, info.get("enabled", False), start, end, ext,
                     args.active_horizon_blocks,
                     btc_to_sat(args.dormant_cap_btc),
                     btc_to_sat(args.successor_cap_btc),
                     args.detail)
    text = json.dumps(report, sort_keys=True, indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
