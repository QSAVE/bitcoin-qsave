// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: unit tests for the consensus-critical prevout_script_type classifier. Exercises MapTxoutType's base mapping and ClassifyPrevout's
// nested-P2SH disambiguation (P2SH-P2WPKH / P2SH-P2WSH), which the base Solver
// cannot distinguish. The classifier is fork-relevant: a disagreement forks the
// chain, so these vectors pin the deterministic mapping.

#include <consensus/qsave/bundle.h>     // PrevoutScriptType
#include <consensus/qsave/scripttype.h>

#include <addresstype.h>
#include <key.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/solver.h> // GetScriptForMultisig, GetScriptForRawPubKey, TxoutType
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <span>
#include <vector>

using namespace QSAVE;

BOOST_FIXTURE_TEST_SUITE(qsave_scripttype_tests, BasicTestingSetup)

namespace {

//! Build a CTxOut paying to `spk` (value is irrelevant to classification).
CTxOut Output(const CScript& spk)
{
    CTxOut out;
    out.nValue = 1000;
    out.scriptPubKey = spk;
    return out;
}

//! Build a spending input whose scriptSig pushes `redeem` as its final data push
//! (the BIP16 redeem script for a P2SH spend).
CTxIn InputWithRedeem(const CScript& redeem)
{
    CTxIn in;
    in.scriptSig = CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
    return in;
}

} // namespace

// --- MapTxoutType: base mapping (no nested-P2SH disambiguation) -------------

BOOST_AUTO_TEST_CASE(map_txout_type_base_mapping)
{
    BOOST_CHECK(MapTxoutType(TxoutType::PUBKEY) == PrevoutScriptType::P2PK);
    BOOST_CHECK(MapTxoutType(TxoutType::PUBKEYHASH) == PrevoutScriptType::P2PKH);
    BOOST_CHECK(MapTxoutType(TxoutType::SCRIPTHASH) == PrevoutScriptType::P2SH_LEGACY_SCRIPT);
    BOOST_CHECK(MapTxoutType(TxoutType::WITNESS_V0_KEYHASH) == PrevoutScriptType::P2WPKH);
    BOOST_CHECK(MapTxoutType(TxoutType::WITNESS_V0_SCRIPTHASH) == PrevoutScriptType::P2WSH);
    BOOST_CHECK(MapTxoutType(TxoutType::WITNESS_V1_TAPROOT) == PrevoutScriptType::P2TR);
    BOOST_CHECK(MapTxoutType(TxoutType::MULTISIG) == PrevoutScriptType::BARE_MULTISIG);
    BOOST_CHECK(MapTxoutType(TxoutType::NULL_DATA) == PrevoutScriptType::PROVABLY_UNSPENDABLE);
    BOOST_CHECK(MapTxoutType(TxoutType::ANCHOR) == PrevoutScriptType::UNKNOWN_STANDARD);
    BOOST_CHECK(MapTxoutType(TxoutType::WITNESS_UNKNOWN) == PrevoutScriptType::UNKNOWN_STANDARD);
    BOOST_CHECK(MapTxoutType(TxoutType::NONSTANDARD) == PrevoutScriptType::UNKNOWN_NONSTANDARD);
}

// --- ClassifyPrevout: non-P2SH types resolved from the scriptPubKey alone ----

BOOST_AUTO_TEST_CASE(classify_prevout_non_p2sh)
{
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const CPubKey pubkey = key.GetPubKey();
    const CTxIn empty_in; // scriptSig irrelevant for non-P2SH

    // P2PK
    BOOST_CHECK(ClassifyPrevout(Output(GetScriptForRawPubKey(pubkey)), empty_in) ==
                PrevoutScriptType::P2PK);

    // P2PKH
    BOOST_CHECK(ClassifyPrevout(Output(GetScriptForDestination(PKHash(pubkey))), empty_in) ==
                PrevoutScriptType::P2PKH);

    // P2WPKH
    BOOST_CHECK(ClassifyPrevout(Output(GetScriptForDestination(WitnessV0KeyHash(pubkey.GetID()))),
                                empty_in) == PrevoutScriptType::P2WPKH);

    // P2WSH
    const CScript inner = CScript() << OP_TRUE;
    BOOST_CHECK(ClassifyPrevout(Output(GetScriptForDestination(WitnessV0ScriptHash(inner))),
                                empty_in) == PrevoutScriptType::P2WSH);

    // P2TR
    const XOnlyPubKey xonly{pubkey};
    BOOST_CHECK(ClassifyPrevout(Output(GetScriptForDestination(WitnessV1Taproot(xonly))),
                                empty_in) == PrevoutScriptType::P2TR);

    // Bare multisig
    BOOST_CHECK(ClassifyPrevout(Output(GetScriptForMultisig(1, {pubkey})), empty_in) ==
                PrevoutScriptType::BARE_MULTISIG);

    // OP_RETURN (provably unspendable)
    const CScript null_data = CScript() << OP_RETURN << std::vector<unsigned char>{0x01, 0x02};
    BOOST_CHECK(ClassifyPrevout(Output(null_data), empty_in) ==
                PrevoutScriptType::PROVABLY_UNSPENDABLE);

    // Nonstandard
    const CScript nonstd = CScript() << OP_CHECKLOCKTIMEVERIFY << OP_CHECKLOCKTIMEVERIFY;
    BOOST_CHECK(ClassifyPrevout(Output(nonstd), empty_in) ==
                PrevoutScriptType::UNKNOWN_NONSTANDARD);
}

// --- ClassifyPrevout: nested P2SH disambiguation ---------------------------

BOOST_AUTO_TEST_CASE(classify_prevout_legacy_p2sh)
{
    // P2SH wrapping a non-witness redeem script -> P2SH_LEGACY_SCRIPT.
    const CScript redeem = CScript() << OP_2 << OP_3 << OP_ADD << OP_5 << OP_EQUAL;
    const CScript p2sh = GetScriptForDestination(ScriptHash(redeem));
    BOOST_CHECK(ClassifyPrevout(Output(p2sh), InputWithRedeem(redeem)) ==
                PrevoutScriptType::P2SH_LEGACY_SCRIPT);
}

BOOST_AUTO_TEST_CASE(classify_prevout_nested_p2wpkh)
{
    // P2SH-P2WPKH: redeem script is a v0 20-byte witness program.
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pubkey = key.GetPubKey();
    const CScript redeem = GetScriptForDestination(WitnessV0KeyHash(pubkey.GetID()));
    const CScript p2sh = GetScriptForDestination(ScriptHash(redeem));
    BOOST_CHECK(ClassifyPrevout(Output(p2sh), InputWithRedeem(redeem)) ==
                PrevoutScriptType::P2SH_P2WPKH);
}

BOOST_AUTO_TEST_CASE(classify_prevout_nested_p2wsh)
{
    // P2SH-P2WSH: redeem script is a v0 32-byte witness program.
    const CScript inner = CScript() << OP_TRUE;
    const CScript redeem = GetScriptForDestination(WitnessV0ScriptHash(inner));
    const CScript p2sh = GetScriptForDestination(ScriptHash(redeem));
    BOOST_CHECK(ClassifyPrevout(Output(p2sh), InputWithRedeem(redeem)) ==
                PrevoutScriptType::P2SH_P2WSH);
}

BOOST_AUTO_TEST_CASE(classify_prevout_nested_future_witness_is_unknown_standard)
{
    // P2SH wrapping a future-version (v1) witness program -> UNKNOWN_STANDARD:
    // a standard witness program QSAVE does not authorize.
    CKey key;
    key.MakeNewKey(true);
    const XOnlyPubKey xonly{key.GetPubKey()};
    // Nested taproot: v1, 32-byte program.
    const CScript redeem = CScript() << OP_1 << ToByteVector(xonly);
    const CScript p2sh = GetScriptForDestination(ScriptHash(redeem));
    BOOST_CHECK(ClassifyPrevout(Output(p2sh), InputWithRedeem(redeem)) ==
                PrevoutScriptType::UNKNOWN_STANDARD);
}

BOOST_AUTO_TEST_CASE(classify_prevout_p2sh_empty_scriptsig_is_legacy)
{
    // P2SH spent with an empty scriptSig reveals no redeem script: classified as
    // legacy P2SH (cannot establish a nested witness program).
    const std::vector<unsigned char> keyhash_bytes(20, 0x07);
    const CScript redeem = GetScriptForDestination(
        WitnessV0KeyHash(uint160{std::span<const unsigned char>{keyhash_bytes}}));
    const CScript p2sh = GetScriptForDestination(ScriptHash(redeem));
    CTxIn empty_in; // empty scriptSig
    BOOST_CHECK(ClassifyPrevout(Output(p2sh), empty_in) ==
                PrevoutScriptType::P2SH_LEGACY_SCRIPT);
}

BOOST_AUTO_TEST_CASE(classify_prevout_nested_wrong_length_v0_is_unknown_standard)
{
    // P2SH wrapping a v0 witness program with a non-{20,32}-byte program is not a
    // canonical P2WPKH/P2WSH; QSAVE classifies it UNKNOWN_STANDARD.
    const CScript redeem = CScript() << OP_0 << std::vector<unsigned char>(2, 0xab);
    const CScript p2sh = GetScriptForDestination(ScriptHash(redeem));
    BOOST_CHECK(ClassifyPrevout(Output(p2sh), InputWithRedeem(redeem)) ==
                PrevoutScriptType::UNKNOWN_STANDARD);
}

BOOST_AUTO_TEST_SUITE_END()
