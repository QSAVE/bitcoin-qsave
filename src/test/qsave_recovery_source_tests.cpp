// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: source descriptor + universal classifier battery.

#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/qsave/scripttype.h>
#include <script/script.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <string>

using namespace QSAVE::recovery;
using QSAVE::PrevoutScriptType;
using QSAVE::QSAVEProductionProfile;

namespace {

struct QSAVESourceSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
};

const QSAVERecoveryProfile& Rec()
{
    static const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, std::numeric_limits<int>::max());
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    return *profile->recovery;
}

CTxOut Out(const CScript& spk, int64_t value = 10000)
{
    return CTxOut{value, spk};
}

CTxIn In(const CScript& script_sig = CScript{},
         const std::vector<std::vector<unsigned char>>& witness = {})
{
    CTxIn in;
    in.prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
    in.scriptSig = script_sig;
    in.scriptWitness.stack = witness;
    return in;
}

CScript P2PKHScript()
{
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x11)
                     << OP_EQUALVERIFY << OP_CHECKSIG;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_source_tests, QSAVESourceSetup)

BOOST_AUTO_TEST_CASE(universal_classifier)
{
    const QSAVERecoveryProfile& rec = Rec();

    // The profile has an EMPTY native registry, as every node-loadable profile
    // has: nothing is native, including the native-path
    // double's output spent its native way.
    BOOST_CHECK(rec.native_registry.empty());
    const std::vector<unsigned char> native_spk = qsave_test::NativeDoubleScriptPubKey();
    const CScript native(native_spk.begin(), native_spk.end());
    const std::vector<std::vector<unsigned char>> native_witness{qsave_test::NativeDoubleLeaf()};
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(native), In(CScript{}, native_witness)) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);

    // Common, bare, and unknown paths ALL default to two-factor-required.
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(P2PKHScript()), In()) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);
    const CScript p2wpkh = CScript() << OP_0 << std::vector<unsigned char>(20, 0x22);
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(p2wpkh), In()) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);
    const CScript bare = CScript() << OP_1; // anyone-can-spend bare script
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(bare), In()) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);
    const CScript future_witness = CScript() << OP_3 << std::vector<unsigned char>(32, 0x33);
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(future_witness), In()) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);

    // A different witness-v2 program than the pinned one is NOT native.
    const CScript near_native = CScript() << OP_2 << std::vector<unsigned char>(32, 0x44);
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(near_native), In()) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);

    // OP_RETURN prevout classifies (not exempts) as provably unspendable.
    const CScript null_data = CScript() << OP_RETURN << std::vector<unsigned char>{0x01};
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(null_data, 0), In()) ==
                RecoveryInputClass::PROVABLY_UNSPENDABLE);
}

BOOST_AUTO_TEST_CASE(native_is_decided_by_the_executed_path)
{
    // Under the unit-test variant whose registry
    // holds the native-path double's entry, ONE output is native or unmigrated
    // depending on the path the spend executes.
    qsave_test::ProfileOptions options;
    options.with_native = true;
    std::string error;
    const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, std::numeric_limits<int>::max(), options, &error);
    BOOST_REQUIRE_MESSAGE(profile.has_value(), error);
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    const QSAVERecoveryProfile& rec = *profile->recovery;
    BOOST_REQUIRE_EQUAL(rec.native_registry.size(), 1U);

    const std::vector<unsigned char> native_spk = qsave_test::NativeDoubleScriptPubKey();
    const CScript native(native_spk.begin(), native_spk.end());
    const std::vector<unsigned char> leaf = qsave_test::NativeDoubleLeaf();

    // The native path: witness stack is exactly the registered leaf.
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(native), In(CScript{}, {leaf})) ==
                RecoveryInputClass::POST_QUANTUM_NATIVE);

    // The SAME output, other executed paths: unmigrated.
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(native), In()) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED); // no witness
    std::vector<unsigned char> other_leaf = leaf;
    other_leaf.back() ^= 0x01;
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(native), In(CScript{}, {other_leaf})) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED); // a different leaf
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(native), In(CScript{}, {leaf, leaf})) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED); // extra witness element
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(native), In(CScript() << OP_1, {leaf})) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED); // non-empty scriptSig

    // The native leaf under a different output: unmigrated.
    const CScript near_native = CScript() << OP_2 << std::vector<unsigned char>(32, 0x44);
    BOOST_CHECK(ClassifyRecoveryInput(rec, Out(near_native), In(CScript{}, {leaf})) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);

    // The descriptor records the class the executed path produced.
    BOOST_CHECK(BuildSourceDescriptor(rec, 0, In(CScript{}, {leaf}), Out(native), false).classification ==
                RecoveryInputClass::POST_QUANTUM_NATIVE);
    BOOST_CHECK(BuildSourceDescriptor(rec, 0, In(), Out(native), false).classification ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);

    // An entry whose rule is not registered matches nothing (fail toward
    // enforcement); startup refuses such a profile.
    QSAVERecoveryProfile unresolved = rec;
    unresolved.native_registry[0].output_and_executed_path_rule_hash = uint256{0x77};
    BOOST_CHECK(ClassifyRecoveryInput(unresolved, Out(native), In(CScript{}, {leaf})) ==
                RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);
}

BOOST_AUTO_TEST_CASE(executed_path_extraction)
{
    const QSAVERecoveryProfile& rec = Rec();

    { // P2PKH: marker (spk is the path).
        const SourceDescriptor sd = BuildSourceDescriptor(rec, 0, In(), Out(P2PKHScript()), false);
        BOOST_CHECK(sd.executed_path_kind == ExecutedPathKind::MARKER);
        BOOST_CHECK(sd.executed_path.empty());
        BOOST_CHECK(sd.base_type == PrevoutScriptType::P2PKH);
    }
    { // P2SH: revealed redeem script extracted from the scriptSig's last push.
        const std::vector<unsigned char> redeem{0x51}; // OP_TRUE redeem
        CScript spk = CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x55) << OP_EQUAL;
        CScript script_sig = CScript() << redeem;
        const SourceDescriptor sd = BuildSourceDescriptor(rec, 1, In(script_sig), Out(spk), false);
        BOOST_CHECK(sd.executed_path_kind == ExecutedPathKind::EXTRACTED);
        BOOST_CHECK(sd.executed_path == redeem);
    }
    { // P2WSH: witness script is the last stack element.
        const std::vector<unsigned char> wscript{0x51};
        CScript spk = CScript() << OP_0 << std::vector<unsigned char>(32, 0x66);
        const SourceDescriptor sd =
            BuildSourceDescriptor(rec, 2, In(CScript{}, {{0x01}, wscript}), Out(spk), false);
        BOOST_CHECK(sd.executed_path_kind == ExecutedPathKind::EXTRACTED);
        BOOST_CHECK(sd.executed_path == wscript);
        BOOST_CHECK(sd.base_type == PrevoutScriptType::P2WSH);
    }
    { // P2TR key path: marker. Script path: leaf extracted (second-to-last).
        CScript spk = CScript() << OP_1 << std::vector<unsigned char>(32, 0x77);
        const SourceDescriptor key_path =
            BuildSourceDescriptor(rec, 3, In(CScript{}, {std::vector<unsigned char>(64, 0x01)}), Out(spk), false);
        BOOST_CHECK(key_path.executed_path_kind == ExecutedPathKind::MARKER);

        const std::vector<unsigned char> leaf{0x51};
        const std::vector<unsigned char> control(33, 0xC0);
        const SourceDescriptor script_path =
            BuildSourceDescriptor(rec, 4, In(CScript{}, {leaf, control}), Out(spk), false);
        BOOST_CHECK(script_path.executed_path_kind == ExecutedPathKind::EXTRACTED);
        BOOST_CHECK(script_path.executed_path == leaf);

        // Annex present: still the leaf, not the annex.
        std::vector<unsigned char> annex{0x50, 0xAA};
        const SourceDescriptor with_annex =
            BuildSourceDescriptor(rec, 5, In(CScript{}, {leaf, control, annex}), Out(spk), false);
        BOOST_CHECK(with_annex.executed_path == leaf);
    }
    { // A bare script that matches no template: the marker
      // path, whatever its scriptSig; the scriptSig is not in the descriptor.
        CScript spk = CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x66) << OP_EQUALVERIFY << OP_1;
        CTxIn probe;
        BOOST_REQUIRE(QSAVE::ClassifyPrevout(Out(spk), probe) == QSAVE::PrevoutScriptType::UNKNOWN_NONSTANDARD);
        const SourceDescriptor a = BuildSourceDescriptor(rec, 7, In(CScript() << std::vector<unsigned char>(8, 0x01)), Out(spk), false);
        const SourceDescriptor b = BuildSourceDescriptor(rec, 7, In(CScript() << std::vector<unsigned char>(9, 0x02) << OP_NOP), Out(spk), false);
        BOOST_CHECK(a.base_type == PrevoutScriptType::UNKNOWN_NONSTANDARD);
        BOOST_CHECK(a.executed_path_kind == ExecutedPathKind::MARKER);
        BOOST_CHECK(a.executed_path.empty());
        BOOST_CHECK(EncodeSourceDescriptor(a) == EncodeSourceDescriptor(b));
        // With a witness (which no valid spend of a bare script has) the
        // descriptor falls back to the opaque binding.
        const SourceDescriptor w = BuildSourceDescriptor(rec, 7, In(CScript{}, {{0x01}}), Out(spk), false);
        BOOST_CHECK(w.executed_path_kind == ExecutedPathKind::OPAQUE);
        BOOST_CHECK(!w.executed_path.empty());
    }
    { // Pay-to-anchor: exactly OP_1 <0x4e73> is outside the
      // second-factor scope; anything that only resembles it is not.
        const CScript p2a = CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73};
        BOOST_CHECK(ClassifyRecoveryInput(rec, Out(p2a), In()) == RecoveryInputClass::KEYLESS_ANCHOR);
        // Consensus lets any witness spend it; the class does not depend on it.
        BOOST_CHECK(ClassifyRecoveryInput(rec, Out(p2a), In(CScript{}, {{0x01}})) == RecoveryInputClass::KEYLESS_ANCHOR);
        const std::vector<CScript> lookalikes{
            CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x74},
            CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73, 0x00},
            CScript() << OP_2 << std::vector<unsigned char>{0x4e, 0x73},
            CScript() << OP_0 << std::vector<unsigned char>{0x4e, 0x73},
            CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73} << OP_NOP,
            CScript() << OP_1 << std::vector<unsigned char>(32, 0x4e),
            CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x4e) << OP_EQUAL,
        };
        for (const CScript& spk : lookalikes) {
            BOOST_CHECK(ClassifyRecoveryInput(rec, Out(spk), In()) == RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED);
        }
        // The class has no place in a source descriptor: it does not decode.
        SourceDescriptor sd = BuildSourceDescriptor(rec, 0, In(), Out(p2a), false);
        BOOST_CHECK(sd.classification == RecoveryInputClass::KEYLESS_ANCHOR);
        const std::vector<unsigned char> enc = EncodeSourceDescriptor(sd);
        size_t pos = 0;
        SourceDescriptor back;
        BOOST_CHECK(!DecodeSourceDescriptor(enc, pos, back));
    }
    { // Unknown witness version: opaque binding of the exact spend shape.
        CScript spk = CScript() << OP_3 << std::vector<unsigned char>(32, 0x88);
        const std::vector<std::vector<unsigned char>> witness{{0xAA, 0xBB}};
        const SourceDescriptor sd = BuildSourceDescriptor(rec, 6, In(CScript{}, witness), Out(spk), false);
        BOOST_CHECK(sd.executed_path_kind == ExecutedPathKind::OPAQUE);
        BOOST_CHECK(!sd.executed_path.empty());

        // The opaque binding changes when the witness changes (mutation binds).
        const SourceDescriptor sd2 =
            BuildSourceDescriptor(rec, 6, In(CScript{}, {{0xAA, 0xBC}}), Out(spk), false);
        BOOST_CHECK(sd.executed_path != sd2.executed_path);
    }
}

BOOST_AUTO_TEST_CASE(descriptor_encoding_binds_every_field)
{
    const QSAVERecoveryProfile& rec = Rec();
    const SourceDescriptor base = BuildSourceDescriptor(rec, 0, In(), Out(P2PKHScript()), false);
    const std::vector<unsigned char> enc = EncodeSourceDescriptor(base);

    SourceDescriptor m = base;
    m.amount += 1;
    BOOST_CHECK(EncodeSourceDescriptor(m) != enc);
    m = base;
    m.input_index = 7;
    BOOST_CHECK(EncodeSourceDescriptor(m) != enc);
    m = base;
    m.coinbase = true;
    BOOST_CHECK(EncodeSourceDescriptor(m) != enc);
    m = base;
    m.outpoint.n = 3;
    BOOST_CHECK(EncodeSourceDescriptor(m) != enc);
    m = base;
    m.classification = RecoveryInputClass::POST_QUANTUM_NATIVE;
    BOOST_CHECK(EncodeSourceDescriptor(m) != enc);
}

BOOST_AUTO_TEST_SUITE_END()
