// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the universal classifier.
//
// One mandatory path. For every script class the classifier can produce, a
// spend that carries no factor is never left without a valid form: formed as a
// protective redirection it is ACCEPTED; formed as an ordinary transaction it
// is rejected with the one reason that tells the spender to redirect
// (qsave-recovery-record-missing), never with the removed freeze reason
// (missing-qsave-bundle), and no class is skipped.
//
// Also here: the startup guard that replaced the per-class freeze guard, and
// which path each script class has under the profile.
//
// The profile is the unit-test profile (test/util/qsave_recovery_doubles.h):
// its one proof system is the registered route (HD_WALLET_ROOT), for the test
// registry. Under it the key-hash classes and Taproot have a factor path and
// the script classes do not; every class has the recovery path. No case here
// carries a proof: the lane's verifier id resolves to its guard, which the
// fixture registers, and nothing registers a verifier that accepts.

#include <chainparams.h>
#include <kernel/chainparams.h>
#include <coins.h>
#include <consensus/qsave/deployment.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/redirect.h>
#include <consensus/qsave/recovery/routes/seed_release.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/scripttype.h>
#include <consensus/qsave/verify.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

using namespace QSAVE;
using namespace QSAVE::recovery;

namespace {

//! The test registry is in force; the registered lane's guard verifier, the
//! route doubles and the native-path double are registered.
struct UniversalRegtestSetup : BasicTestingSetup {
    UniversalRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
    qsave_test::RecoveryDoublesScope doubles;
};

constexpr int kMandatoryHeight = 100;
constexpr int kTestHeight = 200;

const QSAVEProductionProfile& Prof()
{
    static const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, kMandatoryHeight);
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    return *profile;
}

//! The same profile with the native-path double in its native registry.
QSAVEProductionProfile ProfWithNative()
{
    qsave_test::ProfileOptions options;
    options.with_native = true;
    const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, kMandatoryHeight, options);
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    BOOST_REQUIRE_EQUAL(profile->recovery->native_registry.size(), 1U);
    return *profile;
}

struct Synthetic {
    const char* label;
    PrevoutScriptType expected;
    CScript spk;
    CScript script_sig; // drives nested-P2SH classification only
};

std::vector<Synthetic> AllClasses()
{
    std::vector<unsigned char> pubkey33(33, 0xAB);
    pubkey33[0] = 0x02;
    const std::vector<unsigned char> h20(20, 0x11);
    const std::vector<unsigned char> h32(32, 0x22);
    const CScript redeem_wpkh = CScript() << OP_0 << h20;
    const CScript redeem_wsh = CScript() << OP_0 << h32;

    std::vector<Synthetic> cases;
    cases.push_back({"P2PK", PrevoutScriptType::P2PK, CScript() << pubkey33 << OP_CHECKSIG, CScript()});
    cases.push_back({"P2PKH", PrevoutScriptType::P2PKH,
                     CScript() << OP_DUP << OP_HASH160 << h20 << OP_EQUALVERIFY << OP_CHECKSIG, CScript()});
    cases.push_back({"P2SH_LEGACY_SCRIPT", PrevoutScriptType::P2SH_LEGACY_SCRIPT,
                     CScript() << OP_HASH160 << h20 << OP_EQUAL, CScript()});
    cases.push_back({"P2WPKH", PrevoutScriptType::P2WPKH, CScript() << OP_0 << h20, CScript()});
    cases.push_back({"P2WSH", PrevoutScriptType::P2WSH, CScript() << OP_0 << h32, CScript()});
    cases.push_back({"P2TR", PrevoutScriptType::P2TR, CScript() << OP_1 << h32, CScript()});
    cases.push_back({"BARE_MULTISIG (1-of-1)", PrevoutScriptType::BARE_MULTISIG,
                     CScript() << OP_1 << pubkey33 << OP_1 << OP_CHECKMULTISIG, CScript()});
    cases.push_back({"BARE_MULTISIG (2-of-3)", PrevoutScriptType::BARE_MULTISIG,
                     CScript() << OP_2 << pubkey33 << pubkey33 << pubkey33 << OP_3 << OP_CHECKMULTISIG, CScript()});
    cases.push_back({"UNKNOWN_STANDARD (pay-to-anchor)", PrevoutScriptType::UNKNOWN_STANDARD,
                     CScript() << OP_1 << std::vector<unsigned char>{0x4e, 0x73}, CScript()});
    cases.push_back({"UNKNOWN_STANDARD (witness v3)", PrevoutScriptType::UNKNOWN_STANDARD,
                     CScript() << OP_3 << h32, CScript()});
    cases.push_back({"UNKNOWN_NONSTANDARD (OP_TRUE)", PrevoutScriptType::UNKNOWN_NONSTANDARD,
                     CScript() << OP_TRUE, CScript()});
    cases.push_back({"UNKNOWN_NONSTANDARD (bare script)", PrevoutScriptType::UNKNOWN_NONSTANDARD,
                     CScript() << OP_SHA256 << h32 << OP_EQUAL, CScript()});
    cases.push_back({"P2SH_P2WPKH", PrevoutScriptType::P2SH_P2WPKH,
                     CScript() << OP_HASH160 << h20 << OP_EQUAL,
                     CScript() << std::vector<unsigned char>(redeem_wpkh.begin(), redeem_wpkh.end())});
    cases.push_back({"P2SH_P2WSH", PrevoutScriptType::P2SH_P2WSH,
                     CScript() << OP_HASH160 << h20 << OP_EQUAL,
                     CScript() << std::vector<unsigned char>(redeem_wsh.begin(), redeem_wsh.end())});
    cases.push_back({"PROVABLY_UNSPENDABLE (OP_RETURN)", PrevoutScriptType::PROVABLY_UNSPENDABLE,
                     CScript() << OP_RETURN << std::vector<unsigned char>{0x01}, CScript()});
    return cases;
}

std::string RunPhaseA(const CTransaction& tx, CCoinsViewCache& view, const QSAVEProductionProfile& profile,
                      bool mandatory = true)
{
    DeploymentState dep;
    dep.optional_active = true;
    dep.mandatory_active = mandatory;
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = 0;
    const bool ok = CheckQSAVEStructureAndCost(tx, view, kTestHeight, dep, profile, state, job, cost);
    BOOST_CHECK(!job.has_value()); // none of these transactions carries a proof
    return ok ? "" : state.GetRejectReason();
}

//! Spend `coin` (at `prevout`) with no factor, formed as a protective
//! redirection: all value to the recognized recovery output, plus the record.
CTransaction BuildRedirection(const COutPoint& prevout, const CTxOut& coin, const CScript& script_sig)
{
    const QSAVEProductionProfile& profile = Prof();
    const QSAVERecoveryProfile& rec = *profile.recovery;
    CMutableTransaction mtx;
    CTxIn in;
    in.prevout = prevout;
    in.scriptSig = script_sig;
    mtx.vin.push_back(in);
    const std::vector<SourceDescriptor> sources{BuildSourceDescriptor(rec, 0, in, coin, false)};

    RecoveryRecord record;
    record.network_id = profile.network_id;
    record.activation_id = profile.activation_id;
    record.conditional_profile_hash = rec.conditional_profile_hash;
    record.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
    record.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
    record.recovery_profile_id = rec.recovery_profile_id;
    record.recovery_profile_hash = rec.recovery_profile_hash;
    record.recovery_policy_id = rec.recovery_policy_id;
    record.recovery_nonce = uint256{55};
    record.source_set_hash = SourceSetHash(sources);
    record.source_classification_hash = SourceClassificationHash(sources);
    record.recovery_id = ComputeRecoveryId(record);
    const CScript witness = BuildRecoveryWitnessScript(EntryMetadataFromRecord(record), rec);
    mtx.vout.emplace_back(coin.nValue - 1000, RecoveryScriptPubKey(witness));
    record.recovery_outputs_hash = RecoveryOutputsHash(CTransaction{mtx}, {0});
    record.record_hash = ComputeRecordHash(record);
    for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::ENTRY,
                                                     EncodeEntryRecord(record), 400)) {
        mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
    }
    return CTransaction{mtx};
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_universal_classifier_tests, UniversalRegtestSetup)

BOOST_AUTO_TEST_CASE(factorless_spend_of_every_class_is_redirected_never_rejected)
{
    const std::vector<Synthetic> cases = AllClasses();
    std::set<PrevoutScriptType> seen;
    uint8_t tag = 1;
    for (const Synthetic& s : cases) {
        BOOST_TEST_CONTEXT(s.label)
        {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            uint256 txid_bytes;
            txid_bytes.begin()[0] = tag++;
            txid_bytes.begin()[31] = 0x99;
            const COutPoint prevout{Txid::FromUint256(txid_bytes), 0};
            const CTxOut coin{CAmount{50000}, s.spk};
            view.AddCoin(prevout, Coin{coin, /*nHeightIn=*/1, /*fCoinBaseIn=*/false}, false);

            // The synthetic classifies as intended.
            CTxIn probe;
            probe.prevout = prevout;
            probe.scriptSig = s.script_sig;
            BOOST_REQUIRE(ClassifyPrevout(coin, probe) == s.expected);
            seen.insert(s.expected);

            // (1) An ordinary factorless spend.
            CMutableTransaction ordinary;
            ordinary.vin.push_back(probe);
            ordinary.vout.emplace_back(CAmount{40000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x33));
            const std::string ordinary_result = RunPhaseA(CTransaction{ordinary}, view, Prof());

            // (2) The same input, formed as a protective redirection.
            const std::string redirect_result =
                RunPhaseA(BuildRedirection(prevout, coin, s.script_sig), view, Prof());

            if (s.expected == PrevoutScriptType::PROVABLY_UNSPENDABLE) {
                // Outside the universal scope (and unspendable in practice):
                // classified, not enforced.
                BOOST_CHECK_EQUAL(ordinary_result, "");
            } else if (coin.scriptPubKey.IsPayToAnchor()) {
                // A pay-to-anchor output holds no key. It is
                // spent with no factor, and it has no place in a transfer to
                // recovery.
                BOOST_CHECK_EQUAL(ordinary_result, "");
                BOOST_CHECK_EQUAL(redirect_result, errors::QSAVE_RECOVERY_ENTRY_ANCHOR_INPUT);
            } else {
                // In scope, whatever the class: never the freeze reason, never
                // skipped, and the redirection is accepted.
                BOOST_CHECK_EQUAL(ordinary_result, errors::QSAVE_RECOVERY_RECORD_MISSING);
                BOOST_CHECK_EQUAL(redirect_result, "");
            }

            // Before the mandatory height the ordinary spend is simply valid.
            BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{ordinary}, view, Prof(), /*mandatory=*/false), "");
        }
    }

    // Every enumerator the classifier can return was exercised. BARE_SCRIPT is
    // declared in the enum but ClassifyPrevout never returns it (a bare
    // non-standard script classifies UNKNOWN_NONSTANDARD, covered above); it
    // is in the universal scope by membership.
    for (PrevoutScriptType type : UniversalScopeScriptTypes()) {
        if (type == PrevoutScriptType::BARE_SCRIPT) continue;
        BOOST_CHECK_MESSAGE(seen.count(type) == 1,
                            "universal-scope class not exercised: " << static_cast<int>(type));
    }
    BOOST_CHECK(seen.count(PrevoutScriptType::PROVABLY_UNSPENDABLE) == 1);
    BOOST_CHECK_EQUAL(UniversalScopeScriptTypes().size(), 12U);
    const auto& scope = UniversalScopeScriptTypes();
    BOOST_CHECK(std::find(scope.begin(), scope.end(), PrevoutScriptType::BARE_MULTISIG) != scope.end());
    BOOST_CHECK(std::find(scope.begin(), scope.end(), PrevoutScriptType::BARE_SCRIPT) != scope.end());
    BOOST_CHECK(std::find(scope.begin(), scope.end(), PrevoutScriptType::PROVABLY_UNSPENDABLE) == scope.end());
}

BOOST_AUTO_TEST_CASE(registered_native_path_is_outside_enforcement)
{
    // The only inputs outside enforcement are provably unspendable ones and
    // spends whose EXECUTED path matches a native registry entry.
    const std::optional<QSAVEProductionProfile> with_native = ProfWithNative();
    const std::vector<unsigned char> native = qsave_test::NativeDoubleScriptPubKey();
    const CScript native_spk(native.begin(), native.end());

    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const COutPoint prevout{Txid::FromUint256(uint256{0x5A}), 0};
    view.AddCoin(prevout, Coin{CTxOut{CAmount{50000}, native_spk}, 1, false}, false);
    CMutableTransaction mtx;
    mtx.vin.emplace_back(prevout);
    mtx.vout.emplace_back(CAmount{40000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x33));

    // Spent through the native path: outside enforcement.
    mtx.vin[0].scriptWitness.stack = {qsave_test::NativeDoubleLeaf()};
    BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{mtx}, view, *with_native), "");

    // The same output spent another way: in scope.
    mtx.vin[0].scriptWitness.stack.clear();
    BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{mtx}, view, *with_native), errors::QSAVE_RECOVERY_RECORD_MISSING);

    // Under an EMPTY native registry (every node-loadable profile) even the
    // native path is in scope: nothing is native.
    mtx.vin[0].scriptWitness.stack = {qsave_test::NativeDoubleLeaf()};
    BOOST_CHECK(Prof().recovery->native_registry.empty());
    BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{mtx}, view, Prof()), errors::QSAVE_RECOVERY_RECORD_MISSING);
}

// A native input next to a factorless unmigrated
// input. The native input does not trigger recovery; the factorless one makes
// every spendable output recovery-only.
BOOST_AUTO_TEST_CASE(native_plus_factorless_is_recovery_only)
{
    const QSAVEProductionProfile profile = ProfWithNative();
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const std::vector<unsigned char> native = qsave_test::NativeDoubleScriptPubKey();

    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const COutPoint native_prevout{Txid::FromUint256(uint256{0x5A}), 0};
    const CTxOut native_coin{CAmount{50000}, CScript(native.begin(), native.end())};
    const COutPoint plain_prevout{Txid::FromUint256(uint256{0x5B}), 0};
    const CTxOut plain_coin{CAmount{70000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x44)};
    view.AddCoin(native_prevout, Coin{native_coin, 1, false}, false);
    view.AddCoin(plain_prevout, Coin{plain_coin, 1, false}, false);

    CMutableTransaction mtx;
    mtx.vin.emplace_back(native_prevout);
    mtx.vin[0].scriptWitness.stack = {qsave_test::NativeDoubleLeaf()};
    mtx.vin.emplace_back(plain_prevout);

    // The native input alone, spender-selected output: valid.
    {
        CMutableTransaction alone;
        alone.vin.push_back(mtx.vin[0]);
        alone.vout.emplace_back(CAmount{40000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x33));
        BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{alone}, view, profile), "");
    }

    // Both inputs, spender-selected output: invalid.
    {
        CMutableTransaction ordinary = mtx;
        ordinary.vout.emplace_back(CAmount{110000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x33));
        BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{ordinary}, view, profile),
                          errors::QSAVE_RECOVERY_RECORD_MISSING);
    }

    // Both inputs, everything to recovery: valid. The record binds both
    // sources and each input pays its own recovery output.
    const std::vector<SourceDescriptor> sources{
        BuildSourceDescriptor(rec, 0, mtx.vin[0], native_coin, false),
        BuildSourceDescriptor(rec, 1, mtx.vin[1], plain_coin, false)};
    RecoveryRecord record;
    record.network_id = profile.network_id;
    record.activation_id = profile.activation_id;
    record.conditional_profile_hash = rec.conditional_profile_hash;
    record.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
    record.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
    record.recovery_profile_id = rec.recovery_profile_id;
    record.recovery_profile_hash = rec.recovery_profile_hash;
    record.recovery_policy_id = rec.recovery_policy_id;
    record.recovery_nonce = uint256{56};
    record.source_set_hash = SourceSetHash(sources);
    record.source_classification_hash = SourceClassificationHash(sources);
    record.recovery_id = ComputeRecoveryId(record);
    const auto finish = [&](CMutableTransaction& m, const std::vector<uint32_t>& vouts) {
        RecoveryRecord r = record;
        r.recovery_outputs_hash = RecoveryOutputsHash(CTransaction{m}, vouts);
        r.record_hash = ComputeRecordHash(r);
        for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::ENTRY,
                                                         EncodeEntryRecord(r), 400)) {
            m.vout.emplace_back(0, CScript(s.begin(), s.end()));
        }
    };
    CMutableTransaction redirect = mtx;
    const CAmount in_values[2]{50000, 70000};
    for (size_t i = 0; i < 2; ++i) {
        const CScript witness = BuildRecoveryWitnessScript(
            EntryMetadataFromRecord(EntryRecordForSource(record, sources[i])), rec);
        redirect.vout.emplace_back(in_values[i] - 500, RecoveryScriptPubKey(witness));
    }
    CMutableTransaction leak = redirect;
    finish(redirect, {0, 1});
    // The two inputs spend different scripts, so they do not go
    // to recovery in one transfer. Each
    // goes in a transfer of its own; the forms below are refused for the
    // same reason before any other.
    BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{redirect}, view, profile), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);

    // One recovery output for both inputs under
    // the script of the whole source set: refused.
    {
        CMutableTransaction merged = mtx;
        const CScript witness = BuildRecoveryWitnessScript(EntryMetadataFromRecord(record), rec);
        merged.vout.emplace_back(CAmount{119000}, RecoveryScriptPubKey(witness));
        finish(merged, {0});
        BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{merged}, view, profile), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
    }

    // The same redirection with one spender-selected output added: invalid.
    {
        leak.vout[0].nValue -= 5000;
        leak.vout.emplace_back(CAmount{5000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x33));
        // The record's outputs hash is over the two recovery outputs.
        finish(leak, {0, 1});
        const std::string reason = RunPhaseA(CTransaction{leak}, view, profile);
        BOOST_CHECK_EQUAL(reason, errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
    }
}

BOOST_AUTO_TEST_CASE(enforcement_without_recovery_profile_fails_closed)
{
    // Consensus backstop of the startup guard: the mandatory window under a
    // profile with no recovery extension rejects every transaction with
    // qsave-recovery-profile-missing. It does not fall back to a narrower
    // rule set, and it does not emit the removed freeze reason.
    QSAVEProductionProfile stripped = Prof();
    stripped.recovery.reset();
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const COutPoint prevout{Txid::FromUint256(uint256{0x5C}), 0};
    const CTxOut coin{CAmount{50000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x11)};
    view.AddCoin(prevout, Coin{coin, 1, false}, false);
    CMutableTransaction mtx;
    mtx.vin.emplace_back(prevout);
    mtx.vout.emplace_back(CAmount{40000}, CScript() << OP_0 << std::vector<unsigned char>(20, 0x33));
    BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{mtx}, view, stripped), errors::QSAVE_RECOVERY_PROFILE_MISSING);
    // The optional window does not need the extension.
    BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{mtx}, view, stripped, /*mandatory=*/false), "");
}

BOOST_AUTO_TEST_CASE(startup_guard_requires_factor_or_recovery_for_every_class)
{
    std::string error;

    // Finite enforcement height with the recovery extension: accepted.
    BOOST_CHECK(CheckFactorOrRecoveryCoverage(Prof(), error));
    BOOST_CHECK(error.empty());

    // Finite enforcement height WITHOUT a recovery profile: refused.
    QSAVEProductionProfile stripped = Prof();
    stripped.recovery.reset();
    BOOST_CHECK(!CheckFactorOrRecoveryCoverage(stripped, error));
    BOOST_CHECK_EQUAL(error,
                      "QSAVE enforcement height is finite but the profile carries no recovery "
                      "profile: a spend without a factor would have no valid form; refusing to start");

    // The never-enforce sentinel needs no recovery profile.
    error.clear();
    stripped.qsave_mandatory_height = std::numeric_limits<int32_t>::max();
    BOOST_CHECK(CheckFactorOrRecoveryCoverage(stripped, error));
    BOOST_CHECK(error.empty());

    // Height 0 is finite (enforcement from genesis), not a sentinel.
    stripped.qsave_mandatory_height = 0;
    BOOST_CHECK(!CheckFactorOrRecoveryCoverage(stripped, error));

    // A recovery extension that does not admit every class is named per class:
    // the first universal-scope class with no factor path under this profile
    // (the registered route) is P2PK: no verifier takes a P2PK script, so a
    // profile whose recovery extension left P2PK out would leave a P2PK coin
    // with no valid spend, and the guard refuses to start on it.
    QSAVEProductionProfile narrowed = Prof();
    narrowed.recovery->scope_mode = static_cast<RecoveryScopeMode>(0);
    error.clear();
    BOOST_CHECK(!CheckFactorOrRecoveryCoverage(narrowed, error));
    BOOST_CHECK_EQUAL(error,
                      "QSAVE enforcement height is finite but script class P2PK has neither a "
                      "factor path nor a recovery path; refusing to start");

    // Which path each class has. It is answered from what the profile's
    // verifiers take, not from the Script Type Authorization Table. The
    // profile's one proof system is the registered lane, whose spend verifier
    // takes the four single-key source families of QD4 section 9: P2PKH,
    // P2SH-P2WPKH, P2WPKH and the Taproot key path. P2PK is not one of them:
    // no verifier takes a P2PK script and the table permits no auth mode for
    // a P2PK claim, so P2PK is with the classes
    // that have no factor path. So are the three script-hash classes, the two bare classes and the
    // two unknown classes. Each has a recovery path.
    // (Under a registry that admits multisignature signer records,
    // P2WSH and legacy P2SH have a path for a multisignature script only;
    // the test registry admits single-key records only.)
    BOOST_REQUIRE_EQUAL(Prof().proof_systems.size(), 1U);
    BOOST_CHECK_EQUAL(Prof().proof_systems[0].proof_system_id, registered::REGISTERED_LANE_PROOF_SYSTEM_ID);
    BOOST_CHECK(Prof().proof_systems[0].direct_auth_modes == std::vector<AuthMode>{AuthMode::HD_WALLET_ROOT});
    BOOST_CHECK(!Prof().registered_lane_takes_multisig);
    const std::vector<PrevoutScriptType> with_factor_path{
        PrevoutScriptType::P2PKH, PrevoutScriptType::P2WPKH,
        PrevoutScriptType::P2TR, PrevoutScriptType::P2SH_P2WPKH};
    const std::vector<PrevoutScriptType> expected{
        PrevoutScriptType::P2PK,
        PrevoutScriptType::P2SH_LEGACY_SCRIPT, PrevoutScriptType::P2WSH,
        PrevoutScriptType::BARE_MULTISIG, PrevoutScriptType::BARE_SCRIPT,
        PrevoutScriptType::UNKNOWN_STANDARD, PrevoutScriptType::UNKNOWN_NONSTANDARD,
        PrevoutScriptType::P2SH_P2WSH};
    BOOST_CHECK(ScriptTypesWithoutFactorPath(Prof()) == expected);
    BOOST_CHECK(ScriptTypesWithMultisigFactorOnly(Prof()).empty());
    BOOST_CHECK_EQUAL(with_factor_path.size() + expected.size(), UniversalScopeScriptTypes().size());
    for (PrevoutScriptType type : UniversalScopeScriptTypes()) {
        BOOST_TEST_CONTEXT("class " << static_cast<int>(type))
        {
            const bool factor = std::find(with_factor_path.begin(), with_factor_path.end(), type) != with_factor_path.end();
            const bool none = std::find(expected.begin(), expected.end(), type) != expected.end();
            BOOST_CHECK(factor != none); // every class is in exactly one list
            BOOST_CHECK_EQUAL(HasDeclaredFactorPath(Prof(), type), factor);
            BOOST_CHECK(DeclaredFactorPath(Prof(), type) == (factor ? FactorPathKind::SINGLE_KEY : FactorPathKind::NONE));
            // The table and the verifiers agree for every class.
            BOOST_CHECK_EQUAL(ValidateAuthModeForScriptType(type, AuthMode::HD_WALLET_ROOT), factor);
            BOOST_CHECK(HasRecoveryPath(Prof(), type));
        }
    }
    BOOST_CHECK(!HasDeclaredFactorPath(Prof(), PrevoutScriptType::P2PK));
    // No auth mode at all for P2PK, and the mandatory-factor-policy encoding
    // commits no (proof system, auth mode) pair for it: the class byte, a
    // zero count and the consequence byte.
    for (const AuthMode mode : {AuthMode::HD_WALLET_ROOT, AuthMode::ACCOUNT_ROOT, AuthMode::SCRIPT_POLICY_ROOT}) {
        BOOST_CHECK(!ValidateAuthModeForScriptType(PrevoutScriptType::P2PK, mode));
    }
    {
        const std::vector<unsigned char> policy = EncodeMandatoryFactorPolicy(Prof());
        BOOST_REQUIRE(policy.size() > 4);
        BOOST_CHECK_EQUAL(policy[0], UniversalScopeScriptTypes().size());
        BOOST_CHECK_EQUAL(policy[1], static_cast<uint8_t>(PrevoutScriptType::P2PK));
        BOOST_CHECK_EQUAL(policy[2], 0); // no pair
        BOOST_CHECK_EQUAL(policy[3], static_cast<uint8_t>(NoFactorConsequence::PROTECTIVE_RECOVERY));
        BOOST_CHECK_EQUAL(policy[4], static_cast<uint8_t>(PrevoutScriptType::P2PKH));
        BOOST_CHECK_EQUAL(policy[5], 1); // the registered lane, HD_WALLET_ROOT
    }

    // The same lane under a registry that admits multisignature signer
    // records: an m-of-n script of a P2WSH or legacy P2SH output has a
    // factor, and nothing else of those classes has. P2PK, bare multisig and
    // P2SH-P2WSH stay without one.
    {
        QSAVEProductionProfile multisig = Prof();
        multisig.registered_lane_takes_multisig = true;
        const std::vector<PrevoutScriptType> only{PrevoutScriptType::P2SH_LEGACY_SCRIPT, PrevoutScriptType::P2WSH};
        BOOST_CHECK(ScriptTypesWithMultisigFactorOnly(multisig) == only);
        const std::vector<PrevoutScriptType> still_none{
            PrevoutScriptType::P2PK, PrevoutScriptType::BARE_MULTISIG, PrevoutScriptType::BARE_SCRIPT,
            PrevoutScriptType::UNKNOWN_STANDARD, PrevoutScriptType::UNKNOWN_NONSTANDARD, PrevoutScriptType::P2SH_P2WSH};
        BOOST_CHECK(ScriptTypesWithoutFactorPath(multisig) == still_none);
        BOOST_CHECK(DeclaredFactorPath(multisig, PrevoutScriptType::P2WSH) == FactorPathKind::MULTISIG_ONLY);
        BOOST_CHECK(DeclaredFactorPath(multisig, PrevoutScriptType::P2WPKH) == FactorPathKind::SINGLE_KEY);
    }

    // A proof system of a verifier this tree does not have, declaring every
    // auth mode: nothing is claimed for it, whatever the table permits.
    {
        QSAVEProductionProfile other = Prof();
        other.proof_systems[0].proof_system_id = 77;
        other.proof_systems[0].direct_auth_modes = {AuthMode::HD_WALLET_ROOT, AuthMode::ACCOUNT_ROOT, AuthMode::SCRIPT_POLICY_ROOT};
        BOOST_CHECK(ScriptTypesWithoutFactorPath(other) == UniversalScopeScriptTypes());
    }

    // Outside the scope: neither path.
    BOOST_CHECK(!HasDeclaredFactorPath(Prof(), PrevoutScriptType::PROVABLY_UNSPENDABLE));
    BOOST_CHECK(!HasRecoveryPath(Prof(), PrevoutScriptType::PROVABLY_UNSPENDABLE));

    // A profile with no proof system at all (what the regtest base is before a
    // lane is applied): no class has a factor path, and every class still has
    // the recovery path, so the guard holds.
    QSAVEProductionProfile no_lane = Prof();
    no_lane.proof_systems.clear();
    BOOST_CHECK(ScriptTypesWithoutFactorPath(no_lane) == UniversalScopeScriptTypes());
    error.clear();
    BOOST_CHECK(CheckFactorOrRecoveryCoverage(no_lane, error));
}

BOOST_AUTO_TEST_CASE(startup_check_refuses_finite_height_without_recovery)
{
    // Through StartupCheckQSAVEProfile, on regtest. The loaded default profile
    // carries the recovery extension and the never-enforce height: accepted.
    // (Its route 2 is the seed-proof release verifier, which the node
    // registers at startup; its route 1 is the registered route's release
    // verifier for the registry in force, which the fixture registered.)
    BOOST_REQUIRE(recovery::RegisterSeedProofReleaseVerifier(Params()));
    std::optional<QSAVEProductionProfile> profile = LoadQSAVEProfile(Params());
    BOOST_REQUIRE(profile.has_value());
    BOOST_REQUIRE(profile->recovery.has_value());
    std::string error;
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(Params(), profile, error), error);

    // Strip the extension while the height is the sentinel: still accepted.
    profile->recovery.reset();
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(Params(), profile, error), error);

    // A finite enforcement height with the extension: accepted. Without it:
    // refused, with the coverage-guard error.
    // (The startup check requires the profile heights to equal the chain's,
    // so use regtest params pinned to the same enforcement height.)
    CChainParams::RegTestOptions opts;
    opts.qsave_mandatory_height = kMandatoryHeight;
    const std::unique_ptr<const CChainParams> pinned = CChainParams::RegTest(opts);
    std::optional<QSAVEProductionProfile> finite = Prof();
    error.clear();
    BOOST_CHECK_MESSAGE(StartupCheckQSAVEProfile(*pinned, finite, error), error);
    finite->recovery.reset();
    error.clear();
    BOOST_CHECK(!StartupCheckQSAVEProfile(*pinned, finite, error));
    BOOST_CHECK_EQUAL(error,
                      "QSAVE enforcement height is finite but the profile carries no recovery "
                      "profile: a spend without a factor would have no valid form; refusing to start");
}

BOOST_AUTO_TEST_SUITE_END()
