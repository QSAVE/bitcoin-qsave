// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: owner-release battery.
// The owner route is atomic at
// zero delay (Phase A + Phase B in one transaction, no group, no
// certificate); a destination whose route proof fails is rejected outright
// and specifically does NOT fall through to the governance branch; the
// branch never expires. Plus: delay-variant boundary, partial-source
// failure, re-redirection of a recovery input, and the Phase-B job
// discriminator.
//
// The subject is the release state machine, not a factor: the profile is the
// unit-test profile (test/util/qsave_recovery_doubles.h), whose routes 1 and 2
// are pinned to the route doubles. The route 2 double accepts a fixed,
// publicly computable artifact over the release message and proves nothing
// about an owner. Releases by a real factor are in the registered-route and
// seed-release suites.

#include <chainparams.h>
#include <coins.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/redirect.h>
#include <consensus/qsave/recovery/release.h>
#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/verifier_iface.h>
#include <consensus/qsave/verify.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>

#include <atomic>
#include <new>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <ios>
#include <utility>
#include <boost/test/unit_test.hpp>

#include <limits>

using namespace QSAVE;
using namespace QSAVE::recovery;

namespace {

//! The test registry is in force and the route doubles are registered.
struct QSAVEReleaseRegtestSetup : BasicTestingSetup {
    QSAVEReleaseRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
    qsave_test::RecoveryDoublesScope doubles;
};

constexpr int kMandatoryHeight = 100;
constexpr uint32_t kEntryHeight = 150;

const QSAVEProductionProfile& Prof()
{
    static const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, kMandatoryHeight);
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    return *profile;
}

CScript P2PKHScript(unsigned char tag = 0x11)
{
    return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, tag)
                     << OP_EQUALVERIFY << OP_CHECKSIG;
}

//! A recovery coin (as an entry would create it) plus everything a release
//! needs to spend it: the committed metadata, the original-source
//! descriptors, and the entry nonce.
struct RecoveryCoin {
    COutPoint outpoint;
    CTxOut txout;
    RecoveryScriptMetadata meta;
    CScript witness_script;
    std::vector<SourceDescriptor> sources;
    uint256 nonce;
};

RecoveryCoin MakeRecoveryCoin(CCoinsViewCache& view, const QSAVERecoveryProfile& rec,
                              int64_t value = 59000, uint32_t creation_height = kEntryHeight,
                              size_t n_sources = 2, uint8_t nonce = 55, bool add_to_view = true)
{
    RecoveryCoin coin;
    coin.nonce = uint256{nonce};
    for (size_t i = 0; i < n_sources; ++i) {
        SourceDescriptor sd;
        sd.input_index = static_cast<uint32_t>(i);
        sd.outpoint = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(0x40 + i)}), 0};
        sd.amount = 30000;
        const CScript spk = P2PKHScript(static_cast<unsigned char>(0x11 + i));
        sd.script_pub_key.assign(spk.begin(), spk.end());
        sd.base_type = PrevoutScriptType::P2PKH;
        sd.classification = RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED;
        sd.executed_path_kind = ExecutedPathKind::MARKER;
        coin.sources.push_back(std::move(sd));
    }

    RecoveryRecord probe;
    probe.network_id = Prof().network_id;
    probe.activation_id = Prof().activation_id;
    probe.recovery_profile_id = rec.recovery_profile_id;
    probe.recovery_policy_id = rec.recovery_policy_id;
    probe.conditional_profile_hash = rec.conditional_profile_hash;
    probe.source_set_hash = SourceSetHash(coin.sources);
    probe.source_classification_hash = SourceClassificationHash(coin.sources);
    probe.recovery_nonce = coin.nonce;

    coin.meta.network_id = probe.network_id;
    coin.meta.activation_id = probe.activation_id;
    coin.meta.recovery_profile_id = probe.recovery_profile_id;
    coin.meta.recovery_policy_id = probe.recovery_policy_id;
    coin.meta.recovery_id = ComputeRecoveryId(probe);
    coin.meta.source_set_hash = probe.source_set_hash;

    coin.witness_script = BuildRecoveryWitnessScript(coin.meta, rec);
    coin.txout = CTxOut{value, RecoveryScriptPubKey(coin.witness_script)};
    coin.outpoint = COutPoint{Txid::FromUint256(uint256{0x77}), 0};
    if (add_to_view) {
        view.AddCoin(coin.outpoint, Coin{coin.txout, static_cast<int>(creation_height), false}, false);
    }
    return coin;
}

struct ReleaseOptions {
    int64_t fee{500};
    bool bad_artifact{false};
    bool governance_selector{false};
    bool drop_one_source{false};
    //! Destination override for the destination-shape tests.
    std::optional<CScript> dest;
    std::vector<unsigned char> disclose;
    //! Transaction fields the proof is made over.
    uint32_t version{CTransaction::CURRENT_VERSION};
    uint32_t locktime{0};
    uint32_t sequence{CTxIn::SEQUENCE_FINAL};
    //! Carrier chunk size the builder uses; only 400 is canonical.
    size_t chunk{RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES};
    uint8_t route_number{2};
};

CTransaction BuildRelease(const RecoveryCoin& coin, const QSAVERecoveryProfile& rec,
                          const ReleaseOptions& opt = {})
{
    CMutableTransaction mtx;
    mtx.version = opt.version;
    mtx.nLockTime = opt.locktime;
    CTxIn in;
    in.prevout = coin.outpoint;
    in.nSequence = opt.sequence;
    const std::vector<unsigned char> script_bytes(coin.witness_script.begin(),
                                                  coin.witness_script.end());
    if (opt.governance_selector) {
        in.scriptWitness.stack = {{}, script_bytes};
    } else {
        in.scriptWitness.stack = {{0x01}, script_bytes};
    }
    mtx.vin.push_back(in);

    // Destination: a P2WPKH output.
    const CScript dest = opt.dest.has_value()
                             ? *opt.dest
                             : CScript() << OP_0 << std::vector<unsigned char>(20, 0x99);
    const int64_t dest_value = coin.txout.nValue - opt.fee;
    mtx.vout.emplace_back(dest_value, dest);

    ReleaseRecord release;
    release.route_number = opt.route_number; // 2 = release-proved
    ReleaseItem item;
    item.recovery_nonce = coin.nonce;
    item.sources = coin.sources;
    item.destination_witness_script = opt.disclose;
    if (opt.drop_one_source && item.sources.size() > 1) item.sources.pop_back();
    release.items.push_back(item);

    const uint256 tx_digest = ComputeReleaseTxDigest(CTransaction{mtx}, {coin.txout}, 1,
                                                     ReleaseRecordBinding(release));
    const uint256 msg = ComputeReleaseMessage(
        Prof().network_id, Prof().activation_id, coin.meta,
        coin.outpoint.hash.ToUint256(), coin.outpoint.n,
        std::vector<unsigned char>(dest.begin(), dest.end()), dest_value, tx_digest);
    const uint256 cx = uint256{0xC0};
    release.route_artifact = qsave_test::BuildRoute2DoubleArtifact(cx, msg);
    if (opt.bad_artifact) release.route_artifact[63] ^= 0x01;

    for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::RELEASE,
                                                     EncodeReleaseRecord(release), opt.chunk)) {
        mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
    }
    return CTransaction{mtx};
}

//! Phase A + (when a job is emitted) Phase B under `profile`; empty string on
//! full acceptance, else the reject reason.
std::string RunBothPhases(const CTransaction& tx, CCoinsViewCache& view, int height,
                          const QSAVEProductionProfile& profile)
{
    DeploymentState dep;
    dep.optional_active = true;
    dep.mandatory_active = true;
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = 0;
    if (!CheckQSAVEStructureAndCost(tx, view, height, dep, profile, state, job, cost)) {
        return state.GetRejectReason();
    }
    if (job.has_value()) {
        TxValidationState b_state;
        if (!VerifyQSAVEProofs(*job, tx, profile, GetGlobalQSAVEVerifierRegistry(), b_state)) {
            return b_state.GetRejectReason();
        }
    }
    return "";
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_release_tests, QSAVEReleaseRegtestSetup)

BOOST_AUTO_TEST_CASE(zero_delay_atomic_owner_release)
{
    // An artifact the route's verifier accepts (the route 2
    // double) + conforming destination spends atomically at ZERO delay — Phase A and Phase B accept in the
    // creation block's successor, no group, no certificate.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const RecoveryCoin coin = MakeRecoveryCoin(view, *Prof().recovery);
    const CTransaction tx = BuildRelease(coin, *Prof().recovery);
    BOOST_CHECK_EQUAL(RunBothPhases(tx, view, kEntryHeight, Prof()), "");
}

BOOST_AUTO_TEST_CASE(owner_branch_never_expires)
{
    // The same release accepted 10,000 blocks after entry: the owner path is
    // perpetual, not a window.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const RecoveryCoin coin = MakeRecoveryCoin(view, *Prof().recovery);
    const CTransaction tx = BuildRelease(coin, *Prof().recovery);
    BOOST_CHECK_EQUAL(RunBothPhases(tx, view, kEntryHeight + 10000, Prof()), "");
}

BOOST_AUTO_TEST_CASE(bad_destination_rejects_without_governance_fallthrough)
{
    // Negative: a failing route proof rejects the transaction
    // outright (qsave-release-proof-invalid) — and the SAME unspent output
    // then releases successfully, proving the failure consumed nothing and
    // nothing fell through to the governance branch.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const RecoveryCoin coin = MakeRecoveryCoin(view, *Prof().recovery);

    ReleaseOptions bad;
    bad.bad_artifact = true;
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, *Prof().recovery, bad), view,
                                    kEntryHeight, Prof()),
                      errors::QSAVE_RELEASE_PROOF_INVALID);

    // Governance-selector attempt: a STRUCTURED reject,
    // never an alternate acceptance path for a failed owner attempt.
    ReleaseOptions gov;
    gov.governance_selector = true;
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, *Prof().recovery, gov), view,
                                    kEntryHeight, Prof()),
                      errors::QSAVE_CLAIM_CERTIFICATE_INVALID);

    // The output is still live; the correct owner release succeeds.
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, *Prof().recovery), view,
                                    kEntryHeight, Prof()),
                      "");
}

BOOST_AUTO_TEST_CASE(delay_variant_boundary)
{
    // The delay-3 unit-test profile variant: creation+2 rejects on the
    // timelock, creation+3 accepts. The zero-delay pin of the node profile is
    // untouched (cases above run at the creation height itself).
    QSAVEProductionProfile delayed = Prof();
    qsave_test::ProfileOptions delay_options;
    delay_options.delay_variant = true;
    const std::optional<QSAVERecoveryProfile> variant = qsave_test::BuildRecoveryExtension(Prof(), delay_options);
    BOOST_REQUIRE(variant.has_value());
    BOOST_REQUIRE_EQUAL(variant->rapid_recovery_delay_blocks, 3U);
    delayed.recovery = *variant;

    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const RecoveryCoin coin = MakeRecoveryCoin(view, *delayed.recovery);
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, *delayed.recovery), view,
                                    kEntryHeight + 2, delayed),
                      errors::QSAVE_RELEASE_TIMELOCK);
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, *delayed.recovery), view,
                                    kEntryHeight + 3, delayed),
                      "");
}

BOOST_AUTO_TEST_CASE(partial_sources_fail_whole_rapid_path)
{
    // A release proving only some committed sources fails the combined
    // recovery identifier (recovery BIP partial-source rule).
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const RecoveryCoin coin = MakeRecoveryCoin(view, *Prof().recovery);
    ReleaseOptions partial;
    partial.drop_one_source = true;
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, *Prof().recovery, partial), view,
                                    kEntryHeight, Prof()),
                      errors::QSAVE_RELEASE_SOURCE_UNCOVERED);
}

BOOST_AUTO_TEST_CASE(ordinary_output_on_release_rejected)
{
    // vout[0] is the single verified change output; a second spendable
    // output is forbidden.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const RecoveryCoin coin = MakeRecoveryCoin(view, *Prof().recovery);
    CTransaction base = BuildRelease(coin, *Prof().recovery);
    CMutableTransaction mtx{base};
    mtx.vout[0].nValue -= 4000;
    mtx.vout.insert(mtx.vout.begin() + 1, CTxOut{4000, P2PKHScript()});
    BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{mtx}, view, kEntryHeight, Prof()),
                      errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
}

//! An ENTRY-record transaction that spends `coin` through the owner selector
//! and re-wraps it into a fresh recovery output (the pre-fix "re-redirection").
CMutableTransaction BuildRewrap(const RecoveryCoin& coin, const QSAVERecoveryProfile& rec)
{
    CMutableTransaction mtx;
    CTxIn in;
    in.prevout = coin.outpoint;
    in.scriptWitness.stack = {{0x01},
                              std::vector<unsigned char>(coin.witness_script.begin(),
                                                         coin.witness_script.end())};
    mtx.vin.push_back(in);

    // Fresh entry over the recovery coin itself as the (sole) source.
    SourceDescriptor sd;
    sd.input_index = 0;
    sd.outpoint = coin.outpoint;
    sd.amount = coin.txout.nValue;
    sd.script_pub_key.assign(coin.txout.scriptPubKey.begin(), coin.txout.scriptPubKey.end());
    sd.base_type = PrevoutScriptType::P2WSH;
    sd.classification = RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED;
    sd.executed_path_kind = ExecutedPathKind::EXTRACTED;
    sd.executed_path.assign(coin.witness_script.begin(), coin.witness_script.end());

    RecoveryRecord record;
    record.network_id = Prof().network_id;
    record.activation_id = Prof().activation_id;
    record.conditional_profile_hash = rec.conditional_profile_hash;
    record.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
    record.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
    record.recovery_profile_id = rec.recovery_profile_id;
    record.recovery_profile_hash = rec.recovery_profile_hash;
    record.recovery_policy_id = rec.recovery_policy_id;
    record.recovery_nonce = uint256{56}; // fresh nonce, fresh identifier
    record.source_set_hash = SourceSetHash({sd});
    record.source_classification_hash = SourceClassificationHash({sd});
    record.recovery_id = ComputeRecoveryId(record);

    const CScript new_witness = BuildRecoveryWitnessScript(EntryMetadataFromRecord(record), rec);
    mtx.vout.emplace_back(coin.txout.nValue - 800, RecoveryScriptPubKey(new_witness));
    record.recovery_outputs_hash = RecoveryOutputsHash(CTransaction{mtx}, {0});
    record.record_hash = ComputeRecordHash(record);
    for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::ENTRY,
                                                     EncodeEntryRecord(record), 400)) {
        mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
    }
    return mtx;
}

BOOST_AUTO_TEST_CASE(entry_record_on_recovery_input_rejected)
{
    // Theft-or-loss: `[0x01, script]` plus an ENTRY
    // record. The transaction is otherwise a perfectly formed entry over the
    // recovery coin. The
    // owner limb of the script is a bare OP_1, so anyone can produce this
    // witness; accepting it would let anyone re-wrap any recovery output.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const QSAVERecoveryProfile& rec = *Prof().recovery;
    const RecoveryCoin coin = MakeRecoveryCoin(view, rec);
    const CMutableTransaction rewrap = BuildRewrap(coin, rec);
    BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{rewrap}, view, kEntryHeight, Prof()),
                      errors::QSAVE_RECOVERY_REWRAP_FORBIDDEN);

    // An ENTRY record riding on an otherwise VALID release is rejected for the
    // same reason (the entry record is the offence, not the missing release).
    CMutableTransaction both{BuildRelease(coin, rec)};
    for (size_t i = 1; i < rewrap.vout.size(); ++i) both.vout.push_back(rewrap.vout[i]);
    BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{both}, view, kEntryHeight, Prof()),
                      errors::QSAVE_RECOVERY_REWRAP_FORBIDDEN);

    // No record at all on a recovery input: reject, never a fall-through.
    CMutableTransaction bare{rewrap};
    bare.vout.resize(1);
    BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{bare}, view, kEntryHeight, Prof()),
                      errors::QSAVE_RELEASE_RECORD_MISSING);

    // The coin is untouched and the honest release still works.
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, rec), view, kEntryHeight, Prof()), "");
}

BOOST_AUTO_TEST_CASE(owner_destination_shape_rule)
{
    // Owner branch. Every case differs from the
    // accepted release only in the destination (and its disclosure).
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const QSAVERecoveryProfile& rec = *Prof().recovery;
    const RecoveryCoin coin = MakeRecoveryCoin(view, rec);
    const auto run = [&](const CScript& dest, const std::vector<unsigned char>& disclose = {}) {
        ReleaseOptions opt;
        opt.dest = dest;
        opt.disclose = disclose;
        return RunBothPhases(BuildRelease(coin, rec, opt), view, kEntryHeight, Prof());
    };
    const auto bytes = [](const CScript& s) { return std::vector<unsigned char>(s.begin(), s.end()); };
    const std::string invalid = errors::QSAVE_RELEASE_DESTINATION_INVALID;

    // Unspendable.
    BOOST_CHECK_EQUAL(run(CScript() << OP_RETURN << std::vector<unsigned char>(20, 0x01)), invalid);
    BOOST_CHECK_EQUAL(run(CScript() << OP_RETURN), invalid);
    BOOST_CHECK_EQUAL(run(CScript()), invalid);

    // A recovery output: the same instance, and a fresh instance.
    BOOST_CHECK_EQUAL(run(coin.txout.scriptPubKey, bytes(coin.witness_script)), invalid);
    CCoinsViewCache scratch{&CoinsViewEmpty::Get()};
    const RecoveryCoin fresh = MakeRecoveryCoin(scratch, rec, 59000, kEntryHeight, 2, /*nonce=*/77, /*add_to_view=*/false);
    BOOST_CHECK(fresh.txout.scriptPubKey != coin.txout.scriptPubKey);
    BOOST_CHECK_EQUAL(run(fresh.txout.scriptPubKey, bytes(fresh.witness_script)), invalid);
    // ...and hiding the template by not disclosing it does not help.
    BOOST_CHECK_EQUAL(run(fresh.txout.scriptPubKey), invalid);
    // ...nor does disclosing some other script.
    const CScript benign = CScript() << OP_2 << std::vector<unsigned char>(33, 0x02)
                                     << std::vector<unsigned char>(33, 0x03) << OP_2 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(run(fresh.txout.scriptPubKey, bytes(benign)), invalid);

    // A P2WSH that is not a template is accepted once disclosed.
    BOOST_CHECK_EQUAL(run(RecoveryScriptPubKey(benign), bytes(benign)), "");
    BOOST_CHECK_EQUAL(run(RecoveryScriptPubKey(benign)), invalid);

    // A disclosure on a non-P2WSH destination is non-canonical.
    BOOST_CHECK_EQUAL(run(CScript() << OP_0 << std::vector<unsigned char>(20, 0x99), bytes(benign)), invalid);

    // Classes with neither a native path nor a factor path.
    BOOST_CHECK_EQUAL(run(CScript() << std::vector<unsigned char>(33, 0x02) << OP_CHECKSIG), invalid); // P2PK
    BOOST_CHECK_EQUAL(run(benign), invalid);                                                          // bare multisig
    BOOST_CHECK_EQUAL(run(CScript() << OP_TRUE), invalid);                                            // anyone-can-spend
    BOOST_CHECK_EQUAL(run(CScript() << OP_3 << std::vector<unsigned char>(32, 0x05)), invalid);       // unknown witness v3

    // Accepted classes.
    BOOST_CHECK_EQUAL(run(P2PKHScript(0x66)), "");
    BOOST_CHECK_EQUAL(run(CScript() << OP_HASH160 << std::vector<unsigned char>(20, 0x67) << OP_EQUAL), "");
    BOOST_CHECK_EQUAL(run(CScript() << OP_0 << std::vector<unsigned char>(20, 0x68)), "");
    BOOST_CHECK_EQUAL(run(CScript() << OP_1 << std::vector<unsigned char>(32, 0x69)), "");
    // With an empty native registry (every node-loadable profile) the native
    // double's output is just an unknown witness-v2 program: refused. Under
    // the variant whose registry lists it, CheckReleaseDestinationShape
    // accepts it by the entry's OUTPUT rule.
    BOOST_CHECK(rec.native_registry.empty());
    const std::vector<unsigned char> native = qsave_test::NativeDoubleScriptPubKey();
    const CScript native_spk(native.begin(), native.end());
    BOOST_CHECK_EQUAL(run(native_spk), invalid);
    qsave_test::ProfileOptions native_options;
    native_options.with_native = true;
    const std::optional<QSAVEProductionProfile> with_native =
        qsave_test::BuildRecoveryProfile(1, kMandatoryHeight, native_options);
    BOOST_REQUIRE(with_native.has_value() && with_native->recovery.has_value());
    BOOST_CHECK(CheckReleaseDestinationShape(*with_native->recovery, native_spk, {}) == DestinationShape::OK);
    BOOST_CHECK(CheckReleaseDestinationShape(*with_native->recovery, native_spk, {0x51}) ==
                DestinationShape::DISCLOSURE_UNEXPECTED);
    BOOST_CHECK(CheckReleaseDestinationShape(rec, native_spk, {}) != DestinationShape::OK);
}

BOOST_AUTO_TEST_CASE(removed_entry_attested_slot_rejected)
{
    // The entry-attested slot and route are gone. A
    // version-1 ENTRY body (514 bytes, with the slot) is rejected whether the
    // slot is zero or not, and route ordinal 3 no longer exists.
    const QSAVERecoveryProfile& rec = *Prof().recovery;
    RecoveryRecord record;
    record.network_id = Prof().network_id;
    record.activation_id = Prof().activation_id;
    const std::vector<unsigned char> v2 = EncodeEntryRecord(record);
    BOOST_CHECK_EQUAL(v2.size(), 482U);
    BOOST_CHECK(DecodeEntryRecord(v2).has_value());

    for (const unsigned char slot_byte : {0x00, 0xAB}) {
        // v1 layout: version(1) || 14 fields || slot || record_hash.
        std::vector<unsigned char> v1(v2.begin(), v2.end() - 32);
        v1[0] = 0x01;
        v1.insert(v1.end(), 32, slot_byte);
        v1.insert(v1.end(), 32, 0x00); // any trailing hash; length/version already fail
        BOOST_CHECK_EQUAL(v1.size(), 514U);
        BOOST_CHECK(!DecodeEntryRecord(v1).has_value());

        // Through the whole pipeline: a P2PKH coin spent with that record.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const COutPoint op{Txid::FromUint256(uint256{0x31}), 0};
        view.AddCoin(op, Coin{CTxOut{50000, P2PKHScript()}, 120, false}, false);
        CMutableTransaction mtx;
        mtx.vin.emplace_back(op);
        mtx.vout.emplace_back(49000, P2PKHScript(0x22));
        for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::ENTRY, v1, 400)) {
            mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
        }
        BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{mtx}, view, kEntryHeight, Prof()),
                          errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }
    // A v2-length body that still claims version 1.
    std::vector<unsigned char> relabelled = v2;
    relabelled[0] = 0x01;
    BOOST_CHECK(!DecodeEntryRecord(relabelled).has_value());

    // Two routes only.
    BOOST_CHECK_EQUAL(rec.routes.size(), 2U);
    ReleaseRecord release;
    ReleaseItem item;
    SourceDescriptor sd;
    sd.script_pub_key = {0x51};
    item.sources = {sd};
    release.items = {item};
    release.route_number = 2;
    BOOST_CHECK(DecodeReleaseRecord(EncodeReleaseRecord(release)).has_value());
    release.route_number = 3;
    BOOST_CHECK(!DecodeReleaseRecord(EncodeReleaseRecord(release)).has_value());
}

BOOST_AUTO_TEST_CASE(phase_b_discriminator_fails_closed)
{
    // A job with neither a normal component nor recovery items must fail
    // closed in Phase B (a default bundle is never a real job).
    PendingVerify empty_job;
    TxValidationState state;
    CMutableTransaction dummy;
    BOOST_CHECK(!VerifyQSAVEProofs(empty_job, CTransaction{dummy}, Prof(),
                                   GetGlobalQSAVEVerifierRegistry(), state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), errors::QSAVE_PROOF_INVALID);
}

// ---------------------------------------------------------------------
// The exact-transaction digest, owner path.
// ---------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(owner_proof_binds_the_exact_transaction)
{
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const QSAVERecoveryProfile& rec = *Prof().recovery;
    const RecoveryCoin coin = MakeRecoveryCoin(view, rec);
    const CTransaction good = BuildRelease(coin, rec);
    BOOST_REQUIRE_EQUAL(RunBothPhases(good, view, kEntryHeight, Prof()), "");

    // Each field changed AFTER the proof was made: the proof no longer covers
    // the transaction.
    {
        CMutableTransaction m{good};
        m.nLockTime = 7;
        BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{m}, view, kEntryHeight, Prof()),
                          errors::QSAVE_RELEASE_PROOF_INVALID);
    }
    {
        CMutableTransaction m{good};
        m.vin[0].nSequence = CTxIn::SEQUENCE_FINAL - 1;
        BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{m}, view, kEntryHeight, Prof()),
                          errors::QSAVE_RELEASE_PROOF_INVALID);
    }
    {
        CMutableTransaction m{good};
        m.version = good.version + 1;
        BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{m}, view, kEntryHeight, Prof()),
                          errors::QSAVE_RELEASE_PROOF_INVALID);
    }
    {
        // The destination amount (a control: the proof binds it as well).
        CMutableTransaction m{good};
        m.vout[0].nValue -= 1;
        BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{m}, view, kEntryHeight, Prof()),
                          errors::QSAVE_RELEASE_PROOF_INVALID);
    }

    // The same fields set BEFORE the proof was made are accepted: the rule is
    // that the proof covers them, not that they must hold default values.
    ReleaseOptions other;
    other.locktime = 7;
    other.sequence = CTxIn::SEQUENCE_FINAL - 1;
    other.version = 1;
    BOOST_CHECK_EQUAL(RunBothPhases(BuildRelease(coin, rec, other), view, kEntryHeight, Prof()), "");

    // The spent output is part of the digest: the same transaction against a
    // recovery output of a different value is a different digest.
    CCoinsViewCache view2{&CoinsViewEmpty::Get()};
    view2.AddCoin(coin.outpoint, Coin{CTxOut{coin.txout.nValue + 1, coin.txout.scriptPubKey},
                                      static_cast<int>(kEntryHeight), false}, false);
    BOOST_CHECK_EQUAL(RunBothPhases(good, view2, kEntryHeight, Prof()),
                      errors::QSAVE_RELEASE_PROOF_INVALID);

    // The record's route number is part of the digest. Route 1 has its own
    // verifier, so a route-2 artifact under route 1 fails either way; the
    // digest check is direct below.
    ReleaseRecord a;
    a.route_number = 2;
    ReleaseItem item;
    item.recovery_nonce = coin.nonce;
    item.sources = coin.sources;
    a.items.push_back(item);
    ReleaseRecord b = a;
    b.route_number = 1;
    BOOST_CHECK(ReleaseRecordBinding(a) != ReleaseRecordBinding(b));
    // ...and the artifact is not.
    b = a;
    b.route_artifact = {1, 2, 3};
    BOOST_CHECK(ReleaseRecordBinding(a) == ReleaseRecordBinding(b));
}

BOOST_AUTO_TEST_CASE(release_carriers_have_one_valid_chunk_split)
{
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const QSAVERecoveryProfile& rec = *Prof().recovery;
    // Eight sources, so that the record needs more than one canonical chunk.
    const RecoveryCoin coin = MakeRecoveryCoin(view, rec, 59000, kEntryHeight, /*n_sources=*/8);
    const CTransaction canonical = BuildRelease(coin, rec);
    BOOST_REQUIRE_EQUAL(RunBothPhases(canonical, view, kEntryHeight, Prof()), "");
    BOOST_REQUIRE(canonical.vout.size() >= 3); // destination + at least two carriers

    // The same record and the same proof, split at another chunk size. The
    // old extractor reassembled this to the identical record.
    for (const size_t chunk : {size_t{200}, size_t{399}, size_t{401}}) {
        ReleaseOptions opt;
        opt.chunk = chunk;
        const CTransaction tx = BuildRelease(coin, rec, opt);
        BOOST_REQUIRE(tx.GetHash() != canonical.GetHash());
        BOOST_CHECK_EQUAL(RunBothPhases(tx, view, kEntryHeight, Prof()),
                          errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }

    // The same chunk split with a non-minimal push opcode on one carrier.
    const CTransaction good = BuildRelease(coin, rec);
    BOOST_REQUIRE_EQUAL(RunBothPhases(good, view, kEntryHeight, Prof()), "");
    BOOST_REQUIRE(good.vout.size() >= 2);
    {
        CMutableTransaction m{good};
        const CScript& spk = good.vout.back().scriptPubKey;
        CScript::const_iterator it = spk.begin();
        opcodetype op;
        std::vector<unsigned char> data;
        BOOST_REQUIRE(spk.GetOp(it, op, data) && op == OP_RETURN);
        BOOST_REQUIRE(spk.GetOp(it, op, data));
        BOOST_REQUIRE(op != OP_PUSHDATA4);
        std::vector<unsigned char> raw{OP_RETURN, OP_PUSHDATA4};
        const uint32_t len = static_cast<uint32_t>(data.size());
        for (int i = 0; i < 4; ++i) raw.push_back((len >> (8 * i)) & 0xff);
        raw.insert(raw.end(), data.begin(), data.end());
        m.vout.back().scriptPubKey = CScript(raw.begin(), raw.end());
        BOOST_CHECK_EQUAL(RunBothPhases(CTransaction{m}, view, kEntryHeight, Prof()),
                          errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }
}

// ---------------------------------------------------------------------
// The proof interface and registry dispatch.
// ---------------------------------------------------------------------

namespace {

//! Recording verifier: records what it was given and answers as told. It is
//! registered under ids of its own and reached only through a profile that
//! pins one of them (profile_verifier_id_selects_the_verifier_called).
class RecordingRecoveryVerifier final : public IRecoveryProofVerifier
{
public:
    explicit RecordingRecoveryVerifier(bool answer) : m_answer{answer} {}
    bool CheckStructure(const RecoveryProofInputs&) const override
    {
        ++structure_calls;
        return true;
    }
    bool Verify(const RecoveryProofInputs& inputs) const override
    {
        ++verify_calls;
        last = inputs;
        last_proof.assign(inputs.proof.begin(), inputs.proof.end());
        return m_answer;
    }
    mutable int structure_calls{0};
    mutable int verify_calls{0};
    mutable RecoveryProofInputs last;
    mutable std::vector<unsigned char> last_proof;

private:
    const bool m_answer;
};

//! The unit-test profile with route 2's verifier id replaced and every hash
//! re-derived. The recovery profile id and policy id do not change, so a
//! recovery output made under the standard profile is spendable under it.
QSAVEProductionProfile ProfileWithRoute2Verifier(const uint256& verifier_id)
{
    QSAVEProductionProfile p = Prof();
    p.recovery->routes[1].verifier_id = verifier_id;
    FinalizeRecoveryProfileHashes(*p.recovery, p);
    return p;
}

} // namespace

BOOST_AUTO_TEST_CASE(profile_verifier_id_selects_the_verifier_called)
{
    static const RecordingRecoveryVerifier accepts{true};
    static const RecordingRecoveryVerifier rejects{false};
    const uint256 accept_id{0xA1};
    const uint256 reject_id{0xA2};
    RegisterRecoveryProofVerifier(accept_id, &accepts);
    RegisterRecoveryProofVerifier(reject_id, &rejects);

    // A release whose artifact the standard verifier REJECTS.
    const QSAVEProductionProfile p_accept = ProfileWithRoute2Verifier(accept_id);
    const QSAVEProductionProfile p_reject = ProfileWithRoute2Verifier(reject_id);
    BOOST_REQUIRE(p_accept.recovery->conditional_profile_hash != Prof().recovery->conditional_profile_hash);

    const auto run = [](const QSAVEProductionProfile& p, bool bad_artifact) {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        // The recovery id commits to the profile hash, so the coin is made
        // under the profile it is spent under.
        RecoveryCoin coin;
        {
            // MakeRecoveryCoin reads Prof() for the ids, which are the same in
            // every variant; only conditional_profile_hash differs and that
            // comes from `rec`.
            coin = MakeRecoveryCoin(view, *p.recovery);
        }
        ReleaseOptions opt;
        opt.bad_artifact = bad_artifact;
        return RunBothPhases(BuildRelease(coin, *p.recovery, opt), view, kEntryHeight, p);
    };

    // Standard profile: the route 2 double is called and rejects the
    // corrupted artifact; the recording verifiers are not called.
    BOOST_CHECK_EQUAL(run(Prof(), true), errors::QSAVE_RELEASE_PROOF_INVALID);
    BOOST_CHECK_EQUAL(accepts.verify_calls, 0);
    BOOST_CHECK_EQUAL(rejects.verify_calls, 0);

    // Only the profile's verifier id changed: now the accepting recording
    // verifier is called, and the same corrupted artifact passes.
    BOOST_CHECK_EQUAL(run(p_accept, true), "");
    BOOST_CHECK_EQUAL(accepts.structure_calls, 1);
    BOOST_CHECK_EQUAL(accepts.verify_calls, 1);
    BOOST_CHECK_EQUAL(rejects.verify_calls, 0);

    // And with the rejecting recording verifier's id, a release the standard
    // verifier accepts is rejected.
    BOOST_CHECK_EQUAL(run(Prof(), false), "");
    BOOST_CHECK_EQUAL(run(p_reject, false), errors::QSAVE_RELEASE_PROOF_INVALID);
    BOOST_CHECK_EQUAL(rejects.verify_calls, 1);
    BOOST_CHECK_EQUAL(accepts.verify_calls, 1);

    // A verifier id nothing is registered under: fail closed.
    const QSAVEProductionProfile p_unknown = ProfileWithRoute2Verifier(uint256{0xA3});
    BOOST_CHECK_EQUAL(run(p_unknown, false), errors::QSAVE_RELEASE_ROUTE_UNKNOWN);
}

namespace {
//! A verifier that throws, as told.
class ThrowingRecoveryVerifier final : public IRecoveryProofVerifier
{
public:
    enum class Fault { BAD_ALLOC, LENGTH_ERROR, OUT_OF_RANGE, IOS_FAILURE, RUNTIME_ERROR, SYSTEM_ERROR, NOT_AN_EXCEPTION };
    explicit ThrowingRecoveryVerifier(Fault fault) : m_fault{fault} {}
    bool CheckStructure(const RecoveryProofInputs&) const override { return true; }
    bool Verify(const RecoveryProofInputs&) const override
    {
        ++calls;
        switch (m_fault) {
        case Fault::BAD_ALLOC: throw std::bad_alloc{};
        case Fault::LENGTH_ERROR: throw std::length_error{"vector"};
        case Fault::OUT_OF_RANGE: throw std::out_of_range{"at"};
        case Fault::IOS_FAILURE: throw std::ios_base::failure{"end of data"};
        case Fault::RUNTIME_ERROR: throw std::runtime_error{"runtime"};
        case Fault::SYSTEM_ERROR: throw std::system_error{std::make_error_code(std::errc::resource_unavailable_try_again)};
        case Fault::NOT_AN_EXCEPTION: throw 7;
        }
        return true;
    }
    mutable std::atomic<int> calls{0};

private:
    const Fault m_fault;
};
} // namespace

// An exception
// inside proof verification does not leave VerifyQSAVEProofs. The block
// verifier threads call it with no handler of their own above it, so an
// exception that escaped ended the process. An exception that says the input
// is bad is an invalid proof; any other is a refusal with no verdict, flagged
// so that a block is never marked invalid for it.
BOOST_AUTO_TEST_CASE(phase_b_exception_is_a_refusal_and_never_escapes)
{
    using Fault = ThrowingRecoveryVerifier::Fault;
    struct Row {
        Fault fault;
        unsigned char id;
        bool resources;
    };
    const Row rows[]{
        {Fault::BAD_ALLOC, 0xB1, true},
        {Fault::LENGTH_ERROR, 0xB2, false},
        {Fault::OUT_OF_RANGE, 0xB3, false},
        {Fault::IOS_FAILURE, 0xB4, false},
        {Fault::RUNTIME_ERROR, 0xB5, true},
        {Fault::SYSTEM_ERROR, 0xB6, true},
        {Fault::NOT_AN_EXCEPTION, 0xB7, true},
    };
    static_assert(noexcept(VerifyQSAVEProofs(std::declval<const PendingVerify&>(), std::declval<const CTransaction&>(),
                                             std::declval<const QSAVEProductionProfile&>(),
                                             std::declval<const IQSAVEVerifierRegistry&>(),
                                             std::declval<TxValidationState&>(), nullptr)));
    for (const Row& row : rows) {
        // Registered verifiers are kept by pointer for the life of the process.
        const ThrowingRecoveryVerifier* const thrower = new ThrowingRecoveryVerifier{row.fault};
        const uint256 id{row.id};
        RegisterRecoveryProofVerifier(id, thrower);
        const QSAVEProductionProfile profile = ProfileWithRoute2Verifier(id);
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        const RecoveryCoin coin = MakeRecoveryCoin(view, *profile.recovery);
        const CTransaction tx = BuildRelease(coin, *profile.recovery, ReleaseOptions{});

        DeploymentState dep;
        dep.optional_active = true;
        dep.mandatory_active = true;
        TxValidationState a_state;
        std::optional<PendingVerify> job;
        int64_t cost = 0;
        BOOST_REQUIRE(CheckQSAVEStructureAndCost(tx, view, kEntryHeight, dep, profile, a_state, job, cost));
        BOOST_REQUIRE(job.has_value());

        // On the calling thread.
        TxValidationState state;
        bool resources = !row.resources;
        BOOST_CHECK(!VerifyQSAVEProofs(*job, tx, profile, GetGlobalQSAVEVerifierRegistry(), state, &resources));
        BOOST_CHECK_EQUAL(thrower->calls.load(), 1);
        BOOST_CHECK_EQUAL(resources, row.resources);
        BOOST_CHECK(state.IsInvalid());
        BOOST_CHECK_EQUAL(state.GetRejectReason(), row.resources ? errors::QSAVE_PROOF_VERIFIER_RESOURCES : errors::QSAVE_PROOF_VERIFIER_EXCEPTION);
        BOOST_CHECK(state.GetResult() == (row.resources ? TxValidationResult::TX_MEMPOOL_POLICY : TxValidationResult::TX_CONSENSUS));
        // Without the flag argument the answer is the same refusal.
        TxValidationState plain;
        BOOST_CHECK(!VerifyQSAVEProofs(*job, tx, profile, GetGlobalQSAVEVerifierRegistry(), plain));
        BOOST_CHECK_EQUAL(plain.GetRejectReason(), state.GetRejectReason());

        // On eight threads with no handler of their own, as the block
        // verifier's workers are: the process is still here afterwards.
        std::vector<char> refused(8, 0), flagged(8, 0);
        {
            std::vector<std::thread> pool;
            for (size_t t = 0; t < refused.size(); ++t) {
                pool.emplace_back([&, t] {
                    TxValidationState s;
                    bool r = false;
                    refused[t] = !VerifyQSAVEProofs(*job, tx, profile, GetGlobalQSAVEVerifierRegistry(), s, &r);
                    flagged[t] = r;
                });
            }
            for (std::thread& t : pool) t.join();
        }
        for (size_t t = 0; t < refused.size(); ++t) {
            BOOST_CHECK(refused[t]);
            BOOST_CHECK_EQUAL(static_cast<bool>(flagged[t]), row.resources);
        }
        BOOST_CHECK_EQUAL(thrower->calls.load(), 10);
    }
}

BOOST_AUTO_TEST_CASE(proof_interface_carries_the_frozen_fields)
{
    static const RecordingRecoveryVerifier probe{true};
    const uint256 probe_id{0xB1};
    RegisterRecoveryProofVerifier(probe_id, &probe);
    const QSAVEProductionProfile p = ProfileWithRoute2Verifier(probe_id);
    const QSAVERecoveryProfile& rec = *p.recovery;

    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const RecoveryCoin coin = MakeRecoveryCoin(view, rec);
    ReleaseOptions opt;
    opt.locktime = 9;
    const CTransaction tx = BuildRelease(coin, rec, opt);
    BOOST_REQUIRE_EQUAL(RunBothPhases(tx, view, kEntryHeight, p), "");
    BOOST_REQUIRE_EQUAL(probe.verify_calls, 1);

    const RecoveryProofInputs& in = probe.last;
    BOOST_CHECK_EQUAL(in.interface_version, RECOVERY_PROOF_INTERFACE_VERSION);
    BOOST_CHECK(in.network_id == p.network_id);
    BOOST_CHECK(in.activation_id == p.activation_id);
    BOOST_CHECK(in.recovery_profile_id == rec.recovery_profile_id);
    BOOST_CHECK(in.recovery_policy_id == rec.recovery_policy_id);
    BOOST_CHECK_EQUAL(in.route_number, 2);
    BOOST_CHECK(in.route_rule_id == rec.routes[1].route_rule_id);
    BOOST_CHECK(in.verifier_id == probe_id);
    BOOST_REQUIRE_EQUAL(in.items.size(), 1U);

    // Per-item source descriptors.
    const RecoveryProofItem& item = in.items[0];
    BOOST_REQUIRE_EQUAL(item.sources.size(), coin.sources.size());
    for (size_t i = 0; i < coin.sources.size(); ++i) {
        BOOST_CHECK(item.sources[i].outpoint == coin.sources[i].outpoint);
        BOOST_CHECK_EQUAL(item.sources[i].amount, coin.sources[i].amount);
        BOOST_CHECK(item.sources[i].script_pub_key == coin.sources[i].script_pub_key);
    }
    BOOST_CHECK(item.source_set_hash == coin.meta.source_set_hash);
    BOOST_CHECK(item.recovery_id == coin.meta.recovery_id);
    BOOST_CHECK(item.spent_outpoint == coin.outpoint);
    BOOST_CHECK_EQUAL(item.spent_amount, coin.txout.nValue);
    // Expected commitment: the node has none to give in this tree.
    BOOST_CHECK(item.expected_commitment.IsNull());
    // Destination.
    BOOST_CHECK(item.destination_spk == std::vector<unsigned char>(tx.vout[0].scriptPubKey.begin(),
                                                                   tx.vout[0].scriptPubKey.end()));
    BOOST_CHECK_EQUAL(item.destination_amount, tx.vout[0].nValue);
    // Transaction digest, recomputed here from the transaction.
    ReleaseRecord stripped;
    stripped.route_number = 2;
    ReleaseItem ri;
    ri.recovery_nonce = coin.nonce;
    ri.sources = coin.sources;
    stripped.items.push_back(ri);
    const uint256 digest = ComputeReleaseTxDigest(tx, {coin.txout}, 1, ReleaseRecordBinding(stripped));
    BOOST_CHECK(in.tx_digest == digest);
    BOOST_CHECK(!in.tx_digest.IsNull());
    const uint256 msg = ComputeReleaseMessage(p.network_id, p.activation_id, coin.meta,
                                              coin.outpoint.hash.ToUint256(), coin.outpoint.n,
                                              item.destination_spk, item.destination_amount, digest);
    BOOST_CHECK(item.item_message == msg);
    BOOST_CHECK(in.message == msg);
    BOOST_CHECK_EQUAL(probe.last_proof.size(), 64U);
}

BOOST_AUTO_TEST_SUITE_END()
