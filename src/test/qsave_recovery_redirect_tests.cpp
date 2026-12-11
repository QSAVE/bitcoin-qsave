// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: protective-redirection entry battery.
// An unmigrated input with no
// factor forces ALL spendable value into recognized recovery outputs — a
// normal payment or change output on that path is REJECTED; plus fee caps (both limbs),
// record binding/pinning, every-source-class acceptance, and the fail-closed
// recovery-input spend.

#include <chainparams.h>
#include <coins.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/redirect.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/verify.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <limits>

using namespace QSAVE;
using namespace QSAVE::recovery;

namespace {

struct QSAVERedirectRegtestSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    QSAVERedirectRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

constexpr int kMandatoryHeight = 100;
constexpr int kTestHeight = 200;

const QSAVEProductionProfile& RecoveryProfile()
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

struct SourceCoin {
    CScript spk;
    int64_t amount;
};

//! A fully-formed protective-redirection tx over `coins`, paying `fee`, with
//! optional mutation hooks. Returns the tx and populates `view`.
struct EntryBuilder {
    std::vector<SourceCoin> coins{{P2PKHScript(), 50000}};
    int64_t fee{1000};
    bool add_ordinary_output{false};
    //! A second recovery output of this value, taken from the first
    //! (-1 = none). The record's outputs hash covers both.
    int64_t second_recovery_output{-1};
    //! The refused single-output form: one recovery output, of the script of the whole
    //! source set, holding every coin less `fee`.
    bool one_output_for_all{false};
    //! What each input pays as fee (several coins). Empty: `fee` is
    //! paid by the first input and the others pay nothing when there is one
    //! coin, and is divided equally when there are several.
    std::vector<int64_t> fees;
    //! Changes the recovery outputs after they are built and before the
    //! record's outputs hash is taken over them.
    std::function<void(CMutableTransaction&)> reshape;
    //! Out: the per-source record of each input (what a release of output i
    //! is checked against).
    mutable std::vector<RecoveryRecord> per_source;
    bool nonzero_carrier_value{false};
    bool omit_record{false};
    bool tamper_source_set_hash{false};
    bool tamper_recovery_id{false};
    bool tamper_outputs_hash{false};
    bool wrong_network_id{false};
    //! Carrier encoding choices (REC-NEW-entry-carrier-noncanonical).
    size_t chunk{RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES};
    bool pushdata4_last_carrier{false};

    CTransaction Build(CCoinsViewCache& view) const
    {
        const QSAVEProductionProfile& profile = RecoveryProfile();
        const QSAVERecoveryProfile& rec = *profile.recovery;

        CMutableTransaction mtx;
        int64_t total_in = 0;
        std::vector<SourceDescriptor> sources;
        for (size_t i = 0; i < coins.size(); ++i) {
            CTxIn in;
            in.prevout = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(0x30 + i)}), static_cast<uint32_t>(i)};
            mtx.vin.push_back(in);
            const CTxOut prevout{coins[i].amount, coins[i].spk};
            view.AddCoin(in.prevout, Coin{prevout, /*nHeight=*/1, /*coinbase=*/false}, false);
            sources.push_back(BuildSourceDescriptor(rec, static_cast<uint32_t>(i), in, prevout, false));
            total_in += coins[i].amount;
        }

        RecoveryRecord record;
        record.network_id = wrong_network_id ? uint256{77} : profile.network_id;
        record.activation_id = profile.activation_id;
        record.conditional_profile_hash = rec.conditional_profile_hash;
        record.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
        record.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
        record.recovery_profile_id = rec.recovery_profile_id;
        record.recovery_profile_hash = rec.recovery_profile_hash;
        record.recovery_policy_id = rec.recovery_policy_id;
        record.recovery_nonce = uint256{55};
        record.source_set_hash = SourceSetHash(sources);
        if (tamper_source_set_hash) record.source_set_hash = uint256{66};
        record.source_classification_hash = SourceClassificationHash(sources);
        record.recovery_id = ComputeRecoveryId(record);
        if (tamper_recovery_id) record.recovery_id = uint256{67};

        // One recovery output for each coin, in input order: the script of
        // that one source, the coin's value less its share of the fee.
        // With one coin this is the single output that sweeps everything.
        const CScript witness = BuildRecoveryWitnessScript(EntryMetadataFromRecord(record), rec);
        const CScript recovery_spk = RecoveryScriptPubKey(witness);
        per_source.clear();
        if (one_output_for_all || coins.size() == 1) {
            mtx.vout.emplace_back(total_in - fee, recovery_spk);
            per_source.push_back(record);
        } else {
            for (size_t i = 0; i < coins.size(); ++i) {
                const RecoveryRecord one = EntryRecordForSource(record, sources[i]);
                per_source.push_back(one);
                const int64_t pays = fees.empty() ? fee / static_cast<int64_t>(coins.size()) : fees[i];
                mtx.vout.emplace_back(coins[i].amount - pays,
                                      RecoveryScriptPubKey(BuildRecoveryWitnessScript(EntryMetadataFromRecord(one), rec)));
            }
        }
        if (second_recovery_output >= 0) {
            mtx.vout[0].nValue -= second_recovery_output;
            mtx.vout.emplace_back(second_recovery_output, mtx.vout[0].scriptPubKey);
        }
        if (reshape) reshape(mtx);
        std::vector<uint32_t> recovery_vouts;
        for (uint32_t v = 0; v < mtx.vout.size(); ++v) recovery_vouts.push_back(v);
        if (add_ordinary_output) {
            // An "innocent-looking" change output back to the first source.
            mtx.vout[0].nValue -= 5000;
            mtx.vout.emplace_back(5000, coins[0].spk);
        }
        record.recovery_outputs_hash = RecoveryOutputsHash(CTransaction{mtx}, recovery_vouts);
        if (tamper_outputs_hash) record.recovery_outputs_hash = uint256{68};
        record.record_hash = ComputeRecordHash(record);

        if (!omit_record) {
            const auto scripts = BuildRecoveryCarrierScripts(
                rec.recovery_magic, RecordKind::ENTRY, EncodeEntryRecord(record), chunk);
            BOOST_REQUIRE(!scripts.empty());
            for (const auto& s : scripts) {
                mtx.vout.emplace_back(nonzero_carrier_value ? 1 : 0, CScript(s.begin(), s.end()));
            }
            if (pushdata4_last_carrier) {
                const CScript spk = mtx.vout.back().scriptPubKey;
                CScript::const_iterator it = spk.begin();
                opcodetype op;
                std::vector<unsigned char> data;
                BOOST_REQUIRE(spk.GetOp(it, op, data) && spk.GetOp(it, op, data));
                std::vector<unsigned char> raw{OP_RETURN, OP_PUSHDATA4};
                const uint32_t len = static_cast<uint32_t>(data.size());
                for (int i = 0; i < 4; ++i) raw.push_back((len >> (8 * i)) & 0xff);
                raw.insert(raw.end(), data.begin(), data.end());
                mtx.vout.back().scriptPubKey = CScript(raw.begin(), raw.end());
            }
        }
        return CTransaction{mtx};
    }
};

//! Run Phase A under the recovery profile; returns reject reason or "".
std::string RunPhaseA(const CTransaction& tx, CCoinsViewCache& view,
                      std::optional<PendingVerify>* job_out = nullptr, int64_t* cost_out = nullptr,
                      bool mandatory = true)
{
    DeploymentState dep;
    dep.optional_active = true;
    dep.mandatory_active = mandatory;
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = 0;
    const bool ok = CheckQSAVEStructureAndCost(tx, view, kTestHeight, dep,
                                               RecoveryProfile(), state, job, cost);
    if (job_out != nullptr) *job_out = std::move(job);
    if (cost_out != nullptr) *cost_out = cost;
    return ok ? "" : state.GetRejectReason();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_redirect_tests, QSAVERedirectRegtestSetup)

BOOST_AUTO_TEST_CASE(redirect_instead_of_reject)
{
    // A factorless spend validates as a protective redirection once it
    // carries the canonical ENTRY record and sweeps all value to the
    // recognized recovery output.
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    std::optional<PendingVerify> job;
    int64_t cost = 0;
    const CTransaction tx = EntryBuilder{}.Build(view);
    BOOST_CHECK_EQUAL(RunPhaseA(tx, view, &job, &cost), "");
    // Entry-only transactions carry no Phase-B job (nothing to prove) and are
    // priced by the profile's entry cost row.
    BOOST_CHECK(!job.has_value());
    BOOST_CHECK_EQUAL(cost, RecoveryProfile().recovery->entry_record_cost);
}

BOOST_AUTO_TEST_CASE(entry_carriers_have_one_valid_encoding)
{
    // REC-NEW-entry-carrier-noncanonical: the same entry record, the same
    // recovery output, a different carrier encoding.
    const std::string noncanonical = errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL;
    CCoinsViewCache base_view{&CoinsViewEmpty::Get()};
    const CTransaction canonical = EntryBuilder{}.Build(base_view);
    BOOST_REQUIRE_EQUAL(RunPhaseA(canonical, base_view), "");

    for (const size_t chunk : {size_t{100}, size_t{399}, size_t{401}, size_t{482}}) {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.chunk = chunk;
        const CTransaction tx = b.Build(view);
        BOOST_REQUIRE(tx.GetHash() != canonical.GetHash());
        BOOST_CHECK_EQUAL(RunPhaseA(tx, view), noncanonical);
    }
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.pushdata4_last_carrier = true;
        const CTransaction tx = b.Build(view);
        BOOST_REQUIRE(tx.GetHash() != canonical.GetHash());
        BOOST_CHECK_EQUAL(RunPhaseA(tx, view), noncanonical);
    }
    {
        // Carriers swapped with each other: the old extractor already refused
        // this (chunk order), and still does.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        CMutableTransaction m{EntryBuilder{}.Build(view)};
        BOOST_REQUIRE_EQUAL(m.vout.size(), 3U);
        std::swap(m.vout[1], m.vout[2]);
        BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{m}, view), errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }
}

BOOST_AUTO_TEST_CASE(entry_record_in_the_optional_window_is_checked)
{
    // Between the optional and the mandatory
    // height entry is voluntary, and an entry record that IS carried is held
    // to every entry rule.
    const auto optional_window = [](const CTransaction& tx, CCoinsViewCache& view, int64_t* cost = nullptr) {
        return RunPhaseA(tx, view, nullptr, cost, /*mandatory=*/false);
    };
    {
        // The well-formed redirection is accepted and priced as an entry.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        int64_t cost = 0;
        BOOST_CHECK_EQUAL(optional_window(EntryBuilder{}.Build(view), view, &cost), "");
        BOOST_CHECK_EQUAL(cost, RecoveryProfile().recovery->entry_record_cost);
    }
    {
        // No record and no bundle: untouched in the optional window (the
        // same transaction is refused in the mandatory one).
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.omit_record = true;
        const CTransaction tx = b.Build(view);
        BOOST_CHECK_EQUAL(optional_window(tx, view), "");
        BOOST_CHECK_EQUAL(RunPhaseA(tx, view), errors::QSAVE_RECOVERY_RECORD_MISSING);
    }
    {
        // A record that does not decode: the well-formed record cut short.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        CMutableTransaction m{EntryBuilder{}.Build(view)};
        const QSAVERecoveryProfile& rec = *RecoveryProfile().recovery;
        std::vector<RecoveryCarrierPayload> records;
        std::vector<uint32_t> vouts;
        const char* reason = nullptr;
        BOOST_REQUIRE(ExtractRecoveryCarriers(CTransaction{m}, rec.recovery_magic, records, vouts, reason));
        BOOST_REQUIRE_EQUAL(records.size(), 1U);
        std::vector<unsigned char> cut = records[0].payload;
        cut.resize(cut.size() - 7);
        m.vout.resize(1);
        for (const auto& sc : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::ENTRY, cut, RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES)) {
            m.vout.emplace_back(0, CScript(sc.begin(), sc.end()));
        }
        BOOST_CHECK_EQUAL(optional_window(CTransaction{m}, view), errors::MALFORMED_QSAVE_RECOVERY_RECORD);
    }
    {
        // A record whose outputs hash is not that of the outputs.
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.tamper_outputs_hash = true;
        BOOST_CHECK_EQUAL(optional_window(b.Build(view), view), errors::QSAVE_RECOVERY_RECORD_BINDING_MISMATCH);
    }
    {
        // The other entry rules, one of each kind: sources, identifier,
        // profile values, an ordinary output, value in a carrier, the fee.
        const std::vector<std::pair<bool EntryBuilder::*, const char*>> breaks{
            {&EntryBuilder::tamper_source_set_hash, errors::QSAVE_RECOVERY_RECORD_BINDING_MISMATCH},
            {&EntryBuilder::tamper_recovery_id, errors::QSAVE_RECOVERY_ID_MISMATCH},
            {&EntryBuilder::wrong_network_id, errors::QSAVE_UNKNOWN_PROFILE_VALUE},
            {&EntryBuilder::add_ordinary_output, errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT},
            {&EntryBuilder::nonzero_carrier_value, errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT},
            {&EntryBuilder::pushdata4_last_carrier, errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL},
        };
        for (const auto& [field, want] : breaks) {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            EntryBuilder b;
            b.*field = true;
            BOOST_CHECK_EQUAL(optional_window(b.Build(view), view), want);
        }
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.fee = 49000; // 98% of the coin
        BOOST_CHECK_EQUAL(optional_window(b.Build(view), view), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
}

BOOST_AUTO_TEST_CASE(ordinary_output_rejected)
{
    // One ordinary change/payment output on the
    // redirection path invalidates the whole transaction — the mixed
    // factorless-input rule (every spendable output recovery-only).
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    EntryBuilder b;
    b.add_ordinary_output = true;
    BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
}

BOOST_AUTO_TEST_CASE(record_missing)
{
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    EntryBuilder b;
    b.omit_record = true;
    BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_RECORD_MISSING);
}

BOOST_AUTO_TEST_CASE(record_binding_negatives)
{
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.tamper_source_set_hash = true;
        // A tampered source-set hash changes the witness script (it is a
        // metadata push), so the output is built for the tampered record and
        // recognition passes structurally — but the recomputed source hash
        // over the LIVE view disagrees.
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_RECORD_BINDING_MISMATCH);
    }
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.tamper_recovery_id = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ID_MISMATCH);
    }
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.tamper_outputs_hash = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_RECORD_BINDING_MISMATCH);
    }
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.wrong_network_id = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_UNKNOWN_PROFILE_VALUE);
    }
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.nonzero_carrier_value = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
}

BOOST_AUTO_TEST_CASE(fee_caps_both_limbs)
{
    // Absolute cap: fee above maximum_recovery_absolute_fee (100000).
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 500000}};
        b.fee = 150000;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    // Weight cap: a fee below the absolute cap but above
    // ceil(weight * 2000 / 1000) for this small transaction.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 500000}};
        b.fee = 90000;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    // Within both caps: accepted.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 500000}};
        b.fee = 1000;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), "");
    }
}

BOOST_AUTO_TEST_CASE(every_source_class_enters)
{
    // Entry accepted from every output class: P2PKH,
    // P2WPKH, bare script, bare multisig, and an unknown future witness
    // version — nothing is exempted by a template-limited parser. One entry
    // for each: a redirection has one input.
    const std::vector<SourceCoin> classes{
        {P2PKHScript(), 30000},
        {CScript() << OP_0 << std::vector<unsigned char>(20, 0x22), 30000},
        {CScript() << OP_1, 30000},
        {CScript() << OP_1 << std::vector<unsigned char>(33, 0x02) << OP_1 << OP_CHECKMULTISIG, 30000},
        {CScript() << OP_3 << std::vector<unsigned char>(32, 0x33), 30000},
    };
    for (const SourceCoin& coin : classes) {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {coin};
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), "");
    }
}

BOOST_AUTO_TEST_CASE(one_input_and_one_recovery_output)
{
    // A factorless transfer to
    // recovery of one coin has exactly one recovery output.
    const std::string output_count = errors::QSAVE_RECOVERY_ENTRY_OUTPUT_COUNT;
    // Control: one in, one out.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 1000000}};
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), "");
    }
    // Two recovery outputs of the one script, the record's outputs hash over
    // both: the coin cut in two halves.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 1000000}};
        b.second_recovery_output = 499500;
        const CTransaction tx = b.Build(view);
        BOOST_REQUIRE_EQUAL(tx.vout[0].scriptPubKey.size(), 34U);
        BOOST_REQUIRE(tx.vout[0].scriptPubKey == tx.vout[1].scriptPubKey);
        BOOST_CHECK_EQUAL(RunPhaseA(tx, view), output_count);
    }
    // The padded variants: a second recovery output of zero value, and one of
    // 546 satoshis.
    for (const int64_t pad : {int64_t{0}, int64_t{546}}) {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 1000000}};
        b.second_recovery_output = pad;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), output_count);
    }
    // Two inputs into ONE recovery output of the script of the whole source
    // set: a victim's coin and an input
    // of the spender's own. That script is the recovery output of neither
    // input, so it is a forbidden output, whatever the second input holds.
    for (const int64_t second : {int64_t{100000}, int64_t{600}, int64_t{0}}) {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 1000000}, {P2PKHScript(), second}};
        b.one_output_for_all = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    // Two inputs into one output that IS the first input's own recovery
    // output, holding both values: one output for two inputs.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 1000000}, {P2PKHScript(), 600}};
        b.fees = {500, 0};
        b.reshape = [](CMutableTransaction& m) {
            m.vout[0].nValue += m.vout[1].nValue;
            m.vout.pop_back();
        };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), output_count);
    }
    // The same refusals in the optional stage, where an entry record is held
    // to every entry rule.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 1000000}};
        b.second_recovery_output = 0;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view, nullptr, nullptr, /*mandatory=*/false), output_count);
    }
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(), 1000000}, {P2PKHScript(), 600}};
        b.one_output_for_all = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view, nullptr, nullptr, /*mandatory=*/false),
                          errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
}

BOOST_AUTO_TEST_CASE(several_coins_each_to_its_own_recovery_output)
{
    // Several inputs, each
    // paying its own recovery output at the same index, each output worth its
    // input less that input's share of the fee. No splitting, no merging.
    const QSAVERecoveryProfile& rec = *RecoveryProfile().recovery;
    const std::vector<SourceCoin> three{
        // One address: three coins of the same script.
        {P2PKHScript(0x11), 1000000},
        {P2PKHScript(0x11), 400000},
        {P2PKHScript(0x11), 70000},
    };
    const auto builder = [&] {
        EntryBuilder b;
        b.coins = three;
        b.fees = {900, 900, 900};
        return b;
    };
    // The well-formed sweep: accepted, priced once for each input.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        const CTransaction tx = b.Build(view);
        std::optional<PendingVerify> job;
        int64_t cost = 0;
        BOOST_CHECK_EQUAL(RunPhaseA(tx, view, &job, &cost), "");
        BOOST_CHECK(!job.has_value());
        BOOST_CHECK_EQUAL(cost, 3 * rec.entry_record_cost);
        BOOST_REQUIRE_EQUAL(b.per_source.size(), 3U);
        // Three different scripts, three different recovery identifiers, and
        // none of them the identifier in the record (which is that of the
        // whole source set).
        std::optional<RecoveryRecord> whole;
        {
            std::vector<RecoveryCarrierPayload> records;
            std::vector<uint32_t> vouts;
            const char* reason = nullptr;
            BOOST_REQUIRE(ExtractRecoveryCarriers(tx, rec.recovery_magic, records, vouts, reason));
            whole = DecodeEntryRecord(records[0].payload);
            BOOST_REQUIRE(whole.has_value());
            BOOST_CHECK(vouts == (std::vector<uint32_t>{3, 4}));
        }
        for (size_t i = 0; i < 3; ++i) {
            BOOST_CHECK_EQUAL(tx.vout[i].nValue, three[i].amount - 900);
            BOOST_CHECK(b.per_source[i].recovery_id != whole->recovery_id);
            BOOST_CHECK(b.per_source[i].source_set_hash != whole->source_set_hash);
            BOOST_CHECK(b.per_source[i].recovery_nonce == whole->recovery_nonce);
            for (size_t j = i + 1; j < 3; ++j) {
                BOOST_CHECK(tx.vout[i].scriptPubKey != tx.vout[j].scriptPubKey);
                BOOST_CHECK(b.per_source[i].recovery_id != b.per_source[j].recovery_id);
            }
            // Each output's script names exactly one source: it parses as a
            // recovery template whose source-set hash is the hash of that one
            // descriptor, which is what both owner release verifiers and the
            // pool route recompute from a one-source item.
            const CScript witness = BuildRecoveryWitnessScript(EntryMetadataFromRecord(b.per_source[i]), rec);
            BOOST_CHECK(tx.vout[i].scriptPubKey == RecoveryScriptPubKey(witness));
            const std::optional<RecoveryScriptMetadata> meta = ParseRecoveryWitnessScript(
                std::vector<unsigned char>(witness.begin(), witness.end()), rec);
            BOOST_REQUIRE(meta.has_value());
            const Coin& coin = view.AccessCoin(tx.vin[i].prevout);
            const SourceDescriptor sd = BuildSourceDescriptor(rec, static_cast<uint32_t>(i), tx.vin[i], coin.out, false);
            BOOST_CHECK(meta->source_set_hash == SourceSetHash({sd}));
            BOOST_CHECK(meta->recovery_id == b.per_source[i].recovery_id);
        }
        // The same sweep in the optional stage.
        BOOST_CHECK_EQUAL(RunPhaseA(tx, view, nullptr, nullptr, /*mandatory=*/false), "");
    }
    // Every factorless input of one transfer
    // spends the same script. Five coins of five classes in one sweep
    // is refused; so is any pair of scripts,
    // in either order, whatever the amounts. Each class in a sweep of its own
    // script is accepted.
    {
        const std::vector<SourceCoin> classes{
            {P2PKHScript(), 30000},
            {CScript() << OP_0 << std::vector<unsigned char>(20, 0x22), 30000},
            {CScript() << OP_1, 30000},
            {CScript() << OP_1 << std::vector<unsigned char>(33, 0x02) << OP_1 << OP_CHECKMULTISIG, 30000},
            {CScript() << OP_3 << std::vector<unsigned char>(32, 0x33), 30000},
        };
        {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            EntryBuilder b;
            b.coins = classes;
            BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
        }
        for (size_t i = 0; i < classes.size(); ++i) {
            for (size_t j = 0; j < classes.size(); ++j) {
                CCoinsViewCache view{&CoinsViewEmpty::Get()};
                EntryBuilder b;
                b.coins = {classes[i], classes[j], classes[i]};
                BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), i == j ? "" : errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
            }
        }
        // One byte of the script differs (another key hash).
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b;
        b.coins = {{P2PKHScript(0x11), 30000}, {P2PKHScript(0x12), 30000}};
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
        // In the optional stage too: an entry record is held to every entry rule.
        CCoinsViewCache view2{&CoinsViewEmpty::Get()};
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view2), view2, nullptr, nullptr, /*mandatory=*/false), errors::QSAVE_RECOVERY_ENTRY_MIXED_SCRIPTS);
    }
    // Unequal shares below the cap, and one input that pays nothing: accepted.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.fees = {1500, 0, 300};
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), "");
    }
    // Value moved from one input's output into another's: the first owner's
    // output is short by 200,000 and the third's holds them. The total fee is
    // unchanged.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.reshape = [](CMutableTransaction& m) {
            m.vout[0].nValue -= 200000;
            m.vout[2].nValue += 200000;
        };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_VALUE_MOVED);
    }
    // One satoshi moved is refused the same way.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.fees = {900, 900, 0};
        b.reshape = [](CMutableTransaction& m) {
            m.vout[0].nValue -= 1;
            m.vout[2].nValue += 1;
        };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_VALUE_MOVED);
    }
    // The whole fee loaded on one input. The total (2,700) is within both
    // caps of the transaction; the first input's share is not.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.fees = {2700, 0, 0};
        const CTransaction tx = b.Build(view);
        const int64_t weight_cap = (GetTransactionWeight(tx) * rec.maximum_recovery_fee_rate + 999) / 1000;
        BOOST_REQUIRE(2700 <= weight_cap && 2700 <= rec.maximum_recovery_absolute_fee);
        BOOST_REQUIRE(2700 > weight_cap / 3);
        BOOST_CHECK_EQUAL(RunPhaseA(tx, view), errors::QSAVE_RECOVERY_ENTRY_FEE_SHARE_EXCEEDED);
    }
    // The boundary: a share of exactly cap/3 is accepted, one satoshi more is
    // refused.
    {
        CCoinsViewCache probe_view{&CoinsViewEmpty::Get()};
        const int64_t weight_cap =
            (GetTransactionWeight(builder().Build(probe_view)) * rec.maximum_recovery_fee_rate + 999) / 1000;
        const int64_t share = std::min(weight_cap, rec.maximum_recovery_absolute_fee) / 3;
        {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            EntryBuilder b = builder();
            b.fees = {share, 0, 0};
            BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), "");
        }
        {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            EntryBuilder b = builder();
            b.fees = {share + 1, 0, 0};
            BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_FEE_SHARE_EXCEEDED);
        }
        // Every input at its share: the total is within the caps by
        // construction.
        {
            CCoinsViewCache view{&CoinsViewEmpty::Get()};
            EntryBuilder b = builder();
            b.fees = {share, share, share};
            BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), "");
        }
    }
    // A total fee above the cap of the whole transaction keeps its reason.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.fees = {60000, 60000, 60000};
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FEE_EXCEEDED);
    }
    // Count: an output left out (three inputs, two recovery outputs).
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.reshape = [](CMutableTransaction& m) { m.vout.pop_back(); };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_COUNT);
    }
    // Count: one input's output cut in two (three inputs, four outputs).
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.reshape = [](CMutableTransaction& m) {
            m.vout[0].nValue -= 500000;
            m.vout.emplace_back(500000, m.vout[0].scriptPubKey);
        };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_COUNT);
    }
    // Order: two outputs exchanged (scripts and values together).
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.reshape = [](CMutableTransaction& m) { std::swap(m.vout[0], m.vout[1]); };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_ORDER);
    }
    // Order: the scripts exchanged and the values left in place, so that the
    // second owner's output would hold the first owner's coin.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.reshape = [](CMutableTransaction& m) { std::swap(m.vout[0].scriptPubKey, m.vout[1].scriptPubKey); };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_ORDER);
    }
    // One input's script twice and another's missing: three outputs, each a
    // known script, not one for each input.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.reshape = [](CMutableTransaction& m) { m.vout[2].scriptPubKey = m.vout[0].scriptPubKey; };
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_ENTRY_OUTPUT_ORDER);
    }
    // An ordinary output after the three recovery outputs.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.add_ordinary_output = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
    // The record's own identifier used as an output's script (the form of
    // one coin) is the recovery output of no input here.
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        EntryBuilder b = builder();
        b.one_output_for_all = true;
        BOOST_CHECK_EQUAL(RunPhaseA(b.Build(view), view), errors::QSAVE_RECOVERY_FORBIDDEN_OUTPUT);
    }
}

BOOST_AUTO_TEST_CASE(recovery_input_spend_fails_closed_until_p3)
{
    // Spending a recognized recovery output with no release record
    // is consensus-invalid (never a silent plain-P2WSH spend).
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    const CTransaction entry = EntryBuilder{}.Build(view);

    // Craft a spend of the entry's recovery output revealing the witness
    // script (as any P2WSH spend must).
    const QSAVERecoveryProfile& rec = *RecoveryProfile().recovery;
    CMutableTransaction spend;
    CTxIn in;
    in.prevout = COutPoint{entry.GetHash(), 0};
    // Rebuild the same witness script the entry committed.
    RecoveryRecord record; // reconstruct enough metadata via the entry parse path:
    // simpler: re-derive from the entry builder's determinism by parsing the
    // spent output's witness program is not possible without the script, so
    // rebuild via a fresh identical builder record — the builder is
    // deterministic for the default configuration.
    CCoinsViewCache view2{&CoinsViewEmpty::Get()};
    const CTransaction entry2 = EntryBuilder{}.Build(view2);
    BOOST_REQUIRE(entry.GetHash() == entry2.GetHash());
    // Extract the record to rebuild the witness script.
    std::vector<RecoveryCarrierPayload> records;
    std::vector<uint32_t> vouts;
    const char* reason = nullptr;
    BOOST_REQUIRE(ExtractRecoveryCarriers(entry, rec.recovery_magic, records, vouts, reason));
    const std::optional<RecoveryRecord> dec = DecodeEntryRecord(records[0].payload);
    BOOST_REQUIRE(dec.has_value());
    const CScript witness = BuildRecoveryWitnessScript(EntryMetadataFromRecord(*dec), rec);

    in.scriptWitness.stack = {{0x01}, std::vector<unsigned char>(witness.begin(), witness.end())};
    spend.vin.push_back(in);
    spend.vout.emplace_back(entry.vout[0].nValue - 500, P2PKHScript());
    view.AddCoin(in.prevout, Coin{entry.vout[0], kTestHeight, false}, false);

    BOOST_CHECK_EQUAL(RunPhaseA(CTransaction{spend}, view), errors::QSAVE_RELEASE_RECORD_MISSING);
}

BOOST_AUTO_TEST_SUITE_END()
