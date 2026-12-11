// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: record + carrier framing battery.

#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/profile.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

using namespace QSAVE::recovery;

namespace {

RecoveryRecord MakeRecord()
{
    RecoveryRecord rec;
    rec.network_id = uint256::ONE;
    rec.activation_id = uint256{2};
    rec.conditional_profile_hash = uint256{3};
    rec.automatic_factor_registry_hash = uint256{4};
    rec.post_quantum_native_registry_hash = uint256{5};
    rec.recovery_profile_id = uint256{6};
    rec.recovery_profile_hash = uint256{7};
    rec.recovery_policy_id = uint256{8};
    rec.recovery_nonce = uint256{9};
    rec.source_set_hash = uint256{10};
    rec.source_classification_hash = uint256{11};
    rec.recovery_id = ComputeRecoveryId(rec);
    rec.recovery_outputs_hash = uint256{12};
    rec.record_hash = ComputeRecordHash(rec);
    return rec;
}

std::vector<unsigned char> TestMagic()
{
    return std::vector<unsigned char>(16, 0xAB);
}

CTransaction TxWithScripts(const std::vector<std::vector<unsigned char>>& scripts)
{
    CMutableTransaction mtx;
    mtx.vin.emplace_back();
    for (const auto& s : scripts) {
        mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
    }
    return CTransaction{mtx};
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_record_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(entry_round_trip_and_hash_self_exclusion)
{
    const RecoveryRecord rec = MakeRecord();
    const std::vector<unsigned char> enc = EncodeEntryRecord(rec);
    BOOST_CHECK_EQUAL(enc.size(), 2U + 15U * 32U);

    const std::optional<RecoveryRecord> dec = DecodeEntryRecord(enc);
    BOOST_REQUIRE(dec.has_value());
    BOOST_CHECK(dec->record_hash == rec.record_hash);
    BOOST_CHECK(dec->recovery_id == rec.recovery_id);
    BOOST_CHECK(EncodeEntryRecord(*dec) == enc); // fixpoint

    // record_hash excludes itself: mutating the trailing hash field changes
    // nothing in the recomputation, so the decode's equality check fires.
    std::vector<unsigned char> tampered = enc;
    tampered.back() ^= 0x01;
    BOOST_CHECK(!DecodeEntryRecord(tampered).has_value());
}

BOOST_AUTO_TEST_CASE(entry_decode_negatives)
{
    const std::vector<unsigned char> enc = EncodeEntryRecord(MakeRecord());

    std::vector<unsigned char> truncated(enc.begin(), enc.end() - 1);
    BOOST_CHECK(!DecodeEntryRecord(truncated).has_value());

    std::vector<unsigned char> extended = enc;
    extended.push_back(0x00); // trailing byte
    BOOST_CHECK(!DecodeEntryRecord(extended).has_value());

    std::vector<unsigned char> bad_version = enc;
    bad_version[0] = 0x01; // version 1 (removed layout)
    BOOST_CHECK(!DecodeEntryRecord(bad_version).has_value());
    bad_version[0] = 0x03; // unknown future version
    BOOST_CHECK(!DecodeEntryRecord(bad_version).has_value());

    std::vector<unsigned char> tampered_field = enc;
    tampered_field[10] ^= 0x01; // inside network_id -> record_hash mismatch
    BOOST_CHECK(!DecodeEntryRecord(tampered_field).has_value());

    BOOST_CHECK(!DecodeEntryRecord({}).has_value());
}

BOOST_AUTO_TEST_CASE(recovery_id_binds_its_inputs)
{
    RecoveryRecord rec = MakeRecord();
    const uint256 id = rec.recovery_id;
    rec.recovery_nonce = uint256{99};
    BOOST_CHECK(ComputeRecoveryId(rec) != id);
    rec = MakeRecord();
    rec.source_set_hash = uint256{99};
    BOOST_CHECK(ComputeRecoveryId(rec) != id);
    // recovery_outputs_hash is NOT an input of recovery_id (order of
    // construction: id -> outputs -> record_hash).
    rec = MakeRecord();
    rec.recovery_outputs_hash = uint256{99};
    BOOST_CHECK(ComputeRecoveryId(rec) == id);
}

BOOST_AUTO_TEST_CASE(carrier_round_trip_single_and_chunked)
{
    const std::vector<unsigned char> payload = EncodeEntryRecord(MakeRecord());

    for (const size_t chunk : {payload.size(), size_t{100}}) {
        const auto scripts = BuildRecoveryCarrierScripts(TestMagic(), RecordKind::ENTRY, payload, chunk);
        BOOST_REQUIRE(!scripts.empty());
        const CTransaction tx = TxWithScripts(scripts);
        for (const CTxOut& out : tx.vout) {
            BOOST_CHECK(IsRecoveryCarrierOutput(out, TestMagic()));
        }
        std::vector<RecoveryCarrierPayload> found;
        std::vector<uint32_t> vouts;
        const char* reason = nullptr;
        BOOST_REQUIRE(ExtractRecoveryCarriers(tx, TestMagic(), found, vouts, reason));
        BOOST_REQUIRE_EQUAL(found.size(), 1U);
        BOOST_CHECK(found[0].kind == RecordKind::ENTRY);
        BOOST_CHECK(found[0].payload == payload);
        BOOST_CHECK_EQUAL(vouts.size(), scripts.size());
    }
}

BOOST_AUTO_TEST_CASE(carrier_framing_negatives)
{
    const std::vector<unsigned char> payload = EncodeEntryRecord(MakeRecord());
    const auto scripts = BuildRecoveryCarrierScripts(TestMagic(), RecordKind::ENTRY, payload, 100);
    BOOST_REQUIRE_GE(scripts.size(), 2U);
    std::vector<RecoveryCarrierPayload> found;
    std::vector<uint32_t> vouts;
    const char* reason = nullptr;

    { // duplicate logical record of one kind (two chunk-0 outputs)
        auto dup = scripts;
        dup.push_back(scripts[0]);
        BOOST_CHECK(!ExtractRecoveryCarriers(TxWithScripts(dup), TestMagic(), found, vouts, reason));
    }
    { // missing trailing chunk
        auto missing = scripts;
        missing.pop_back();
        BOOST_CHECK(!ExtractRecoveryCarriers(TxWithScripts(missing), TestMagic(), found, vouts, reason));
    }
    { // reordered chunks (index 1 first)
        auto reordered = scripts;
        std::swap(reordered[0], reordered[1]);
        BOOST_CHECK(!ExtractRecoveryCarriers(TxWithScripts(reordered), TestMagic(), found, vouts, reason));
    }
    { // unknown kind byte
        auto bad = scripts;
        // kind byte position inside the push: OP_RETURN(1) PUSHDATA-prefix(2 for
        // >75-byte pushes) magic(16) -> mutate via rebuilding from raw script
        // bytes: find the kind by re-extracting the push.
        CScript s(bad[0].begin(), bad[0].end());
        CScript::const_iterator it = s.begin();
        opcodetype op;
        std::vector<unsigned char> data;
        BOOST_REQUIRE(s.GetOp(it, op, data) && op == OP_RETURN);
        BOOST_REQUIRE(s.GetOp(it, op, data));
        data[16] = 0x7F; // unknown kind
        CScript rebuilt;
        rebuilt << OP_RETURN << data;
        bad[0].assign(rebuilt.begin(), rebuilt.end());
        BOOST_CHECK(!ExtractRecoveryCarriers(TxWithScripts(bad), TestMagic(), found, vouts, reason));
        BOOST_CHECK(reason != nullptr);
    }
    { // wrong magic is not a carrier at all (no reject, simply not found)
        std::vector<unsigned char> other_magic(16, 0xCD);
        BOOST_REQUIRE(ExtractRecoveryCarriers(TxWithScripts(scripts), other_magic, found, vouts, reason));
        BOOST_CHECK(found.empty());
    }
}

BOOST_AUTO_TEST_CASE(source_hashes_bind_order_and_content)
{
    SourceDescriptor a;
    a.input_index = 0;
    a.amount = 1000;
    a.script_pub_key = {0x51};
    SourceDescriptor b = a;
    b.input_index = 1;
    b.amount = 2000;

    const uint256 h_ab = SourceSetHash({a, b});
    BOOST_CHECK(h_ab != SourceSetHash({b, a})); // order binds
    BOOST_CHECK(h_ab != SourceSetHash({a}));    // omission binds
    SourceDescriptor b2 = b;
    b2.amount = 2001;
    BOOST_CHECK(h_ab != SourceSetHash({a, b2})); // content binds

    SourceDescriptor c = a;
    c.classification = RecoveryInputClass::POST_QUANTUM_NATIVE;
    BOOST_CHECK(SourceClassificationHash({a}) != SourceClassificationHash({c}));
}

BOOST_AUTO_TEST_SUITE_END()
