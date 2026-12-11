// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: the governance (release on evidence) branch under
// the regtest default control structure, which is the protective-recovery
// draft's: two groups of five, three from each, both required.
//
// Every case runs with real
// signatures: classical ECDSA that the script interpreter accepts and
// SLH-DSA-SHA2-128s (a test choice) through the pool-authorization verifier
// the profile names.
// qsave_pool_control_tests runs the wider set under three structures.

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <test/util/setup_common.h>
#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <limits>

using namespace qsave_pool_test;

namespace {

struct QSAVEGovRegtestSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
    QSAVEGovRegtestSetup() : BasicTestingSetup(ChainType::REGTEST) {}
};

const TestPool& Pool()
{
    static const TestPool pool = DraftStructure();
    return pool;
}

const QSAVEProductionProfile& GovProf()
{
    static const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, 100);
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    return *profile;
}

constexpr int HEIGHT = 150 + 18; // entry height and the class-3 challenge period

std::string Release(const HeldCoin& coin, ReleaseSpec spec = {})
{
    return RunPool(GovProf(), BuildRelease(GovProf(), Pool(), coin, std::move(spec)).tx, {Spent(coin)}, HEIGHT);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_governance_tests, QSAVEGovRegtestSetup)

BOOST_AUTO_TEST_CASE(two_group_quorum_accepts)
{
    // The test helper's structure is the profile's own, and the profile names
    // the real verifier.
    BOOST_CHECK(GovProf().recovery->control == Pool().control);
    BOOST_CHECK(GovProf().recovery->pq_quorum_verifier_id == SlhDsaPoolAuthVerifierId());
    const HeldCoin coin = MakeHeldCoin(GovProf(), 51);
    ReleaseSpec spec;
    spec.classical = {{0, 1, 2}, {2, 3, 4}}; // members 0,1,2 of the first group; 2,3,4 of the second
    const BuiltRelease r = BuildRelease(GovProf(), Pool(), coin, spec);
    BOOST_CHECK(ScriptsAccept(r.tx, {Spent(coin)}));
    BOOST_CHECK_EQUAL(RunPool(GovProf(), r.tx, {Spent(coin)}, HEIGHT), "");
}

BOOST_AUTO_TEST_CASE(one_group_below_threshold_rejected)
{
    // One post-quantum group below its threshold is rejected even when every
    // classical signature verifies.
    const HeldCoin coin = MakeHeldCoin(GovProf(), 52);
    ReleaseSpec spec;
    spec.classical = {{0, 1, 2}, {2, 3, 4}};
    spec.pq = {{0, 1}, {2, 3, 4}}; // two Profile S signatures from the first group
    const BuiltRelease r = BuildRelease(GovProf(), Pool(), coin, spec);
    BOOST_CHECK(ScriptsAccept(r.tx, {Spent(coin)}));
    BOOST_CHECK_EQUAL(RunPool(GovProf(), r.tx, {Spent(coin)}, HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);

    ReleaseSpec spec2;
    spec2.classical = {{0, 1, 2}, {2, 3, 4}};
    spec2.pq = {{0, 1, 2}, {3}}; // one from the second group
    BOOST_CHECK_EQUAL(Release(coin, spec2), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
}

BOOST_AUTO_TEST_CASE(shared_secret_rejected_as_substitute_for_two_groups)
{
    // One Profile S key standing in for a member of each group. A profile
    // that names one key hash in two seats does not validate at all...
    PoolControl shared = Pool().control;
    shared.groups[1].members[0].pq_key_hash = shared.groups[0].members[0].pq_key_hash;
    std::string error;
    BOOST_CHECK(!ValidatePoolControl(shared, error));
    qsave_test::ProfileOptions shared_options;
    shared_options.control = &shared;
    BOOST_CHECK(!qsave_test::BuildRecoveryProfile(1, 100, shared_options).has_value());
    // ...and under the real profile, group 0's member 0 signing for a seat of
    // group 1 as well is not that seat's key.
    const HeldCoin coin = MakeHeldCoin(GovProf(), 53);
    ReleaseSpec spec;
    spec.pq_impostor[{1, 0}] = Pool().groups[0][0];
    const BuiltRelease r = BuildRelease(GovProf(), Pool(), coin, spec);
    BOOST_CHECK(ScriptsAccept(r.tx, {Spent(coin)}));
    BOOST_CHECK_EQUAL(RunPool(GovProf(), r.tx, {Spent(coin)}, HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
}

BOOST_AUTO_TEST_CASE(proof_binds_certificate_and_bitmaps)
{
    // The signatures are over the certificate hash: those made for one
    // certificate do not serve another, and the signer set cannot be restated.
    const HeldCoin coin = MakeHeldCoin(GovProf(), 54);
    const BuiltRelease good = BuildRelease(GovProf(), Pool(), coin);
    BOOST_REQUIRE_EQUAL(RunPool(GovProf(), good.tx, {Spent(coin)}, HEIGHT), "");
    ReleaseSpec other_class;
    other_class.evidence_class = 2; // another class: another certificate
    other_class.claimant_amount = 74000;
    other_class.reserve_amount = 25000;
    other_class.reuse_auth = good.auth;
    BOOST_CHECK_EQUAL(RunPool(GovProf(), BuildRelease(GovProf(), Pool(), coin, other_class).tx, {Spent(coin)}, 150 + 36), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
    // The same signatures restated as other members' (same counts).
    ReleaseSpec restated;
    restated.classical = {{1, 2, 3}, {0, 1, 2}};
    PoolAuth moved = good.auth;
    for (size_t i = 0; i < 3; ++i) moved.signatures[i].signer.member = static_cast<uint8_t>(i + 1);
    restated.reuse_auth = moved;
    BOOST_CHECK_EQUAL(RunPool(GovProf(), BuildRelease(GovProf(), Pool(), coin, restated).tx, {Spent(coin)}, HEIGHT), errors::QSAVE_CLAIM_PQ_QUORUM_MISSING);
}

BOOST_AUTO_TEST_CASE(certificate_hash_binds_amounts_and_destination)
{
    RecoveryScriptMetadata meta;
    meta.recovery_id = uint256{0x1};
    meta.source_set_hash = uint256{0x2};
    const std::vector<unsigned char> claimant{0x00, 0x14, 0x11};
    const std::vector<unsigned char> reserve{0x00, 0x20, 0x22};
    const uint256 d{0xD}, binding{0xF};
    const auto hash = [&](const uint256& profile_hash, const RecoveryScriptMetadata& m, const uint256& bind,
                          const std::vector<unsigned char>& first, int64_t first_amount, int64_t reserve_amount, const uint256& digest) {
        return ComputeCertificateHash(uint256{0xA}, uint256{0xB}, profile_hash, m, uint256{0xC}, 0, bind, first, first_amount, reserve, reserve_amount, digest);
    };
    const uint256 base = hash(uint256{0x9}, meta, binding, claimant, 8000, 2000, d);
    BOOST_CHECK(base != hash(uint256{0x9}, meta, binding, claimant, 8001, 2000, d));
    const std::vector<unsigned char> other{0x00, 0x14, 0x99};
    BOOST_CHECK(base != hash(uint256{0x9}, meta, binding, other, 8000, 2000, d));
    BOOST_CHECK(base != hash(uint256{0x9}, meta, binding, claimant, 8000, 2001, d));
    // The certificate's own fields, through its binding.
    BOOST_CHECK(base != hash(uint256{0x9}, meta, uint256{0xE}, claimant, 8000, 2000, d));
    // The recovery profile hash: a signature made under one control structure
    // is not one under another.
    BOOST_CHECK(base != hash(uint256{0x8}, meta, binding, claimant, 8000, 2000, d));
    // The kind of the spent output.
    RecoveryScriptMetadata reserve_kind = ReserveMetadata(meta, 3, uint256{0x5c});
    BOOST_CHECK(base != hash(uint256{0x9}, reserve_kind, binding, claimant, 8000, 2000, d));
    // The exact-transaction digest.
    BOOST_CHECK(base != hash(uint256{0x9}, meta, binding, claimant, 8000, 2000, uint256{0xE}));
}

BOOST_AUTO_TEST_CASE(governance_destination_shape_rule)
{
    // Governance branch: the claimant output obeys
    // the same destination-shape rule as an owner destination. Each case
    // differs from the accepted release only in the claimant output.
    const HeldCoin coin = MakeHeldCoin(GovProf(), 55);
    const std::string invalid = errors::QSAVE_RELEASE_DESTINATION_INVALID;
    const auto to = [&](const CScript& destination, const Bytes& disclose = {}) {
        ReleaseSpec spec;
        spec.destination = destination;
        spec.disclose = disclose;
        return Release(coin, spec);
    };
    BOOST_CHECK_EQUAL(to(CScript() << OP_0 << Bytes(20, 0x99)), "");

    // OP_RETURN claimant.
    BOOST_CHECK_EQUAL(to(CScript() << OP_RETURN << Bytes(20, 0x01)), invalid);
    // Claimant output is a recovery output: the same instance, a fresh one,
    // and a fresh one left undisclosed.
    BOOST_CHECK_EQUAL(to(coin.txout.scriptPubKey, ScriptBytes(coin.witness_script)), invalid);
    const HeldCoin fresh = MakeHeldCoin(GovProf(), 77);
    BOOST_CHECK(fresh.txout.scriptPubKey != coin.txout.scriptPubKey);
    BOOST_CHECK_EQUAL(to(fresh.txout.scriptPubKey, ScriptBytes(fresh.witness_script)), invalid);
    BOOST_CHECK_EQUAL(to(fresh.txout.scriptPubKey), invalid);
    // ...or a reserve or pending output of any instance: every kind is a template.
    const CScript reserve = BuildRecoveryWitnessScript(ReserveMetadata(fresh.meta, 3, uint256{0x5c}), *GovProf().recovery);
    BOOST_CHECK_EQUAL(to(RecoveryScriptPubKey(reserve), ScriptBytes(reserve)), invalid);
    const CScript pending = BuildRecoveryWitnessScript(PendingMetadata(fresh.meta, 0, uint256{0x77}, 5, uint256{0x5c}), *GovProf().recovery);
    BOOST_CHECK_EQUAL(to(RecoveryScriptPubKey(pending), ScriptBytes(pending)), invalid);
    // A disclosed non-template P2WSH claimant is fine.
    const CScript benign = CScript() << OP_2 << Bytes(33, 0x02) << Bytes(33, 0x03) << OP_2 << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL(to(RecoveryScriptPubKey(benign), ScriptBytes(benign)), "");
}

BOOST_AUTO_TEST_CASE(certificate_and_quorum_bind_the_exact_transaction)
{
    // Governance branch. The certificate hash
    // commits to the exact-transaction digest and the keyholders' Profile S
    // signatures sign the certificate hash, so a transaction changed after
    // they signed is not the transaction they authorized. The classical
    // signatures are made AFTER each change here, so they stay valid: what
    // rejects is the second lock.
    const HeldCoin coin = MakeHeldCoin(GovProf(), 56);
    BOOST_REQUIRE_EQUAL(Release(coin), "");

    const std::string unsigned_tx = errors::QSAVE_CLAIM_PQ_QUORUM_MISSING;
    const auto changed = [&](const std::function<void(CMutableTransaction&)>& change) {
        ReleaseSpec spec;
        spec.after_pq = change;
        const BuiltRelease r = BuildRelease(GovProf(), Pool(), coin, spec);
        BOOST_CHECK(ScriptsAccept(r.tx, {Spent(coin)}));
        return RunPool(GovProf(), r.tx, {Spent(coin)}, HEIGHT);
    };
    BOOST_CHECK_EQUAL(changed([](CMutableTransaction& m) { m.nLockTime = 7; }), unsigned_tx);
    BOOST_CHECK_EQUAL(changed([](CMutableTransaction& m) { m.vin[0].nSequence = 5; }), unsigned_tx);
    BOOST_CHECK_EQUAL(changed([](CMutableTransaction& m) { m.version = 1; }), unsigned_tx);

    // The certificate carriers have one valid chunk split.
    {
        ReleaseSpec spec;
        spec.omit_cert = true;
        spec.omit_auth = true;
        BuiltRelease r = BuildRelease(GovProf(), Pool(), coin, spec);
        CMutableTransaction tx = r.tx;
        AppendCarriers(tx, *GovProf().recovery, RecordKind::CLAIM_CERT, EncodeClaimCertificate(r.cert), 100);
        AppendCarriers(tx, *GovProf().recovery, RecordKind::POOL_AUTH, EncodePoolAuth(r.auth));
        BOOST_CHECK_EQUAL(RunPool(GovProf(), tx, {Spent(coin)}, HEIGHT), errors::QSAVE_CARRIER_LAYOUT_NONCANONICAL);
    }

    // The certificate binding covers every field of the certificate.
    ClaimCertificate a;
    a.evidence_class = 3;
    a.sources = {coin.source};
    ClaimCertificate b = a;
    BOOST_CHECK(ClaimCertificateBinding(a) == ClaimCertificateBinding(b));
    b.evidence_class = 2;
    BOOST_CHECK(ClaimCertificateBinding(a) != ClaimCertificateBinding(b));
    b = a;
    b.level = 1;
    BOOST_CHECK(ClaimCertificateBinding(a) != ClaimCertificateBinding(b));
    b = a;
    b.claim_hash = uint256{0x01};
    BOOST_CHECK(ClaimCertificateBinding(a) != ClaimCertificateBinding(b));
}

BOOST_AUTO_TEST_SUITE_END()
