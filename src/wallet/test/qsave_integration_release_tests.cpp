// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE integration: a release from recovery by the registered
// factor, AT THE RECOVERY PROOF INTERFACE. The anchor index supplies the
// expected commitment; the verifier checks the factor against the source
// script and the release message.
//
// This is not a release through a node. The release record carrier that
// exists (recovery/record.cpp, 8 chunks of 400 bytes) cannot hold an SLH-DSA
// signature.
//
// SLH-DSA-SHA2-128s is this test's choice; the parameter set is not decided.

#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/lane.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <crypto/slhdsa.h>
#include <primitives/block.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <vector>

using namespace QSAVE;
using namespace QSAVE::registered;
using namespace wallet::qsave::qd5;

namespace {

using Bytes = std::vector<unsigned char>;

// BIP39 test vector (24 words, passphrase "TREZOR"), as in qsave_registered_spend_tests. Published; not a wallet.
const char* const TEST_WALLET_SEED_HEX =
    "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
    "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8";

constexpr int CUTOFF = 10;

struct MemoryStore final : AnchorStore {
    std::optional<Anchor> ReadAnchor(const uint256&) const override { return std::nullopt; }
};

struct ReleaseSetup : RegTestingSetup {
    ~ReleaseSetup() { SetActiveRegistry(ChainType::REGTEST, nullptr); }
};

CBlock BlockWithRecord(const Bytes& record)
{
    CBlock b;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.emplace_back(50, CScript() << OP_TRUE);
    cb.vout.emplace_back(0, qsave_registered_test::RecordScript(record));
    b.vtx.push_back(MakeTransactionRef(cb));
    return b;
}

Registration Make(const Bytes& seed, uint32_t index)
{
    Registration r;
    BOOST_REQUIRE(BuildRegistration(seed, RegistrationRequest{slhdsa::ParamSet::SHA2_128S, PROFILE_S_SUGGESTED_AUTHORITY_PROFILE, 0x41,
                                                              /*network=*/3, /*family=*/0x02, 0, 0, index, 0}, r));
    return r;
}

Bytes FactorFor(const RegistryEntry& e, const Registration& r, const uint256& message)
{
    const Hash32 am = AuthorizationMessage(e.factor_id, e.factor_version, std::span<const unsigned char>{message.begin(), 32});
    Bytes sig;
    BOOST_REQUIRE(SignAuthorization(slhdsa::ParamSet::SHA2_128S, r.key.sk, am, {}, sig));
    return EncodeFactor(r.record, r.commitment_blind, r.bip322_full_signature, r.key.pk, sig);
}

recovery::RecoveryProofInputs Inputs(const uint256& verifier_id, const Registration& source, const uint256& expected,
                                     const uint256& message, const Bytes& factor)
{
    recovery::RecoveryProofInputs in;
    in.verifier_id = verifier_id;
    in.route_number = 1;
    recovery::RecoveryProofItem item;
    recovery::SourceDescriptor src;
    src.script_pub_key = source.script_pub_key;
    src.amount = 1000;
    item.sources.push_back(src);
    item.expected_commitment = expected;
    item.item_message = message;
    in.items.push_back(item);
    in.tx_digest = uint256{7};
    in.message = message;
    in.proof = factor;
    return in;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_integration_release_tests, ReleaseSetup)

BOOST_AUTO_TEST_CASE(release_by_the_registered_factor_at_the_interface)
{
    const Bytes seed = ParseHex(TEST_WALLET_SEED_HEX);
    const auto registry = std::make_shared<const Registry>(qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, CUTOFF));
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, registry));
    BOOST_REQUIRE(RegisterLaneReleaseVerifier(ChainType::REGTEST));
    const uint256 vid = LaneReleaseVerifierId(registry->hash);
    const recovery::IRecoveryProofVerifier* verifier = recovery::GetRecoveryProofVerifier(vid);
    BOOST_REQUIRE(verifier != nullptr);
    const RegistryEntry& entry = *registry->Find(PROFILE_S_SUGGESTED_AUTHORITY_PROFILE);

    const Registration owner = Make(seed, 0);
    const Registration other = Make(seed, 1);
    const Registration unmined = Make(seed, 2);
    const uint256 root{std::span<const unsigned char>{owner.leaf_hash}};

    // The index: the owner's record at height 5, another's at height 6.
    const MemoryStore store;
    AnchorIndex anchors{store};
    BOOST_CHECK_EQUAL(anchors.ConnectBlock(BlockWithRecord(owner.record), 5, *registry), 1U);
    BOOST_CHECK_EQUAL(anchors.ConnectBlock(BlockWithRecord(other.record), 6, *registry), 1U);
    const LaneContext ctx{registry, &anchors};

    const uint256 message{0x51};       // stands for the release message of one exact transaction
    const uint256 other_message{0x52}; // and for that of another
    const Bytes factor = FactorFor(entry, owner, message);

    // ---- Phase A: the expected commitment comes from the index and nowhere else.
    BOOST_CHECK(ExpectedCommitmentForRelease(ctx, factor, /*release_height=*/30) == root);
    BOOST_CHECK(ExpectedCommitmentForRelease(ctx, factor, 6) == root);
    BOOST_CHECK(ExpectedCommitmentForRelease(ctx, factor, 5).IsNull());  // the anchor is not below the release
    BOOST_CHECK(ExpectedCommitmentForRelease(ctx, FactorFor(entry, unmined, message), 30).IsNull()); // never mined
    BOOST_CHECK(ExpectedCommitmentForRelease(ctx, Bytes{0x01, 0x02}, 30).IsNull());                  // no framed record
    BOOST_CHECK(ExpectedCommitmentForRelease(ctx, Bytes{}, 30).IsNull());
    {
        // A registry under which advance registration ends below the anchor's height: the record is not a factor under it.
        const auto early = std::make_shared<const Registry>(qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, 4));
        BOOST_CHECK(ExpectedCommitmentForRelease(LaneContext{early, &anchors}, factor, 30).IsNull());
        BOOST_CHECK(ExpectedCommitmentForRelease(LaneContext{nullptr, &anchors}, factor, 30).IsNull());
        BOOST_CHECK(ExpectedCommitmentForRelease(LaneContext{registry, nullptr}, factor, 30).IsNull());
    }

    // ---- The verifier: accepted with the right factor, source, message and commitment.
    BOOST_CHECK(verifier->CheckStructure(Inputs(vid, owner, root, message, factor)));
    BOOST_CHECK(verifier->Verify(Inputs(vid, owner, root, message, factor)));
    // No expected commitment (the index holds no anchor): refused by the
    // structure check already, which is the part the mempool re-runs after a
    // reorganisation.
    BOOST_CHECK(!verifier->CheckStructure(Inputs(vid, owner, uint256{}, message, factor)));

    // ---- And refused otherwise. Each line changes one thing.
    int refused{0};
    const auto no = [&](const recovery::RecoveryProofInputs& in) {
        BOOST_CHECK(!verifier->Verify(in));
        ++refused;
    };
    no(Inputs(vid, owner, uint256{}, message, factor));                                  // the node holds no commitment
    no(Inputs(vid, owner, uint256{std::span<const unsigned char>{other.leaf_hash}}, message, factor)); // another record's commitment
    no(Inputs(vid, owner, root, other_message, factor));                                 // the factor signs another transaction
    no(Inputs(vid, other, root, message, factor));                                       // the source is another script
    no(Inputs(vid, owner, root, message, FactorFor(entry, other, message)));             // another registration's whole factor
    no(Inputs(uint256{9}, owner, root, message, factor));                                // another verifier id
    {
        Bytes cut = factor;
        cut.pop_back();
        no(Inputs(vid, owner, root, message, cut));
        Bytes more = factor;
        more.push_back(0);
        no(Inputs(vid, owner, root, message, more));
        no(Inputs(vid, owner, root, message, Bytes{}));
        Bytes flipped = factor;
        flipped[flipped.size() - 100] ^= 0x01; // in the signature
        no(Inputs(vid, owner, root, message, flipped));
    }
    {
        // The owner's record and proof with another key and its valid signature.
        const Hash32 am = AuthorizationMessage(entry.factor_id, entry.factor_version, std::span<const unsigned char>{message.begin(), 32});
        Bytes sig;
        BOOST_REQUIRE(SignAuthorization(slhdsa::ParamSet::SHA2_128S, other.key.sk, am, {}, sig));
        no(Inputs(vid, owner, root, message, EncodeFactor(owner.record, owner.commitment_blind, owner.bip322_full_signature, other.key.pk, sig)));
    }
    {
        recovery::RecoveryProofInputs two_items = Inputs(vid, owner, root, message, factor);
        two_items.items.push_back(two_items.items[0]);
        no(two_items);
        recovery::RecoveryProofInputs two_sources = Inputs(vid, owner, root, message, factor);
        two_sources.items[0].sources.push_back(two_sources.items[0].sources[0]);
        no(two_sources);
        recovery::RecoveryProofInputs no_sources = Inputs(vid, owner, root, message, factor);
        no_sources.items[0].sources.clear();
        no(no_sources);
        recovery::RecoveryProofInputs aggregate = Inputs(vid, owner, root, message, factor);
        aggregate.items[0].item_message = other_message; // the message is not the item's
        no(aggregate);
        recovery::RecoveryProofInputs version = Inputs(vid, owner, root, message, factor);
        version.interface_version = 2;
        no(version);
        recovery::RecoveryProofInputs no_digest = Inputs(vid, owner, root, message, factor);
        no_digest.tx_digest = uint256{};
        no(no_digest);
    }
    BOOST_TEST_MESSAGE("release at the interface: 1 accepted, " << refused << " refused");
}

BOOST_AUTO_TEST_SUITE_END()
