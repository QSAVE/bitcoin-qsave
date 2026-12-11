// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE integration: release from recovery by seed proof, AT THE RECOVERY
// PROOF INTERFACE (recovery/routes/seed_release.h).
//
// Two real proofs are made (minutes). Not a release through a node: the
// release record carrier cannot hold a proof.

#include <consensus/qsave/recovery/routes/route_iface.h>
#include <consensus/qsave/recovery/routes/seed_release.h>
#include <consensus/qsave/seedproof/seedproof_adapter.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <consensus/qsave/verifier_iface.h>
#include <random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <vector>

using namespace QSAVE;
using namespace QSAVE::seedproof::unified;

namespace {

using Bytes = std::vector<unsigned char>;

// BIP39 seed of the public test mnemonic ("abandon ... about", no passphrase).
const char* const TEST_SEED_HEX =
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
    "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

// The QD4 record format: P2WPKH, regtest, single record, QD4-POK-v2.
std::array<uint8_t, 16> Header(uint32_t index)
{
    std::array<uint8_t, 16> h{'Q', 'D', '4', 0x01, 0x41, 0x03, 0x02, 0x01};
    const uint64_t loc = (uint64_t{0x02} << 56) | (uint64_t{index} << 8);
    for (int i = 0; i < 8; ++i) h[8 + i] = static_cast<uint8_t>(loc >> (8 * (7 - i)));
    return h;
}

std::array<uint8_t, 32> Arr(const uint256& v)
{
    std::array<uint8_t, 32> a;
    std::copy(v.begin(), v.end(), a.begin());
    return a;
}

//! Prove for address `index` and `amount` with the proof bound to `adapter_ppih`
//! (the value the node's adapter is handed as proof_public_inputs_hash).
//! Returns Cx || wire, and the public inputs.
Bytes Prove(const Bytes& seed, uint32_t index, uint64_t amount, const uint256& adapter_ppih, UnifiedSeedPublicInputs& pub)
{
    const auto hdr = Header(index);
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdr, 0, amount, Arr(SeedProofBindingDigest(adapter_ppih)), pub));
    std::array<uint8_t, 32> entropy;
    GetStrongRandBytes(entropy);
    const UnifiedSeedProofResult res = ProveUnifiedSeedStark(seed, pub, entropy);
    BOOST_REQUIRE_MESSAGE(res.ok, res.error);
    Bytes out(pub.cx.begin(), pub.cx.end());
    const Bytes wire = WrapUnifiedProofForConsensus(hdr, 0, res.proof);
    out.insert(out.end(), wire.begin(), wire.end());
    return out;
}

recovery::RecoveryProofInputs Inputs(const Bytes& source_script, int64_t source_amount, const uint256& message, const Bytes& artifact)
{
    recovery::RecoveryProofInputs in;
    in.verifier_id = recovery::SeedReleaseVerifierId();
    in.route_number = 2;
    recovery::RecoveryProofItem item;
    recovery::SourceDescriptor src;
    src.script_pub_key = source_script;
    src.amount = source_amount;
    item.sources.push_back(src);
    item.item_message = message;
    in.items.push_back(item);
    in.tx_digest = uint256{7};
    in.message = message;
    in.proof = artifact;
    return in;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_integration_seed_release_tests, RegTestingSetup)

BOOST_AUTO_TEST_CASE(release_by_seed_proof_at_the_interface)
{
    static const QSAVEUnifiedSeedProofVerifier regtest_verifier{0x03};
    RegisterQSAVEVerifier(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId(), &regtest_verifier);
    const recovery::SeedProofReleaseVerifier verifier;

    const Bytes seed = ParseHex(TEST_SEED_HEX);
    const int64_t amount = 100'000'000;
    const uint256 message{0x51};       // stands for the release message of one exact transaction
    const uint256 other_message{0x52};

    // The owner of address X (index 0) proves for a release.
    UnifiedSeedPublicInputs pub_x;
    const Bytes artifact = Prove(seed, 0, amount, recovery::SeedReleaseBinding(message), pub_x);
    const Bytes script_x(pub_x.spent_script_pub_key.begin(), pub_x.spent_script_pub_key.end());
    // Address Y (index 1): its script, with no proof made for it.
    UnifiedSeedPublicInputs pub_y;
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, Header(1), 0, amount, Arr(uint256{1}), pub_y));
    const Bytes script_y(pub_y.spent_script_pub_key.begin(), pub_y.spent_script_pub_key.end());
    BOOST_REQUIRE(script_x != script_y);

    BOOST_CHECK(verifier.CheckStructure(Inputs(script_x, amount, message, artifact)));
    BOOST_CHECK(verifier.Verify(Inputs(script_x, amount, message, artifact)));

    int refused{0};
    const auto no = [&](const recovery::RecoveryProofInputs& in) {
        BOOST_CHECK(!verifier.Verify(in));
        ++refused;
    };
    // The seed holder for X cannot release a coin that came from Y: the source
    // script is what consensus recorded for the item, and the proof is for X.
    no(Inputs(script_y, amount, message, artifact));
    // ... nor by naming Y's commitment in front of X's proof.
    {
        Bytes swapped = artifact;
        std::copy(pub_y.cx.begin(), pub_y.cx.end(), swapped.begin());
        no(Inputs(script_x, amount, message, swapped));
        no(Inputs(script_y, amount, message, swapped));
    }
    no(Inputs(script_x, amount + 1, message, artifact));  // another source amount
    no(Inputs(script_x, amount, other_message, artifact)); // another release transaction
    {
        recovery::RecoveryProofInputs in = Inputs(script_x, amount, message, artifact);
        in.items[0].sources.push_back(in.items[0].sources[0]); // a recovery output that swept two sources
        no(in);
        in = Inputs(script_x, amount, message, artifact);
        in.items.push_back(in.items[0]);
        no(in);
        in = Inputs(script_x, amount, message, artifact);
        in.items[0].item_message = other_message;
        no(in);
        in = Inputs(script_x, amount, message, artifact);
        in.verifier_id = uint256{9};
        no(in);
        in = Inputs(script_x, amount, message, artifact);
        in.tx_digest = uint256{};
        no(in);
        in = Inputs(script_x, amount, message, artifact);
        in.interface_version = 2;
        no(in);
    }
    {
        Bytes cut = artifact;
        cut.pop_back();
        no(Inputs(script_x, amount, message, cut));
        no(Inputs(script_x, amount, message, Bytes(artifact.begin(), artifact.begin() + 40)));
        no(Inputs(script_x, amount, message, Bytes{}));
        Bytes flipped = artifact;
        flipped[flipped.size() / 2] ^= 0x01;
        no(Inputs(script_x, amount, message, flipped));
        Bytes other_network = artifact; // the record's network byte (header core byte 5)
        other_network[32 + 5] = 0x02;
        no(Inputs(script_x, amount, message, other_network));
    }

    // A proof made for a DIRECT SPEND, replayed as a release. The spend-side
    // adapter binds the proof to the descriptor's public inputs hash P. Take
    // the case most favourable to a replay: P is the very 32 bytes of the
    // release message. The release binds another value (tagged), so it fails.
    UnifiedSeedPublicInputs pub_spend;
    const Bytes spend_artifact = Prove(seed, 0, amount, message, pub_spend);
    no(Inputs(script_x, amount, message, spend_artifact));
    // That proof is a valid spend proof for P = message ...
    const auto as_spend = [&](const Bytes& art, const uint256& ppih) {
        const Bytes wire(art.begin() + 32, art.end());
        QSAVEProofVerifyInputs in;
        in.proof_bytes = &wire;
        in.proof_public_inputs_hash = ppih;
        in.spent_scriptpubkeys = {script_x};
        in.spent_amounts = {amount};
        in.expected_commitments = {uint256{std::span<const unsigned char>{art}.first(32)}};
        in.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};
        return regtest_verifier.Verify(in);
    };
    BOOST_CHECK(as_spend(spend_artifact, message));
    // ... and the reverse: the RELEASE proof replayed as a spend whose public
    // inputs hash is the release message is refused.
    BOOST_CHECK(!as_spend(artifact, message));
    ++refused;
    BOOST_TEST_MESSAGE("seed-proof release at the interface: 1 accepted, " << refused << " refused");
}

// The artifact's length cap follows the family of the
// source script the node recorded. A Taproot source admits the 2^17 shape's
// cap; a source of the 2^16 families does not. Structure only: no proof is
// made here, and bytes that pass this check are refused by Verify.
BOOST_AUTO_TEST_CASE(release_artifact_cap_per_family)
{
    const recovery::SeedProofReleaseVerifier verifier;
    const uint256 message{9};
    Bytes p2tr{0x51, 0x20};
    p2tr.resize(34, 0x33);
    Bytes p2wpkh{0x00, 0x14};
    p2wpkh.resize(22, 0x44);
    const size_t prefix = recovery::SEED_RELEASE_COMMITMENT_BYTES + QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES;
    BOOST_CHECK_EQUAL(UNIFIED_MAX_PROOF_BYTES_P2TR, 326548U);
    BOOST_CHECK_EQUAL(UNIFIED_MAX_PROOF_BYTES, 317332U);
    BOOST_CHECK(verifier.CheckStructure(Inputs(p2tr, 5000, message, Bytes(prefix + UNIFIED_MAX_PROOF_BYTES_P2TR))));
    BOOST_CHECK(!verifier.CheckStructure(Inputs(p2tr, 5000, message, Bytes(prefix + UNIFIED_MAX_PROOF_BYTES_P2TR + 1))));
    BOOST_CHECK(verifier.CheckStructure(Inputs(p2wpkh, 5000, message, Bytes(prefix + UNIFIED_MAX_PROOF_BYTES))));
    BOOST_CHECK(!verifier.CheckStructure(Inputs(p2wpkh, 5000, message, Bytes(prefix + UNIFIED_MAX_PROOF_BYTES + 1))));
    // Zero bytes of the right length are not a proof for either.
    BOOST_CHECK(!verifier.Verify(Inputs(p2tr, 5000, message, Bytes(prefix + UNIFIED_MAX_PROOF_BYTES_P2TR))));
    BOOST_CHECK(!verifier.Verify(Inputs(p2wpkh, 5000, message, Bytes(prefix + UNIFIED_MAX_PROOF_BYTES))));
}

BOOST_AUTO_TEST_SUITE_END()
