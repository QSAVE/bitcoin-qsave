// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: canonical output-template battery,
// incl. the attacker-keys rejection: a script whose ten
// keys are NOT the profile's pinned groups must never be recognized, no
// matter how perfectly it matches the template shape.

#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/template.h>
#include <script/script.h>
#include <test/util/qsave_recovery_doubles.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <limits>

using namespace QSAVE::recovery;
using QSAVE::QSAVEProductionProfile;

namespace {

struct QSAVETemplateSetup : BasicTestingSetup {
    qsave_test::RecoveryDoublesScope doubles;
};

const QSAVEProductionProfile& Prof()
{
    static const std::optional<QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, std::numeric_limits<int>::max());
    BOOST_REQUIRE(profile.has_value() && profile->recovery.has_value());
    return *profile;
}

RecoveryScriptMetadata Meta()
{
    RecoveryScriptMetadata meta;
    meta.network_id = Prof().network_id;
    meta.activation_id = Prof().activation_id;
    meta.recovery_profile_id = Prof().recovery->recovery_profile_id;
    meta.recovery_policy_id = Prof().recovery->recovery_policy_id;
    meta.recovery_id = uint256{42};
    meta.source_set_hash = uint256{43};
    return meta;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_recovery_template_tests, QSAVETemplateSetup)

BOOST_AUTO_TEST_CASE(build_is_deterministic_and_parses_back)
{
    const CScript a = BuildRecoveryWitnessScript(Meta(), *Prof().recovery);
    const CScript b = BuildRecoveryWitnessScript(Meta(), *Prof().recovery);
    BOOST_CHECK(a == b);

    const std::vector<unsigned char> bytes(a.begin(), a.end());
    const std::optional<RecoveryScriptMetadata> parsed =
        ParseRecoveryWitnessScript(bytes, *Prof().recovery);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(parsed->recovery_id == Meta().recovery_id);
    BOOST_CHECK(parsed->source_set_hash == Meta().source_set_hash);
    BOOST_CHECK(parsed->network_id == Meta().network_id);
    BOOST_CHECK_EQUAL(parsed->record_version, 2);

    // Distinct metadata -> distinct script hash (instance-specific).
    RecoveryScriptMetadata other = Meta();
    other.recovery_id = uint256{99};
    const CScript c = BuildRecoveryWitnessScript(other, *Prof().recovery);
    BOOST_CHECK(!(a == c));
    BOOST_CHECK(!(RecoveryScriptPubKey(a) == RecoveryScriptPubKey(c)));
}

BOOST_AUTO_TEST_CASE(p2wsh_wrap_shape)
{
    const CScript witness = BuildRecoveryWitnessScript(Meta(), *Prof().recovery);
    const CScript spk = RecoveryScriptPubKey(witness);
    BOOST_CHECK_EQUAL(spk.size(), 34U); // OP_0 PUSH32
    BOOST_CHECK_EQUAL(spk[0], OP_0);
    BOOST_CHECK_EQUAL(spk[1], 0x20);
}

BOOST_AUTO_TEST_CASE(attacker_keys_rejected)
{
    // A profile whose ten keys are attacker-substituted produces a script of
    // the exact same SHAPE; recognition under the REAL profile must fail on
    // the key bytes (the "threshold groups MUST NOT be able to make an
    // arbitrary script recognized" BIP rule).
    QSAVERecoveryProfile forged = *Prof().recovery;
    std::swap(forged.control.groups[0].members[0], forged.control.groups[0].members[1]);
    const CScript forged_script = BuildRecoveryWitnessScript(Meta(), forged);
    const std::vector<unsigned char> bytes(forged_script.begin(), forged_script.end());
    BOOST_CHECK(!ParseRecoveryWitnessScript(bytes, *Prof().recovery).has_value());
    // ...and the same bytes parse fine under the forged profile itself,
    // proving the rejection above was the key binding, not the shape.
    BOOST_CHECK(ParseRecoveryWitnessScript(bytes, forged).has_value());
}

BOOST_AUTO_TEST_CASE(single_byte_mutation_sweep)
{
    const RecoveryScriptMetadata original = Meta();
    const CScript script = BuildRecoveryWitnessScript(original, *Prof().recovery);
    const std::vector<unsigned char> bytes(script.begin(), script.end());
    const std::vector<unsigned char> original_enc = [&] {
        return std::vector<unsigned char>(script.begin(), script.end());
    }();

    // Byte layout: three push-pair groups, one single push, then the two limbs. The metadata
    // PUSH BODIES are instance data — mutating one legitimately parses as a
    // DIFFERENT instance (with a different P2WSH hash; entry/release
    // validation pins those fields against the profile and record). Every
    // structural byte — push prefixes, drops, IF/ELSE grammar, and all ten
    // group keys — must make recognition fail outright.
    // Group sizes: [1+2 +1+32 +1] = 37, two of [1+32 +1+32 +1] = 67, then
    // [1+32 +1] = 34 (source_set_hash OP_DROP).
    const size_t structure_from = 37 + 2 * 67 + 34; // first byte of OP_IF
    BOOST_REQUIRE_EQUAL(bytes[structure_from], static_cast<unsigned char>(OP_IF));

    for (size_t i = 0; i < bytes.size(); ++i) {
        std::vector<unsigned char> mutated = bytes;
        mutated[i] ^= 0x01;
        const auto parsed = ParseRecoveryWitnessScript(mutated, *Prof().recovery);
        if (i >= structure_from) {
            BOOST_CHECK_MESSAGE(!parsed.has_value(),
                                "structural mutation at byte " << i << " unexpectedly parsed");
            continue;
        }
        if (parsed.has_value()) {
            // A parsed mutation is a different instance: never the original
            // metadata, and always canonically re-buildable to the mutated
            // bytes (no second template maps to one instance).
            const CScript rebuilt = BuildRecoveryWitnessScript(*parsed, *Prof().recovery);
            BOOST_CHECK(std::vector<unsigned char>(rebuilt.begin(), rebuilt.end()) == mutated);
            const bool same_meta = parsed->record_version == original.record_version &&
                                   parsed->network_id == original.network_id &&
                                   parsed->activation_id == original.activation_id &&
                                   parsed->recovery_profile_id == original.recovery_profile_id &&
                                   parsed->recovery_policy_id == original.recovery_policy_id &&
                                   parsed->recovery_id == original.recovery_id &&
                                   parsed->source_set_hash == original.source_set_hash;
            BOOST_CHECK_MESSAGE(!same_meta, "mutation at byte " << i << " parsed as the SAME instance");
        }
    }
    // Truncation / extension never parse.
    std::vector<unsigned char> truncated(bytes.begin(), bytes.end() - 1);
    BOOST_CHECK(!ParseRecoveryWitnessScript(truncated, *Prof().recovery).has_value());
    std::vector<unsigned char> extended = bytes;
    extended.push_back(OP_NOP);
    BOOST_CHECK(!ParseRecoveryWitnessScript(extended, *Prof().recovery).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
