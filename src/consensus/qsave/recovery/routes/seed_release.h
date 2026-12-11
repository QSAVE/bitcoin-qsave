// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE integration: release from recovery by seed proof (route 2, the
// release-proved route).
//
// On a direct spend the commitment Cx is named by the spender and compared
// with nothing: what authorises is clause 2 of the statement, that the same
// seed derives the key of the spent script. A release is built the same way.
//
//   - The proof's public spent script is the ORIGINAL SOURCE script of the
//     recovery item, and its public amount the source amount. Both are fields
//     of the item's source descriptor. Consensus binds that descriptor to the
//     recovery output being spent: at entry the node built the descriptors
//     from the outputs actually spent (recovery/redirect.cpp) and required
//     the recovery output's script to be the template carrying their hash and
//     the recovery id; at release the descriptors carried by the release
//     record must hash to the value in the SPENT script
//     (recovery/release.cpp, qsave-release-source-uncovered) and reproduce
//     its recovery id.
//   - The exact release transaction is bound through the proof's public
//     inputs hash: TaggedHash("QSAVE/v1/seedproof-release", release message),
//     and the release message commits to the exact-transaction digest. The
//     tag separates a release proof from a spend proof.
//   - No expected commitment: the seed proof stands with no
//     registration, and the node compares the Cx a releaser names with
//     nothing. The artifact is Cx (32 bytes) followed by the proof in its
//     wire form; Cx is a public input of the proof.
//   - One item with one source, or nothing: a recovery output that swept
//     several sources cannot be released by the seed of one of them.

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_ROUTES_SEED_RELEASE_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_ROUTES_SEED_RELEASE_H

#include <consensus/qsave/recovery/routes/route_iface.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

class CChainParams;

namespace QSAVE {
struct QSAVEProductionProfile;

namespace recovery {

inline constexpr size_t SEED_RELEASE_COMMITMENT_BYTES = 32;

//! The verifier id the recovery profile pins for route 2 when the profile has
//! the seed lanes: a tagged hash of the unified seed-proof verifier's id (so
//! it changes with the proof format).
uint256 SeedReleaseVerifierId();

//! What the proof binds for a release: TaggedHash("QSAVE/v1/seedproof-release", message).
uint256 SeedReleaseBinding(const uint256& release_message);

class SeedProofReleaseVerifier final : public IRecoveryProofVerifier
{
public:
    bool CheckStructure(const RecoveryProofInputs& inputs) const override;
    bool Verify(const RecoveryProofInputs& inputs) const override;
};

//! What a release by seed proof of the source script `source_script` is
//! charged: the cost row of that script family's proof shape, the row a spend
//! of the same family is charged (profile.h SEED_LANE_PROOF_COST_*), for one
//! claim. The verifier does the same work for a release as for a spend, so the
//! release counts the same against the per-transaction and per-block
//! ceilings. nullopt: the script is of no seed-proof family, or the profile
//! has no row for its shape.
std::optional<int64_t> SeedReleaseProofCost(const QSAVEProductionProfile& profile,
                                            const std::vector<unsigned char>& source_script);

//! True iff `profile` has the seed lanes (profile.h SEED_LANE_PROOF_SYSTEM_ID_*).
bool ProfileHasSeedLane(const QSAVEProductionProfile& profile);

//! Startup: if the loaded profile has the seed lanes, register the verifier
//! under SeedReleaseVerifierId in the recovery proof verifier registry.
bool RegisterSeedProofReleaseVerifier(const CChainParams& params);

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_ROUTES_SEED_RELEASE_H
