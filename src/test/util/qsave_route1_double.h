// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// TEST ONLY: a route-1 verifier double for the recovery unit tests. Not
// compiled into bitcoind, the consensus library or the kernel library;
// registered from a test fixture only (qsave_recovery_doubles.h). Its proof of
// knowledge is a public stand-in: it proves nothing about an owner. What the
// tests use it for is the binding structure described below.
//
// QSAVE protective recovery: route 1 — pre-committed QD4 authority.
// A holder who registered a QD4 authority
// before advance registration ends releases by presenting the QD4 recovery
// use-authorization, which binds action=recovery, the QD4 record hash, the
// asset hash, the exact destination, a release-derived nonce, and the
// policy id to the committed authority.
//
// Artifact layout (v1): authority_commitment(32) || asset_hash(32) ||
// qd4_record_hash(32) || pok(32).
//
// Verification recomputes the nonce from the release message (stateless,
// destination-bound — no verifier-supplied challenge state), rebuilds the
// deterministic-CBOR use context, hashes it to the
// use_authorization_message, and checks the proof of knowledge against the
// carried authority commitment.
//
// CONFORMANCE DELTAS (regtest-only):
//   * the proof of knowledge is the fixture-conformant regtest mock
//     (an embedded regtest secret stands in for QD4-POK-v1); a real POK
//     verifier can replace it without changing the artifact shape;
//   * the REGISTRATION of the commitment before advance registration ends
//     and its on-chain ANCHOR
//     are not re-verified here — the route interface has no chain access, so
//     the anchor/registration proof is a documented gap, not a faked check.
// What IS real and enforced: the full binding structure (destination,
// nonce, record, asset, policy) into the authorization message.

#ifndef BITCOIN_TEST_UTIL_QSAVE_ROUTE1_DOUBLE_H
#define BITCOIN_TEST_UTIL_QSAVE_ROUTE1_DOUBLE_H

#include <consensus/qsave/recovery/routes/route_iface.h>
#include <uint256.h>

#include <vector>

namespace qsave_test {
using QSAVE::recovery::IRecoveryProofVerifier;
using QSAVE::recovery::RecoveryProofInputs;

//! Route 1 verifier. Registered by qsave_test::RegisterRecoveryDoubles (a test fixture)
//! under the verifier id the profile pins for route 1. Single-item: it
//! rejects a transaction with more than one release item.
class Route1Double final : public IRecoveryProofVerifier
{
public:
    bool CheckStructure(const RecoveryProofInputs& inputs) const override;
    bool Verify(const RecoveryProofInputs& inputs) const override;
};

//! The release-derived nonce (stateless, destination-bound).
uint256 Route1Nonce(const uint256& release_message);

//! The use_authorization_message for the recovery action, from the
//! carried record/asset hashes, the release destination, the derived nonce,
//! and the profile policy id. Shared by the verifier and the test builder so
//! both agree on the deterministic-CBOR construction.
uint256 Route1UseAuthorizationMessage(const uint256& qd4_record_hash,
                                      const uint256& asset_hash,
                                      const std::vector<unsigned char>& destination_spk,
                                      const uint256& nonce,
                                      const uint256& policy_id);

//! Builder-side (tests): the 128-byte route-1 artifact for a release message
//! under the double's public stand-in for the proof of knowledge.
std::vector<unsigned char> BuildRoute1DoubleArtifact(const uint256& authority_commitment,
                                                   const uint256& asset_hash,
                                                   const uint256& qd4_record_hash,
                                                   const uint256& release_message,
                                                   const std::vector<unsigned char>& destination_spk,
                                                   const uint256& policy_id);

} // namespace qsave_test

#endif // BITCOIN_TEST_UTIL_QSAVE_ROUTE1_DOUBLE_H
