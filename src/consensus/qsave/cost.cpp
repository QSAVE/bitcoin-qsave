// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: verifier-cost accounting implementation (the QSAVE protocol specification, "Cost Table"). This module
// only sums the profile's deterministic cost table; it performs no measurement.
// All resolution failures (unknown table key, claim_count outside the
// piecewise-surcharge ranges) return false so the caller maps them to
// qsave-unknown-profile-value / malformed-qsave-bundle. Cost is enforced BEFORE
// any proof verification runs.

#include <consensus/qsave/cost.h>

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/profile.h>

#include <cstdint>
#include <limits>

namespace QSAVE {

namespace {

//! Saturating-checked int64 addition. Returns false on overflow so a maliciously
//! crafted profile/bundle cannot wrap the accumulated cost below a ceiling
//! (consensus arithmetic must be exact, never undefined). A false result is
//! treated by the caller as an unresolvable cost (over-budget / malformed).
bool CheckedAdd(int64_t a, int64_t b, int64_t& out)
{
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) return false;
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) return false;
    out = a + b;
    return true;
}

//! Checked int64 multiply. The overflow test MUST run BEFORE the multiply:
//! computing `a * b` first and inspecting the result is signed-overflow UB the
//! compiler may assume cannot happen and elide the guard. This is
//! the portable CERT INT32-C pre-multiply division check, valid for both signs
//! and on every toolchain (no compiler builtin). Returns false on overflow.
bool CheckedMul(int64_t a, int64_t b, int64_t& out)
{
    if (a == 0 || b == 0) { out = 0; return true; }
    constexpr int64_t kMax = std::numeric_limits<int64_t>::max();
    constexpr int64_t kMin = std::numeric_limits<int64_t>::min();
    if (a > 0) {
        if (b > 0) { if (a > kMax / b) return false; }
        else       { if (b < kMin / a) return false; }
    } else {
        if (b > 0) { if (a < kMin / b) return false; }
        else       { if (a < kMax / b) return false; } // both negative
    }
    out = a * b;
    return true;
}

//! Locate the cost-table row for (verifier_id, proof_shape_id, aggregation_mode).
//! The QSAVE protocol specification keys the table on (proof_system_id, verifier_id, proof_shape_id,
//! aggregation_mode); the QSAVECostTableEntry stores the latter three (the
//! profile is already scoped per chain/proof-system), and the proof_system_id
//! component of the key is validated separately by the caller. Returns nullptr
//! when no matching row exists (caller maps to qsave-unknown-profile-value).
const QSAVECostTableEntry* FindCostTableEntry(const QSAVEProductionProfile& profile,
                                              const uint256& verifier_id,
                                              const uint256& proof_shape_id,
                                              AggregationMode aggregation_mode)
{
    for (const QSAVECostTableEntry& entry : profile.cost_table) {
        if (entry.verifier_id == verifier_id &&
            entry.proof_shape_id == proof_shape_id &&
            entry.aggregation_mode == aggregation_mode) {
            return &entry;
        }
    }
    return nullptr;
}

} // namespace

bool ComputedCostPerDescriptor(const QSAVEProofDescriptor& descriptor,
                               uint16_t proof_system_id,
                               const QSAVEProductionProfile& profile,
                               int64_t& cost_out)
{
    // The (proof_system_id, ...) key component must resolve to a profile-pinned
    // proof system; an unknown proof_system_id is not in the cost table.
    if (profile.FindProofSystem(proof_system_id) == nullptr) {
        return false;
    }

    const QSAVECostTableEntry* entry = FindCostTableEntry(
        profile, descriptor.verifier_id, descriptor.proof_shape_id, descriptor.aggregation_mode);
    if (entry == nullptr) {
        // (proof_system_id, verifier_id, proof_shape_id, aggregation_mode) not in
        // the cost table.
        return false;
    }

    // Resolve the piecewise surcharge by inclusive claim_count range. No
    // extrapolation: claim_count outside every range is invalid. The QSAVE protocol specification
    // additionally requires the surcharge ranges to contiguously cover
    // [1, CONSENSUS_MAX_QSAVE_INPUTS_PER_TX] with the top range's last bound equal
    // to that maximum; that structural table-shape invariant is a per-profile
    // property and MUST be validated once at profile load (ValidateAndFinalize
    // Profile in profile.cpp), not re-scanned per descriptor here. This on-path
    // lookup only enforces the "claim_count outside the table is invalid" rule
    //: it requires a covering range to exist and rejects otherwise. // QSAVE: coverage is a load-time invariant, validated in profile.cpp, not asserted here
    const uint32_t claim_count = descriptor.claim_count;
    int64_t surcharge = 0;
    bool surcharge_found = false;
    for (const QSAVECostTableEntry::SurchargeRange& range : entry->piecewise_surcharge) {
        if (claim_count >= range.first_claim_count && claim_count <= range.last_claim_count) {
            surcharge = range.surcharge;
            surcharge_found = true;
            break;
        }
    }
    if (!surcharge_found) {
        // claim_count == 0 (no covering range) or claim_count >
        // CONSENSUS_MAX_QSAVE_INPUTS_PER_TX (the top range last bound): outside
        // the table, no extrapolation permitted.
        return false;
    }

    // cost = fixed_cost + per_claim_cost * claim_count + surcharge, with checked
    // arithmetic (a forged/oversized profile entry must not wrap the cost).
    int64_t per_claim_total = 0;
    if (!CheckedMul(entry->per_claim_cost, static_cast<int64_t>(claim_count), per_claim_total)) {
        return false;
    }
    int64_t cost = 0;
    if (!CheckedAdd(entry->fixed_cost, per_claim_total, cost)) {
        return false;
    }
    if (!CheckedAdd(cost, surcharge, cost)) {
        return false;
    }

    cost_out = cost;
    return true;
}

bool ComputedCost(const QSAVEBundle& bundle,
                  const QSAVEProductionProfile& profile,
                  int64_t& cost_out)
{
    int64_t total = 0;
    for (const QSAVEProofDescriptor& descriptor : bundle.proof_descriptors) {
        int64_t descriptor_cost = 0;
        if (!ComputedCostPerDescriptor(descriptor, bundle.proof_system_id, profile, descriptor_cost)) {
            // cost_out left unspecified per the cost.h contract.
            return false;
        }
        if (!CheckedAdd(total, descriptor_cost, total)) {
            return false;
        }
    }
    cost_out = total;
    return true;
}

} // namespace QSAVE
