// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: verifier-cost accounting (the QSAVE protocol specification, "Cost Table"). computed_cost is enforced
// BEFORE any proof verification runs. Costs are
// abstract QSAVE_VERIFY_COST_UNITS derived from benchmarked verifier work; this
// module only sums the profile's deterministic cost table, it does not measure.

#ifndef BITCOIN_CONSENSUS_QSAVE_COST_H
#define BITCOIN_CONSENSUS_QSAVE_COST_H

#include <cstdint>

namespace QSAVE {

struct QSAVEBundle;           // bundle.h
struct QSAVEProofDescriptor;  // bundle.h
struct QSAVEProductionProfile; // profile.h

//! computed_cost_per_descriptor(d) (the QSAVE protocol specification, "Cost Table"):
//!   fixed_cost + per_claim_cost * d.claim_count + piecewise_surcharge[...].
//! Returns false if (proof_system_id, verifier_id, proof_shape_id,
//! aggregation_mode) is not in the table, or d.claim_count falls outside the
//! piecewise-surcharge ranges (no extrapolation permitted); the caller maps a
//! false result to qsave-unknown-profile-value / malformed-qsave-bundle.
bool ComputedCostPerDescriptor(const QSAVEProofDescriptor& descriptor,
                              uint16_t proof_system_id,
                              const QSAVEProductionProfile& profile,
                              int64_t& cost_out);

//! computed_cost(bundle) = sum over descriptors of ComputedCostPerDescriptor.
//! Returns false (with cost_out unspecified) if any descriptor cost cannot be
//! resolved per the rule above.
bool ComputedCost(const QSAVEBundle& bundle,
                 const QSAVEProductionProfile& profile,
                 int64_t& cost_out);

} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_COST_H
