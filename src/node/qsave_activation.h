// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE activation.
//
// THE ONE place that decides which QSAVE stage applies to a block. Every
// consensus, policy, mining, RPC and wallet gate asks this function; none
// compares a height with the chain parameters itself.
//
// The answer is a function of the block's height and its ancestors only.
// Nothing is stored, so a reorganization needs no rollback: each block is
// judged by its own chain. Design and open questions:
// doc/qsave/activation-design-note.md.

#ifndef BITCOIN_NODE_QSAVE_ACTIVATION_H
#define BITCOIN_NODE_QSAVE_ACTIVATION_H

#include <consensus/params.h>
#include <consensus/qsave/verify.h> // QSAVE::DeploymentState

#include <string>

class CBlockIndex;
class VersionBitsCache;

namespace node {

//! Where a chain stands, for reporting (getqsaveinfo). Not a consensus input
//! beyond what `stage` already says.
enum class QSAVEActivationStatus {
    NO_PROFILE,    //!< no QSAVE profile is loaded: nothing applies
    FLAG_HEIGHT,   //!< mode FLAG_HEIGHT: heights apply unconditionally
    UNDECIDED,     //!< mode SIGNALLED, next block is below the optional height
    ACTIVATED,     //!< mode SIGNALLED, this chain locked in in time
    FAILED,        //!< mode SIGNALLED, this chain did not lock in in time
};

struct QSAVEActivation {
    QSAVE::DeploymentState stage;
    QSAVEActivationStatus status{QSAVEActivationStatus::NO_PROFILE};
};

//! The stage for the block that FOLLOWS `pindexPrev` (nullptr: the genesis
//! block). `profile_loaded` is whether a QSAVE profile is loaded for the chain;
//! without one nothing applies, whatever the parameters say.
QSAVEActivation QSAVEActivationAfter(const CBlockIndex* pindexPrev,
                                     const Consensus::Params& consensus,
                                     VersionBitsCache& versionbitscache,
                                     bool profile_loaded);

//! Shorthand for QSAVEActivationAfter(...).stage.
QSAVE::DeploymentState QSAVEStageAfter(const CBlockIndex* pindexPrev,
                                       const Consensus::Params& consensus,
                                       VersionBitsCache& versionbitscache,
                                       bool profile_loaded);

std::string QSAVEActivationStatusName(QSAVEActivationStatus status);
std::string QSAVEActivationModeName(Consensus::Params::QSAVEActivationMode mode);

} // namespace node

#endif // BITCOIN_NODE_QSAVE_ACTIVATION_H
