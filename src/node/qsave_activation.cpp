// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/qsave_activation.h>

#include <chain.h>
#include <tinyformat.h>
#include <versionbits.h>

#include <limits>

namespace node {

namespace {
constexpr int kNever{std::numeric_limits<int>::max()};
using Mode = Consensus::Params::QSAVEActivationMode;
} // namespace

QSAVEActivation QSAVEActivationAfter(const CBlockIndex* pindexPrev,
                                     const Consensus::Params& consensus,
                                     VersionBitsCache& versionbitscache,
                                     bool profile_loaded)
{
    QSAVEActivation out;
    if (!profile_loaded) return out; // NO_PROFILE: nothing applies

    const int height{pindexPrev ? pindexPrev->nHeight + 1 : 0};
    const int optional_height{consensus.qsave_optional_spend_height};
    const int mandatory_height{consensus.qsave_mandatory_height};

    bool locked{false};
    switch (consensus.qsave_activation_mode) {
    case Mode::FLAG_HEIGHT:
        out.status = QSAVEActivationStatus::FLAG_HEIGHT;
        locked = true;
        break;
    case Mode::SIGNALLED: {
        // Fail closed on parameters the startup check refuses: an optional
        // height below 1 has no decision block.
        if (optional_height < 1 || optional_height == kNever || height < optional_height) {
            out.status = QSAVEActivationStatus::UNDECIDED;
            return out;
        }
        // The decision block is the block AT optional_height. Its version-bits
        // state is computed from its predecessor, the ancestor of pindexPrev at
        // optional_height - 1 (height >= optional_height here, so pindexPrev
        // is at or above that ancestor and it exists).
        const CBlockIndex* anchor{pindexPrev->GetAncestor(optional_height - 1)};
        if (anchor == nullptr) {
            out.status = QSAVEActivationStatus::UNDECIDED;
            return out;
        }
        locked = versionbitscache.IsActiveAfter(anchor, consensus, Consensus::DEPLOYMENT_QSAVE);
        out.status = locked ? QSAVEActivationStatus::ACTIVATED : QSAVEActivationStatus::FAILED;
        break;
    }
    }

    out.stage.optional_active = locked && height >= optional_height;
    out.stage.mandatory_active = out.stage.optional_active && height >= mandatory_height;
    return out;
}

QSAVE::DeploymentState QSAVEStageAfter(const CBlockIndex* pindexPrev,
                                       const Consensus::Params& consensus,
                                       VersionBitsCache& versionbitscache,
                                       bool profile_loaded)
{
    return QSAVEActivationAfter(pindexPrev, consensus, versionbitscache, profile_loaded).stage;
}

std::string QSAVEActivationStatusName(QSAVEActivationStatus status)
{
    switch (status) {
    case QSAVEActivationStatus::NO_PROFILE: return "no_profile";
    case QSAVEActivationStatus::FLAG_HEIGHT: return "flag_height";
    case QSAVEActivationStatus::UNDECIDED: return "undecided";
    case QSAVEActivationStatus::ACTIVATED: return "activated";
    case QSAVEActivationStatus::FAILED: return "failed";
    }
    return "unknown";
}

std::string QSAVEActivationModeName(Mode mode)
{
    switch (mode) {
    case Mode::FLAG_HEIGHT: return "flag_height";
    case Mode::SIGNALLED: return "signalled";
    }
    return "unknown";
}

} // namespace node
