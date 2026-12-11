// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_QSAVE_PEER_PROFILE_H
#define BITCOIN_NODE_QSAVE_PEER_PROFILE_H

#include <consensus/qsave/profile.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>

//! QSAVE peer profile (the consensus-identity set). Exchanged on the `qsaveprofile`
//! P2P message after VERACK between nodes that advertise NODE_QSAVE_REQUIRED.
//! The receiving node compares the consensus-identity fields against its own
//! active profile; under -qsavepeerrequire=1 a mismatch is a disconnect.
struct QSAVEPeerProfile {
    //! Wire-format version of this message body (not a consensus identity).
    uint32_t version{1};
    //! Mirrors QSAVEProductionProfile::profile_version (uint16_t).
    uint16_t profile_version{0};
    uint256 network_id;
    uint256 activation_id;
    uint256 carrier_format_id;
    uint256 cost_table_id;
    uint16_t proof_system_id{0};
    uint256 verifier_id;
    uint256 proof_shape_id;
    int32_t optional_height{0};
    int32_t mandatory_height{0};
    //! bit 0 = this peer's QSAVE profile is required (it advertises
    //! NODE_QSAVE_REQUIRED). Other bits reserved, must be 0 in v1.
    uint8_t flags{0};

    SERIALIZE_METHODS(QSAVEPeerProfile, obj)
    {
        READWRITE(obj.version, obj.profile_version, obj.network_id,
                  obj.activation_id, obj.carrier_format_id, obj.cost_table_id,
                  obj.proof_system_id, obj.verifier_id, obj.proof_shape_id,
                  obj.optional_height, obj.mandatory_height, obj.flags);
    }

    //! True iff this peer's profile carries the required flag (bit 0).
    bool IsRequired() const { return (flags & 0x01) != 0; }

    //! Consensus-identity equality. The wire `version` and `flags` fields are intentionally excluded.
    bool IdentityMatches(const QSAVEPeerProfile& o) const
    {
        return profile_version == o.profile_version &&
               network_id == o.network_id &&
               activation_id == o.activation_id &&
               carrier_format_id == o.carrier_format_id &&
               cost_table_id == o.cost_table_id &&
               proof_system_id == o.proof_system_id &&
               verifier_id == o.verifier_id &&
               proof_shape_id == o.proof_shape_id &&
               optional_height == o.optional_height &&
               mandatory_height == o.mandatory_height;
    }
};

//! Build the wire profile from the loaded active production profile. `required`
//! must be the local node's advertise_required setting (sets flags bit 0).
//! Identity ids come from the profile's primary proof system
//! (proof_systems.front()), matching getqsaveinfo (src/rpc/qsave.cpp).
inline QSAVEPeerProfile BuildQSAVEPeerProfile(
    const QSAVE::QSAVEProductionProfile& profile, bool required)
{
    QSAVEPeerProfile out;
    out.version = 1;
    out.profile_version = profile.profile_version;
    out.network_id = profile.network_id;
    out.activation_id = profile.activation_id;
    out.carrier_format_id = profile.carrier_format_id;
    out.cost_table_id = profile.cost_table_id;
    if (!profile.proof_systems.empty()) {
        const QSAVE::ProofSystemProfile& ps = profile.proof_systems.front();
        out.proof_system_id = ps.proof_system_id;
        out.verifier_id = ps.verifier_id;
        out.proof_shape_id = ps.proof_shape_id;
    }
    out.optional_height = profile.qsave_optional_spend_height;
    out.mandatory_height = profile.qsave_mandatory_height;
    out.flags = required ? 0x01 : 0x00;
    return out;
}

#endif // BITCOIN_NODE_QSAVE_PEER_PROFILE_H
