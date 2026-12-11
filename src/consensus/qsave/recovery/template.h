// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: canonical recovery output template.
//
// The recovery output is a SegWit v0 P2WSH whose witness script is exactly:
//
//   PUSH2(record_version_le) PUSH32(network_id)         OP_2DROP
//   PUSH32(activation_id)    PUSH32(recovery_profile_id) OP_2DROP
//   PUSH32(recovery_policy_id) PUSH32(recovery_id)       OP_2DROP
//   PUSH32(source_set_hash)  [ PUSH(state) OP_2DROP | OP_DROP ]
//   OP_IF
//       OP_1                                  <- owner limb: the old-node
//                                                script-success hook; ALL
//                                                enforcement of this limb is
//                                                the coordinated consensus rule
//   OP_ELSE
//       <limb of the kind>
//   OP_ENDIF
//
// There are four KINDS of output, told apart by the state push. A RECOVERY
// output has no state push (the metadata ends PUSH32(source_set_hash)
// OP_DROP); with a control structure of one level of two groups it is byte for
// byte the script this file built before the control structure became data.
//
//   kind       state push                           limb after OP_ELSE
//   RECOVERY   none                                 the governance limb (pool.h)
//   RESERVE    03 class(1) claim_hash(32)           the governance limb
//   PENDING    01 level(1) origin(34)               the veto limb (pool.h),
//              destination_hash(32) amount(8)       over the veto holders the
//              claim_hash(32) excluded_veto(2)      state does not exclude
//              reserve_amount(8) reserve_class(1)
//   VETOED     02 <the PENDING fields>              the veto limb
//              pending_height(4) veto_holder(1)
//   origin = origin_kind(1) origin_evidence_class(1) origin_claim_hash(32):
//   the held output (RECOVERY or RESERVE) a veto returns the coin to.
//
// A release that divides the output between two or more destinations (a
// version 4 claim certificate) makes a PENDING output whose state push begins
// 04 in place of 01, and a veto of it under fix C a VETOED output whose state
// push begins 05 in place of 02. The fields and the lengths are the same;
// destination_hash is then the destination-list hash (release.h
// ComputeDestinationListHash) and amount the SUM the destinations receive.
// The four forms above are unchanged byte for byte.
//
// (minimal pushes throughout; keys in profile order). The script hash is
// instance-specific because it commits the record metadata; nodes
// recognize an output by REBUILDING this script from candidate metadata and
// the active profile and requiring byte equality — parse is
// extract -> rebuild -> memcmp, so recognition at entry and at spend use one
// template function and cannot diverge. A byte that differs anywhere (keys
// included) means: not a recovery output, no covenant, no recovery semantics.
//
// Witness grammar (pinned here, enforced by release validation):
//   owner limb:  [ 0x01, witness_script ]            (selector = single 0x01)
//   other limb:  [ ..., <empty>, witness_script ]    (selector = empty vector)
// What the owner limb MEANS depends on the kind and on the record the
// transaction carries (verify.cpp, the dispatch table): the owner's release of
// a RECOVERY or RESERVE output, or the completion of a PENDING output.
// The script commits no destination chosen at entry and no route.

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_TEMPLATE_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_TEMPLATE_H

#include <script/script.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <vector>

namespace QSAVE {
namespace recovery {

struct QSAVERecoveryProfile; // fwd; consensus/qsave/recovery/profile.h

//! The one record version whose script layout is a recovery template.
inline constexpr uint16_t RECOVERY_TEMPLATE_RECORD_VERSION = 2;

//! The kind of a template output.
enum class TemplateKind : uint8_t {
    RECOVERY = 0, //!< entered; held until an owner release or a release on evidence
    PENDING = 1,  //!< a release on evidence waiting out its delay
    VETOED = 2,   //!< captured-veto fix C only: vetoed by one holder, not yet confirmed
    RESERVE = 3,  //!< the retained part of a provisional release
};

//! The first byte of the state push of a PENDING and of a VETOED output whose
//! release pays a destination list.
inline constexpr uint8_t TEMPLATE_STATE_PENDING_LIST = 4;
inline constexpr uint8_t TEMPLATE_STATE_VETOED_LIST = 5;

inline constexpr size_t TEMPLATE_STATE_BYTES_PENDING = 119;
inline constexpr size_t TEMPLATE_STATE_BYTES_VETOED = 124;
inline constexpr size_t TEMPLATE_STATE_BYTES_RESERVE = 34;

//! The state a non-RECOVERY output commits. Unused fields are zero.
struct TemplateState {
    // PENDING and VETOED.
    uint8_t level{0};                              //!< the level of the release
    TemplateKind origin_kind{TemplateKind::RECOVERY}; //!< RECOVERY or RESERVE
    uint8_t origin_evidence_class{0};              //!< origin RESERVE: its class
    uint256 origin_claim_hash;                     //!< origin RESERVE: its claim hash
    uint256 destination_hash;                      //!< SHA256(destination scriptPubKey), or the list hash
    int64_t destination_amount{0};                 //!< exactly what the destination receives (a list: the sum)
    //! PENDING and VETOED: the release pays a destination list (two or more
    //! destinations). destination_hash is then the destination-list hash and
    //! destination_amount the sum. False for every other kind.
    bool destination_list{false};
    //! The part of this output that becomes a RESERVE output of the same
    //! instance when the release is completed (0: none), and the evidence
    //! class that reserve records. The reserve is INSIDE the pending output
    //! until then, so a veto returns the whole of what the release took.
    int64_t reserve_amount{0};
    uint8_t reserve_class{0};
    //! Veto holders (bit i = holder i) whose key is left out of this output's
    //! veto limb because the release presented a removal certificate for
    //! each (captured-veto fix A). 0 otherwise.
    uint16_t excluded_veto{0};
    // PENDING, VETOED and RESERVE.
    uint256 claim_hash;
    // VETOED.
    uint32_t pending_height{0};                    //!< the height the pending output was mined at
    uint8_t veto_holder{0};                        //!< who vetoed
    // RESERVE.
    uint8_t evidence_class{0};

    friend bool operator==(const TemplateState&, const TemplateState&) = default;
};

//! The metadata a recovery witness script commits (recovery BIP §"Recovery
//! control structure" pushes), and the kind and state of the output.
struct RecoveryScriptMetadata {
    uint16_t record_version{2};
    uint256 network_id;
    uint256 activation_id;
    uint256 recovery_profile_id;
    uint256 recovery_policy_id;
    uint256 recovery_id;
    uint256 source_set_hash;
    TemplateKind kind{TemplateKind::RECOVERY};
    TemplateState state;
};

//! The state push of `meta` (empty for RECOVERY).
std::vector<unsigned char> EncodeTemplateState(const RecoveryScriptMetadata& meta);

//! The held output a PENDING or VETOED output returns to when it is vetoed:
//! the same instance, of kind `state.origin_kind`, with its state.
RecoveryScriptMetadata OriginMetadata(const RecoveryScriptMetadata& pending);

//! The PENDING output of a release of `held` (RECOVERY or RESERVE).
RecoveryScriptMetadata PendingMetadata(const RecoveryScriptMetadata& held, uint8_t level,
                                       const uint256& destination_hash, int64_t destination_amount,
                                       const uint256& claim_hash, uint16_t excluded_veto = 0,
                                       int64_t reserve_amount = 0, uint8_t reserve_class = 0,
                                       bool destination_list = false);

//! The RESERVE output of the same instance as `held`.
RecoveryScriptMetadata ReserveMetadata(const RecoveryScriptMetadata& held, uint8_t evidence_class,
                                       const uint256& claim_hash);

//! Build the canonical witness script for `meta` under `profile` (keys come
//! from the profile, never from the caller).
CScript BuildRecoveryWitnessScript(const RecoveryScriptMetadata& meta,
                                   const QSAVERecoveryProfile& profile);

//! P2WSH scriptPubKey wrapping: OP_0 PUSH32(SHA256(witness_script)).
CScript RecoveryScriptPubKey(const CScript& witness_script);

//! Strict recognition: extract candidate metadata from `script`, rebuild the
//! canonical script under `profile`, and require byte equality (this checks
//! the pinned signer groups and every structural byte in one comparison).
//! std::nullopt = not a recovery script instance of this profile.
std::optional<RecoveryScriptMetadata> ParseRecoveryWitnessScript(
    const std::vector<unsigned char>& script,
    const QSAVERecoveryProfile& profile);

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_TEMPLATE_H
