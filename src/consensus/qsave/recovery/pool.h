// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: the control structure of the recovery pool, as
// DATA in the recovery profile and inside its hash.
//
// PROVISIONAL. What is fixed: a recovery address is covered by the same second factor as
// every address; each keyholder holds a seed and signs with a Profile S key;
// there are several veto holders and any one can veto; a veto cannot be
// overridden; a veto can only send coins back; keys are named in the profile.
// Everything else here is a profile value with no fixed default:
// the number of groups, every threshold, which groups a level needs, every
// delay, the number of veto holders, the SLH-DSA parameter set, and the
// switches (the captured-veto fix, the owner beating a pending release, the
// profile change, the rate limit). No threshold and no count is in code.
//
// The structure:
//   groups        each a threshold and a list of keyholders
//   levels        each a list of groups that must ALL sign at their thresholds,
//                 and a delay. A release names one level. The levels are
//                 alternatives. A level with delay 0 pays the claimant in the
//                 release transaction; a level with a delay pays a PENDING
//                 output that can be completed after the delay.
//   veto holders  any ONE may return a pending output to recovery before the
//                 delay ends. Nobody can override that.
// A keyholder or veto holder is a classical public key and the hash of a
// Profile S public key: TH("QD4/v1/authority", profile byte || public key),
// the same hash the registered route calls the authority hash.
//
// Every authorization has two locks. The classical signatures satisfy the
// output's script, as they do today. The Profile S signatures are checked by
// the rules in this file, must come from exactly the holders whose classical
// signatures are in the witness, and sign a message that binds the exact
// transaction. A transaction with every classical signature valid and no
// Profile S signature is invalid: the coin stays where it is.

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_POOL_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_POOL_H

#include <consensus/qsave/registered/registry.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace QSAVE {
namespace recovery {

inline constexpr unsigned char POOL_CONTROL_MAGIC[4] = {'Q', 'S', 'P', 'C'};
inline constexpr uint8_t POOL_CONTROL_VERSION = 1;
inline constexpr size_t POOL_MAX_GROUPS = 8;
inline constexpr size_t POOL_MAX_MEMBERS = 16; //!< per group: OP_1..OP_16
inline constexpr size_t POOL_MAX_LEVELS = 8;
inline constexpr size_t POOL_MAX_VETO_HOLDERS = 16;
//! The group value that names the veto holders in an authorization.
inline constexpr uint8_t POOL_ROLE_VETO = 0xff;

//! One holder: two locks.
struct PoolMember {
    CPubKey classical;   //!< compressed
    uint256 pq_key_hash; //!< TH("QD4/v1/authority", authority_profile || Profile S public key)
    friend bool operator==(const PoolMember&, const PoolMember&) = default;
};

struct PoolGroup {
    uint8_t threshold{0};
    std::vector<PoolMember> members;
    friend bool operator==(const PoolGroup&, const PoolGroup&) = default;
};

//! One way to release: every listed group at its threshold, then the delay.
struct PoolLevel {
    std::vector<uint8_t> groups; //!< ascending group indexes; all are required
    uint32_t delay_blocks{0};    //!< 0: the release pays the claimant at once
    friend bool operator==(const PoolLevel&, const PoolLevel&) = default;
};

//! What is done about one captured veto holder. PROVISIONAL. NONE is the base
//! design: one holder can veto and nothing undoes it.
//!
//! The byte is a set of bits, so that the values built first (1 and 2) keep
//! their meaning and their profile hashes:
//!   bit 0 (1)  A, certificate variant: a release presents the removal
//!   bit 1 (2)  C: a veto lapses unless a different holder confirms it
//!   bit 2 (4)  B: a veto needs two holders
//!   bit 3 (8)  A, recorded variant: a removal is recorded in the node's chain
//!              state from the height it is mined at (pool_state.h)
//! Only the seven values below are accepted; every other value is refused.
enum class VetoFix : uint8_t {
    NONE = 0,
    //! Option A: a majority of the OTHER veto holders removes a holder. A
    //! release presents the certificate (no consensus state).
    REMOVAL_BY_OTHERS = 1,
    //! Option C: one holder's veto stops a release at once and lapses unless a
    //! different holder confirms it within veto_confirm_blocks.
    LAPSE_UNLESS_CONFIRMED = 2,
    //! A (certificate) together with C.
    REMOVAL_BY_OTHERS_AND_LAPSE = 3,
    //! Option B: a veto needs two different holders, in one transaction.
    TWO_HOLDERS = 4,
    //! Option A, recorded: a removal is carried once, by a release, and is in
    //! force for every release mined more than removal_effect_delay_blocks
    //! after it. The removed set is consensus state.
    REMOVAL_RECORDED = 8,
    //! A (recorded) together with C.
    REMOVAL_RECORDED_AND_LAPSE = 10,
};

struct PoolControl {
    uint8_t version{POOL_CONTROL_VERSION};
    //! The Profile S entry every keyholder and veto holder signs under: the
    //! parameter set (NOT decided: a value here), the profile byte, the factor
    //! id and version of the message layout, the key and signature lengths and
    //! the verification cost. Same encoding and same loader as a registry entry.
    registered::RegistryEntry pq_entry;
    std::vector<PoolGroup> groups;
    std::vector<PoolLevel> levels;
    std::vector<PoolMember> veto_holders;

    // ---- Switches. Each defaults to off. The veto rule (option C only) and
    // owner_beats_pending (on) are fixed for shipping profiles; the rest is
    // PROVISIONAL.
    VetoFix veto_fix{VetoFix::NONE};
    uint32_t veto_confirm_blocks{0};         //!< option C: the further period
    uint8_t min_veto_holders{0};             //!< option A: a release may never exclude so many that fewer remain
    //! Option A, recorded variant: a removal mined at height h is in force for
    //! releases mined at heights above h + this. Must be 0 under the
    //! certificate variant, where a removal has no mined height.
    uint32_t removal_effect_delay_blocks{0};
    //! 1: the owner's own factor may spend a pending (or vetoed) output, which
    //! cancels the pool's release of it. On in
    //! every shipping profile (ShippingOwnerRule); a test profile may have
    //! either value.
    uint8_t owner_beats_pending{0};
    //! NOT BUILT: the on-chain profile change. The next three fields are in
    //! the encoding and are validated for shape, but no consensus rule reads
    //! them, so ValidatePoolControl REFUSES a structure that turns it on.
    uint8_t profile_change_enabled{0};       //!< 1: the groups below may replace the profile
    std::vector<uint8_t> profile_change_groups; //!< ascending; all required at threshold
    uint32_t profile_change_delay_blocks{0};
    //! The rate limit (PROVISIONAL): the value that may leave the pool by the
    //! keyholders' releases in any rate_window_blocks consecutive blocks.
    //! Counted where the coin leaves: at a release whose level has no delay,
    //! at the completion of a release whose level has one. The owner's own
    //! release is never counted and never limited.
    int64_t rate_limit_sats{0};              //!< 0: no limit
    uint32_t rate_window_blocks{0};

    friend bool operator==(const PoolControl& a, const PoolControl& b);

    bool RemovalByCertificate() const { return (static_cast<uint8_t>(veto_fix) & 1) != 0; }
    bool LapseUnlessConfirmed() const { return (static_cast<uint8_t>(veto_fix) & 2) != 0; }
    bool TwoHolderVeto() const { return (static_cast<uint8_t>(veto_fix) & 4) != 0; }
    bool RemovalRecorded() const { return (static_cast<uint8_t>(veto_fix) & 8) != 0; }
    bool AnyRemoval() const { return RemovalByCertificate() || RemovalRecorded(); }
    //! What a shipping profile accepts. Option C and nothing else: no removal
    //! of a veto holder by the others (option A, either variant; it lets a
    //! captured majority disarm the rest), no
    //! two-holder veto (option B), and no veto holders without option C. A
    //! structure with no veto holders and no fix has no veto and passes.
    bool ShippingVetoRule() const
    {
        return veto_fix == VetoFix::LAPSE_UNLESS_CONFIRMED || (veto_fix == VetoFix::NONE && veto_holders.empty());
    }
    //! What a shipping profile requires. An
    //! owner with a valid second factor takes a coin back while a pool
    //! release of it is pending.
    bool ShippingOwnerRule() const { return owner_beats_pending == 1; }
    //! Classical (and Profile S) signatures a first veto needs.
    unsigned VetoSignatures() const { return TwoHolderVeto() ? 2 : 1; }
    //! Whether any rule of this structure reads the node's pool state.
    bool NeedsPoolState() const { return RemovalRecorded() || rate_limit_sats != 0 || profile_change_enabled == 1; }

    //! The canonical bytes. Everything above, fixed width, little-endian:
    //!   "QSPC" version(1) entry_len(2) entry
    //!   n_groups(1) { threshold(1) n_members(1) { classical(33) pq_key_hash(32) }* }*
    //!   n_levels(1) { n_groups(1) group(1)* delay_blocks(4) }*
    //!   n_veto(1) { classical(33) pq_key_hash(32) }*
    //!   veto_fix(1) veto_confirm_blocks(4) min_veto_holders(1) removal_effect_delay_blocks(4)
    //!   owner_beats_pending(1)
    //!   profile_change_enabled(1) n(1) group(1)* profile_change_delay_blocks(4)
    //!   rate_limit_sats(8) rate_window_blocks(4)
    std::vector<unsigned char> Encode() const;
};

//! TaggedHash("QSAVE/recovery/pool-control/v1", control.Encode()). The recovery
//! profile hash commits to it.
uint256 PoolControlHash(const PoolControl& control);

//! Strict decode: exact consumption, and the result must re-encode to the same
//! bytes. Does not validate (ValidatePoolControl does).
std::optional<PoolControl> DecodePoolControl(std::span<const unsigned char> bytes);

//! Fail-closed validation. Refuses, among other things: no group or no level; a
//! level with no group, an unknown group, or the same groups as another level;
//! a threshold of 0 or above the group size; a key or a Profile S key hash
//! that appears twice anywhere in the structure; an invalid or uncompressed
//! key; a level with no delay when there are veto holders (it would bypass
//! the veto); a switch whose values are inconsistent; a Profile S entry the
//! registry loader refuses; a structure whose scripts exceed the script
//! limits or whose largest authorization does not fit the carrier.
bool ValidatePoolControl(const PoolControl& control, std::string& error);

//! Number of Profile S signatures a release at `level` carries.
size_t PoolLevelSignatureCount(const PoolControl& control, size_t level);

//! The governance limb of a held (recovery or reserve) output: the levels as
//! nested alternatives, each the classical thresholds of its groups in order.
//!   one level:   body(0)
//!   more:        OP_IF body(0) OP_ELSE ( OP_IF body(1) OP_ELSE ... ) OP_ENDIF
//!   body(i):     <m> <keys> <n> OP_CHECKMULTISIGVERIFY for every group but
//!                the last, which ends OP_CHECKMULTISIG
void AppendGovernanceLimb(CScript& script, const PoolControl& control);

//! The veto limb of a pending output: OP_1 <veto keys> <k> OP_CHECKMULTISIG over
//! the veto holders whose bit is NOT set in `excluded` (bit i = holder i), or
//! OP_0 (never satisfiable) when none is left. `excluded` is 0 unless the
//! release presented removal certificates (captured-veto fix A).
void AppendVetoLimb(CScript& script, const PoolControl& control, uint16_t excluded = 0);

//! The veto holders, in profile order, whose bit is not set in `excluded`:
//! their classical keys and their profile indexes.
void RemainingVetoHolders(const PoolControl& control, uint16_t excluded,
                          std::vector<CPubKey>& keys, std::vector<uint8_t>& indexes);

//! The witness items of a governance spend at `level`, below the governance
//! selector and the script, bottom first: for each group of the level in
//! REVERSE order an empty dummy and that group's signatures, then the level
//! selectors. `signatures[k]` are the signatures of the level's k-th group.
std::vector<std::vector<unsigned char>> BuildGovernanceWitnessPrefix(
    const PoolControl& control, size_t level,
    const std::vector<std::vector<std::vector<unsigned char>>>& signatures);

//! Read a governance witness (everything below the governance selector and the
//! script) for `level`: exact item count, empty dummies, the exact level
//! selectors, and `threshold` non-empty signatures for each group, each ending
//! SIGHASH_ALL. On success `signatures[k]` are those of the level's k-th group.
bool ReadGovernanceWitness(const PoolControl& control, size_t level,
                           const std::vector<std::vector<unsigned char>>& stack_below_selector,
                           std::vector<std::vector<std::vector<unsigned char>>>& signatures);

//! One holder named in an authorization. group = index into groups, or
//! POOL_ROLE_VETO for a veto holder.
struct PoolSigner {
    uint8_t group{0};
    uint8_t member{0};
    friend auto operator<=>(const PoolSigner&, const PoolSigner&) = default;
};

//! What an authorization is for. The byte is in the record and in every signed
//! message, so a signature for one purpose is never one for another.
enum class PoolPurpose : uint8_t {
    RELEASE = 1,
    VETO = 2,
    VETO_CONFIRM = 3,
    REMOVAL = 4,
    PROFILE_CHANGE = 5,
};

struct PoolAuthSignature {
    PoolSigner signer;
    std::vector<unsigned char> public_key;
    std::vector<unsigned char> signature;
};

//! The Profile S signatures of one transaction (record kind POOL_AUTH).
//!   version(1) = 1 | purpose(1) | count(1) |
//!   count * { group(1) member(1) public_key_len(2) public_key signature_len(4) signature }
//! in strictly ascending (group, member) order: no holder twice.
struct PoolAuth {
    PoolPurpose purpose{PoolPurpose::RELEASE};
    std::vector<PoolAuthSignature> signatures;
};
std::vector<unsigned char> EncodePoolAuth(const PoolAuth& auth);
//! Strict: exact consumption, known purpose, ascending signers, every public
//! key and signature of exactly the lengths `control.pq_entry` pins.
std::optional<PoolAuth> DecodePoolAuth(std::span<const unsigned char> payload, const PoolControl& control);
//! Bytes of an authorization with `count` signatures under `control`.
size_t PoolAuthBytes(const PoolControl& control, size_t count);

//! Which keys signed, by the walk OP_CHECKMULTISIG uses, for one threshold
//! check inside the witness script of input `input_index` (BIP143 hashing with
//! the whole witness script as script code). Returns false unless every
//! signature matches a key.
bool IdentifyClassicalSigners(const CTransaction& tx, unsigned int input_index,
                              const std::vector<CTxOut>& spent_outputs,
                              const std::vector<unsigned char>& witness_script,
                              const std::vector<CPubKey>& keys,
                              const std::vector<std::vector<unsigned char>>& signatures,
                              std::vector<uint8_t>& positions);

//! The pool-authorization verifier, dispatched by the profile's
//! pq_quorum_verifier_id. It checks that `auth` holds a signature from exactly
//! the holders in `required` (ascending), that each revealed public key has
//! the hash the profile names for that holder, and that each signature is
//! valid for `message` under the control structure's Profile S entry.
class IPoolAuthVerifier
{
public:
    virtual ~IPoolAuthVerifier() = default;
    virtual bool Verify(const PoolControl& control, const PoolAuth& auth,
                        const std::vector<PoolSigner>& required, const uint256& message,
                        const char*& reason) const = 0;
};

//! The id of the real verifier: TaggedHash("QSAVE/recovery/pool-auth-verifier/slh-dsa/v1", "").
uint256 SlhDsaPoolAuthVerifierId();

//! Fail-closed lookup. The real verifier is the one entry, under its id, and
//! nothing can add, replace or remove an entry.
//! A profile whose id resolves to nothing refuses startup, and a transaction
//! under it is invalid.
const IPoolAuthVerifier* GetPoolAuthVerifier(const uint256& verifier_id);

//! Captured-veto fix A (PROVISIONAL): the removal of one veto holder by a
//! majority of the OTHER holders, as a certificate.
//!
//! Under this variant consensus keeps no list of
//! removed holders. A removal is a certificate that a RELEASE presents; the
//! pending output of that release then leaves the removed holder's key out of
//! its veto limb, and that holder cannot veto that release. So:
//!   - a release the holder vetoed can be presented again, with the
//!     certificate, and the holder cannot veto it;
//!   - the certificate's signatures are carried by every release that uses it
//!     (a majority of the other holders: at five holders, three signatures);
//!   - a release that does not present it can still be vetoed by that holder;
//!   - a removal has no mined height, so nothing can make it take effect later
//!     than the moment it is signed. It does have a last valid height.
//! A consensus table of removals would restore "from that height" at the cost
//! of chain state; it is not built.
struct RemovalCertificate {
    uint8_t holder{0};            //!< the veto holder removed
    uint32_t not_after_height{0}; //!< the last height at which a release may present this
    //! Profile S signatures of other veto holders (group POOL_ROLE_VETO),
    //! ascending by holder index.
    std::vector<PoolAuthSignature> signatures;
};

//! The removals a release presents (record kind REMOVAL):
//!   version(1) = 1 | count(1) | count * { holder(1) not_after_height(4) n_sigs(1)
//!     n_sigs * { member(1) public_key_len(2) public_key signature_len(4) signature } }
//! ascending by removed holder; no holder twice.
std::vector<unsigned char> EncodeRemovals(const std::vector<RemovalCertificate>& removals);
std::optional<std::vector<RemovalCertificate>> DecodeRemovals(std::span<const unsigned char> payload, const PoolControl& control);

//! What a removal's signers sign: TaggedHash("PQRECOVERY/veto-holder-removal/v1",
//! network_id || activation_id || recovery_profile_hash || holder index ||
//! the holder's Profile S key hash || u32le not_after_height). It names the
//! profile by hash, so a removal made under one profile is nothing under
//! another, and it names no transaction, so one certificate serves every
//! release until it expires.
uint256 ComputeRemovalMessage(const uint256& network_id, const uint256& activation_id,
                              const uint256& recovery_profile_hash, uint8_t holder,
                              const uint256& holder_pq_key_hash, uint32_t not_after_height);

//! The structural rules of a set of removals for a release mined at `height`
//! (no signature is checked here): the fix is A; every removed holder exists;
//! the removed set is exactly `excluded`; no certificate has expired; each has
//! signatures from a majority of the OTHER holders (more than half of V - 1),
//! none of them a holder this same release removes; and at least
//! min_veto_holders remain. `signature_count` is the total to charge.
bool CheckRemovalsStructure(const PoolControl& control, const std::vector<RemovalCertificate>& removals,
                            uint16_t excluded, int height, size_t& signature_count, const char*& reason);

//! The same for the RECORDED variant, where a release carries removals to be
//! recorded and does not itself act on them. `recorded` is the set of holders
//! whose removal an earlier block recorded (in force or not yet). Every
//! removed holder exists and is not in `recorded`; no certificate has
//! expired; each has signatures from a majority of the other holders, none of
//! them a holder in `recorded` or a holder this record removes; and recorded
//! plus new leaves at least min_veto_holders.
bool CheckRecordedRemovalsStructure(const PoolControl& control, const std::vector<RemovalCertificate>& removals,
                                    uint16_t recorded, int height, size_t& signature_count, const char*& reason);

//! Verify every signature of every certificate (Phase B).
bool VerifyRemovals(const PoolControl& control, const std::vector<RemovalCertificate>& removals,
                    const uint256& network_id, const uint256& activation_id,
                    const uint256& recovery_profile_hash, const char*& reason);

//! The message a veto or a confirmation signs:
//! TaggedHash("PQRECOVERY/veto/v1", network_id || activation_id ||
//! recovery_profile_hash || purpose || holder index || tx_digest).
uint256 ComputeVetoMessage(const uint256& network_id, const uint256& activation_id,
                           const uint256& recovery_profile_hash, PoolPurpose purpose,
                           uint8_t holder_index, const uint256& tx_digest);

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_POOL_H
