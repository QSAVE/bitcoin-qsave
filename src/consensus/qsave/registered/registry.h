// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the registry of second factors for the registered route (QD5 Profile
// S). A registry is one byte string, the
// "artifact", with a fixed-width encoding and a hash. An entry pins, for one
// QD4 authority-profile byte: the parameter set, the verifier, the message
// layout (factor id and version), the context string, the record formats and
// source profiles it accepts, and the verification cost.
//
// Everything here fails closed: an artifact with an unknown version, an unknown
// enumeration value, a length that disagrees with the pinned parameter set, a
// duplicate profile byte, or one byte too many or too few does not load, and a
// profile byte with no entry has no verifier.
//
// The encoding and the hash tags below are PROPOSED by this implementation. They are
// not in any BIP draft yet.
//
// Values that are open, each a single field so that a different
// choice is a change of artifact and not of code:
//   - watermark_cutoff_height           (the value is not decided)
//   - cutoff_rule                       (inclusive "<=" per the QD4 record format, or exclusive "<")
//   - successor_rule                    (authenticated-successor records: only NONE is implemented)
//   - duplicate_rule                    (two valid records for one script: only EACH_ACCEPTED is implemented)
//   - release_rule                      (recovery release: only SINGLE_SOURCE is defined)
//   - authority_profile, parameter_set  (per entry; no default anywhere)

#ifndef BITCOIN_CONSENSUS_QSAVE_REGISTERED_REGISTRY_H
#define BITCOIN_CONSENSUS_QSAVE_REGISTERED_REGISTRY_H

#include <uint256.h>
#include <util/chaintype.h>

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace QSAVE::registered {

inline constexpr unsigned char REGISTRY_MAGIC[4] = {'Q', 'S', 'R', 'G'};
inline constexpr uint8_t REGISTRY_VERSION = 1;
inline constexpr uint8_t ENTRY_VERSION = 1;
inline constexpr size_t MAX_REGISTRY_ENTRIES = 16;
inline constexpr size_t MAX_FACTOR_ID_BYTES = 32;
inline constexpr size_t MAX_SOURCE_PROFILES = 8;

//! What kind of factor an entry is. Only the signature authority exists.
enum class FactorKind : uint8_t {
    SIGNATURE_AUTHORITY = 1, //!< QD5 Profile S: a signature under a revealed public key
};

//! Which code verifies the factor.
enum class VerifierId : uint16_t {
    SLH_DSA_PURE = 1, //!< FIPS 205 Algorithm 24 (pure SLH-DSA), crypto/slhdsa.h
};

//! How the signed message is built.
enum class MessageLayout : uint8_t {
    QD4_AUTHORIZATION = 1, //!< the QD4 record format: TH("QD4/v1/authorization", cbor{0: factor_id, 1: factor_version, 2: transaction message})
};

//! Whether a spend of a registered script must carry the factor.
enum class EntryStatus : uint8_t {
    OPTIONAL = 1,
    MANDATORY = 2,
};

enum class CutoffRule : uint8_t {
    INCLUSIVE = 1, //!< record_height <= watermark_cutoff_height (the QD4 record format, "no later than")
    EXCLUSIVE = 2, //!< record_height <  watermark_cutoff_height ("before")
};

enum class SuccessorRule : uint8_t {
    NONE = 1, //!< no record mined after advance registration ends is ever a factor
};

enum class DuplicateRule : uint8_t {
    EACH_ACCEPTED = 1, //!< a spend is valid if its factor opens any indexed record to the spent script
};

enum class ReleaseRule : uint8_t {
    SINGLE_SOURCE = 1, //!< a release from recovery by this factor covers single-source items only
};

//! Bits of RegistryEntry::record_formats.
inline constexpr uint8_t FORMAT_BIT_SINGLE = 0x01;    //!< QD4 format 0x41, 68 bytes
inline constexpr uint8_t FORMAT_BIT_BATCH = 0x02;     //!< QD4 format 0x42, 68 bytes
inline constexpr uint8_t FORMAT_BIT_CHECKABLE = 0x04; //!< QD4 format 0x43, 80 bytes

struct RegistryEntry {
    uint8_t entry_version{0};
    uint8_t authority_profile{0};            //!< QD4 record byte 6
    FactorKind kind{};
    uint8_t parameter_set{0};                //!< slhdsa::ParamSet value (last arc of the NIST OID)
    VerifierId verifier{};
    MessageLayout message_layout{};
    EntryStatus status{};
    uint8_t record_formats{0};               //!< FORMAT_BIT_* accepted for this profile
    std::vector<uint8_t> source_profiles;    //!< QD4 record byte 7 values accepted, ascending, no repeats
    std::vector<unsigned char> factor_id;    //!< key 0 of the authorization context
    uint32_t factor_version{0};              //!< key 1 of the authorization context
    std::vector<unsigned char> context;      //!< FIPS 205 context string (Profile S: empty)
    uint16_t public_key_bytes{0};            //!< must equal the parameter set's
    uint32_t signature_bytes{0};             //!< must equal the parameter set's
    uint32_t verify_cost{0};                 //!< cost units charged per factor, before any hashing; > 0

    bool AcceptsFormat(uint8_t format_id) const;
    bool AcceptsSourceProfile(uint8_t source_profile_id) const;
};

struct Registry {
    uint8_t version{0};
    uint8_t network_id{0};                   //!< QD4 network id: 0 main, 1 testnet, 2 signet, 3 regtest
    int32_t watermark_cutoff_height{0};
    CutoffRule cutoff_rule{};
    SuccessorRule successor_rule{};
    DuplicateRule duplicate_rule{};
    ReleaseRule release_rule{};
    uint32_t min_cutoff_to_enforcement_gap{0}; //!< blocks; see ValidateForChain
    std::vector<RegistryEntry> entries;      //!< ascending authority_profile, no repeats
    uint256 hash;                            //!< RegistryHash of the artifact this was loaded from

    //! Fail-closed dispatch: the entry for a profile byte, or nullptr.
    const RegistryEntry* Find(uint8_t authority_profile) const;
    //! Whether a record mined at `height` satisfies cutoff_rule (is within advance registration).
    bool HeightWithinCutoff(int height) const;
};

//! Entry and registry encodings (all integers little-endian, no padding):
//!   entry    = entry_version(1) authority_profile(1) kind(1) parameter_set(1) verifier(2)
//!              message_layout(1) status(1) record_formats(1)
//!              n_source_profiles(1) source_profiles(n)
//!              factor_id_len(1) factor_id factor_version(4)
//!              context_len(1) context
//!              public_key_bytes(2) signature_bytes(4) verify_cost(4)
//!   registry = "QSRG" version(1) network_id(1) watermark_cutoff_height(4)
//!              cutoff_rule(1) successor_rule(1) duplicate_rule(1) release_rule(1)
//!              min_cutoff_to_enforcement_gap(4) n_entries(1) { entry_len(2) entry }*
std::vector<unsigned char> EncodeEntry(const RegistryEntry& e);
std::vector<unsigned char> EncodeRegistry(const Registry& r);

//! entry_hash    = SHA256(SHA256(tag) || SHA256(tag) || entry),    tag = "QSAVE/registry/entry/v1"
//! registry_hash = SHA256(SHA256(tag) || SHA256(tag) || artifact), tag = "QSAVE/registry/v1"
uint256 EntryHash(std::span<const unsigned char> entry_bytes);
uint256 RegistryHash(std::span<const unsigned char> artifact);

//! The loader. Parses `artifact`; if `expected_hash` is given, the artifact's
//! hash must equal it (the value a chain pins). On any failure returns false,
//! leaves `out` empty and sets `error` to a short reason.
bool LoadRegistry(std::span<const unsigned char> artifact, const uint256* expected_hash, Registry& out, std::string& error);

//! A loaded registry is usable on a chain only if its network id is the
//! chain's and the enforcement height leaves the stated gap after advance registration ends,
//! so that every indexed record is that deep before the first spend that can
//! use it.
bool ValidateForChain(const Registry& r, uint8_t chain_network_id, int enforcement_height, std::string& error);

//! Fail-closed dispatch of the signature check: the verifier the entry pins,
//! with the parameter set and context string the entry pins. Returns false for
//! any verifier id this build does not implement.
bool VerifyFactorSignature(const RegistryEntry& entry,
                           std::span<const unsigned char> public_key,
                           std::span<const unsigned char> message,
                           std::span<const unsigned char> signature);

//! The message an entry's layout signs, for a 32-byte transaction message.
//! Returns false for a layout this build does not implement.
bool AuthorizationMessage(const RegistryEntry& entry, const uint256& transaction_message, uint256& out);

//! The worst-case number of SHA-2 compression calls one verification can take
//! for a parameter set and a message of `message_bytes` bytes under an empty or
//! given context. 0 for an unknown parameter set. A registry entry's
//! verify_cost is expected to be at least this (the loader checks it for the
//! 32-byte authorization message).
uint32_t WorstCaseVerifyCompressions(uint8_t parameter_set, size_t message_bytes, size_t context_bytes);

//! The QD4 network id of a chain (0 main, 1 testnet3 and testnet4, 2 signet,
//! 3 regtest). False for a chain type this build does not know.
bool NetworkIdForChain(ChainType chain, uint8_t& network_id);

//! Whether a registered-route registry can be in force on a chain AT ALL in
//! this build. Mainnet, testnet3, testnet4 and signet have no pinned registry
//! and no way to supply one: the answer for them is false, and every function
//! below refuses them. Regtest takes its registry from an operator-supplied
//! artifact and hash (node/qsave_registry.h). Changing this function is a
//! consensus change.
bool ChainMayHaveRegistry(ChainType chain);

//! Integration. The development network is a signet with its own challenge
//! and the devnet profile (kernel/chainparams.cpp, QSAVEDevnet). Startup calls
//! this with true when, and only when, the node runs that network; then
//! ChainMayHaveRegistry(SIGNET) is true for the life of the process. It is
//! false by default, so the default signet, and a signet in any process that
//! did not make this call, has no registry. Mainnet, testnet3 and testnet4
//! are not affected by it.
void SetSignetIsQSAVEDevnet(bool is_devnet);

//! Load an artifact for a chain: the chain must be one that may have a
//! registry, the artifact's hash must equal `pinned_hash`, it must load, and it
//! must pass ValidateForChain for the chain's network id and
//! `enforcement_height`. On failure `out` is null and `error` says why.
bool PinRegistryForChain(ChainType chain,
                         std::span<const unsigned char> artifact,
                         const uint256& pinned_hash,
                         int enforcement_height,
                         std::shared_ptr<const Registry>& out,
                         std::string& error);

//! The registry in force on a chain, or null (the registered route is then
//! inactive there: no record is indexed and no factor verifies). Held per
//! chain. Set only at startup (node/qsave_registry.h) and by tests.
std::shared_ptr<const Registry> ActiveRegistry(ChainType chain);
//! Put a registry in force on a chain, or clear it with null. Returns false and
//! changes nothing if the chain may not have a registry, or if the registry's
//! network id is not the chain's.
bool SetActiveRegistry(ChainType chain, std::shared_ptr<const Registry> registry);

} // namespace QSAVE::registered

#endif // BITCOIN_CONSENSUS_QSAVE_REGISTERED_REGISTRY_H
