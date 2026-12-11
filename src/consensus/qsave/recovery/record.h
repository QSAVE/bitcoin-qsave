// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: recovery record + carrier framing.
//
// The BIP leaves record bytes TBD; this is the regtest-profile-pinned v1
// encoding (a profile extension, never represented as
// mainnet-ready). All integers little-endian fixed-width, uint256 in wire
// order, every hash domain-separated by its own tag. Strict canonical
// decode: unknown kind, short/trailing bytes, or a version other than 1
// reject with MALFORMED_QSAVE_RECOVERY_RECORD.
//
// Carrier framing (v1): a recovery carrier output is an OP_RETURN whose
// single data push is
//   recovery_magic(16) || record_kind(1) || chunk_index(1) || chunk_total(1)
//   || chunk payload
// with 1 <= chunk_total <= 8, all chunks sharing one kind, indexes forming
// exactly 0..chunk_total-1 in ascending vout order, each chunk non-empty.
// The reassembled payload is the record body. The spend-magic scanner and
// hash_non_qsave_outputs are untouched: a recovery carrier deliberately
// remains is_qsave_carrier == false so factor messages keep binding it
// (route-2 attestation invariant).
//
// ENTRY payload v2 (482 bytes): u16le version(=2) then fourteen uint256
// fields in the order of RecoveryRecord below, followed by record_hash =
// TaggedHash("PQRECOVERY/record-hash/v1", all preceding bytes) — the hash
// excludes itself. Version 1 (514 bytes) carried an entry-attested destination
// slot for the removed entry-attested route; a v1
// body is rejected whatever that slot holds. RELEASE / CLAIM_CERT / FINALITY_CERT payloads are
// defined with their consensus logic; v1 decode surfaces kind + raw payload
// for them and their content validation lives there.

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_RECORD_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_RECORD_H

#include <consensus/qsave/recovery/source.h>
#include <uint256.h>

#include <cstdint>
#include <optional>
#include <vector>

class CTransaction;
class CTxOut;

namespace QSAVE {
struct QSAVEProductionProfile; // consensus/qsave/profile.h
namespace recovery {

//! Kind tag of a recovery-record carrier (private namespace under
//! recovery_magic; unrelated to the spend bundle's ChunkRole values).
enum class RecordKind : uint8_t {
    ENTRY = 1,
    RELEASE = 2,
    CLAIM_CERT = 3,
    FINALITY_CERT = 4, //!< reserved; a reserve disposition is a CLAIM_CERT of kind 1
    //! The Profile S signatures of a pool action (pool.h PoolAuth). The only
    //! kind that may span more than 8 chunks.
    POOL_AUTH = 5,
    //! A veto, or the confirmation of one (VetoRecord below).
    VETO = 6,
    //! Removal certificates a release presents (pool.h RemovalCertificate;
    //! captured-veto fix A). May span more than 8 chunks, like POOL_AUTH.
    REMOVAL = 7,
    //! The owner's release factor (the release record's route artifact) when
    //! it travels as witness data. Used only under the paired proof
    //! transaction; the release record in the outputs then has an empty
    //! artifact. Unknown under the OP_RETURN carrier.
    RELEASE_ARTIFACT = 8,
};

//! The kinds that hold signatures or proofs and so ALWAYS travel as WITNESS
//! data when the profile's carrier is the paired proof transaction: POOL_AUTH,
//! REMOVAL and RELEASE_ARTIFACT. Under the OP_RETURN carrier every kind is in
//! outputs. (A release record or a claim certificate too large for its
//! OP_RETURN carriers also travels as witness data: IsWitnessCarriedRecord.)
bool IsWitnessCarriedKind(RecordKind kind);

//! Chunk ceiling of a kind: 255 for POOL_AUTH and REMOVAL (one SLH-DSA
//! signature is 7,856 to 49,856 bytes), 8 for every other kind.
uint8_t MaxRecordChunks(RecordKind kind);

//! The logical ENTRY record (recovery BIP §"Recovery record"). Field order is
//! the v1 byte order.
struct RecoveryRecord {
    uint16_t recovery_record_version{2};
    uint256 network_id;
    uint256 activation_id;
    uint256 conditional_profile_hash;
    uint256 automatic_factor_registry_hash;
    uint256 post_quantum_native_registry_hash;
    uint256 recovery_profile_id;
    uint256 recovery_profile_hash;
    uint256 recovery_policy_id;
    uint256 recovery_nonce;
    uint256 recovery_id;
    uint256 source_set_hash;
    uint256 source_classification_hash;
    uint256 recovery_outputs_hash;
    uint256 optional_watermark_assessment_hash; //!< zero = absent
    uint256 record_hash;                        //!< over all preceding bytes
};

//! One reassembled recovery carrier: the kind and the raw record body.
struct RecoveryCarrierPayload {
    RecordKind kind{RecordKind::ENTRY};
    std::vector<unsigned char> payload;
};

//! One release item: the original-source package for a single spent recovery
//! output (its nonce + descriptors), enabling recomputation of that output's
//! committed source_set_hash / source_classification_hash / recovery_id from
//! current-transaction data alone.
struct ReleaseItem {
    uint256 recovery_nonce;
    std::vector<SourceDescriptor> sources;
    //! Destination-shape disclosure: the witness script of this
    //! item's destination output when, and only when, that output is a P2WSH.
    //! A P2WSH program hides its script, so a destination that is itself a
    //! recovery template cannot be told from any other P2WSH by its bytes;
    //! the release therefore reveals the script and the node checks that it
    //! hashes to the program and is NOT a recovery template. Empty for every
    //! other destination type (a non-empty value there is non-canonical).
    std::vector<unsigned char> destination_witness_script;
};

//! The v1 owner RELEASE record (single or aggregate): a shared route and one aggregate proof
//! artifact over an ORDERED list of items, aligned 1:1 with the transaction's
//! recovery inputs (and thus its verified change outputs). A single-item
//! release is the n_items == 1 case of the same structure. Byte layout:
//! u16le version(=2) || u8 route_number || u32le n_items ||
//! n_items * ( recovery_nonce(32) || u32le n_sources ||
//!             n_sources * EncodeSourceDescriptor ||
//!             u32le dest_script_len || dest_script ) ||
//! u32le artifact_len || artifact.
//! route_number: 1 = pre-committed authority, 2 = release-proved. There is no
//! entry-attested route.
struct ReleaseRecord {
    uint16_t release_record_version{2};
    uint8_t route_number{0};
    std::vector<ReleaseItem> items;
    std::vector<unsigned char> route_artifact;
};

std::vector<unsigned char> EncodeReleaseRecord(const ReleaseRecord& rec);

//! Strict decode: exact consumption (no trailing bytes), version 2, route
//! ordinal 1..2, bounded source count. std::nullopt on any violation.
std::optional<ReleaseRecord> DecodeReleaseRecord(const std::vector<unsigned char>& payload);

//! What a certificate is for.
enum class CertKind : uint8_t {
    CLAIM = 0,    //!< a provisional release of a RECOVERY output under an evidence class
    FINALITY = 1, //!< the disposition of a RESERVE output
};

//! The dispositions a finality certificate may declare (recovery BIP
//! "Reserve"). Consensus checks the number, the amounts, the destination
//! shape and the heights; it does not check that the disposition is right.
enum class Disposition : uint8_t {
    NONE = 0,               //!< a CLAIM certificate
    CLAIMANT = 1,           //!< release to the successful claimant
    COMPETING_CLAIMANT = 2, //!< release to a successful competing claimant
    CONTINUED_RESERVE = 3,  //!< part or all stays in reserve
    COSTS = 4,              //!< payment of defined costs or damages
};

//! Disposition value 5 was a "public-good disposition". Recovered coins are
//! held and are not disposed of, so the value is refused: a
//! certificate that declares it does not decode, and the release rule gives
//! the refusal its own reason (qsave-disposition-not-permitted).
inline constexpr uint8_t RETIRED_DISPOSITION_PUBLIC_GOOD{5};

//! True when `payload` is a version 3 or 4 certificate whose disposition byte is
//! the retired value. Such a payload never decodes; this lets a validator
//! say why.
bool CertificateDeclaresRetiredDisposition(const std::vector<unsigned char>& payload);

//! One destination of a version 4 certificate: what it receives, where, and
//! the witness-script disclosure when the script is a P2WSH.
struct ClaimDestination {
    int64_t amount{0};
    std::vector<unsigned char> script;
    std::vector<unsigned char> witness_script;
};

//! A release on evidence that pays ONE destination is a version 3 certificate
//! and nothing else; one that divides the output between two or more is a
//! version 4 certificate and nothing else (a list of one does not decode), so
//! a release has one encoding. PROVISIONAL: the ceiling is a constant of this
//! build, not profile data, and may change.
inline constexpr uint16_t CLAIM_CERT_VERSION_SINGLE{3};
inline constexpr uint16_t CLAIM_CERT_VERSION_LIST{4};
inline constexpr size_t MIN_CLAIM_DESTINATIONS{2};
inline constexpr size_t MAX_CLAIM_DESTINATIONS{8};

//! The v3 CLAIM_CERT record: a statement by the keyholders of one level
//! committing a claim to an evidence class, the amounts and the destination,
//! plus the source package that recomputes the spent output's recovery
//! identifier. The Profile S signatures are NOT in it; they are in the
//! POOL_AUTH record and sign the certificate hash. Byte layout:
//! u16le version(=3) || u8 cert_kind || u8 disposition || u8 level ||
//! u8 evidence_class || claim_hash(32) || s64le claimant_amount ||
//! s64le destination_amount || s64le reserve_amount || recovery_nonce(32) ||
//! u32le n_sources || n_sources * EncodeSourceDescriptor ||
//! u32le claimant_script_len || claimant_script ||
//! u32le witness_script_len || claimant_witness_script || u16le excluded_veto.
//!
//! The v4 CLAIM_CERT record (a destination list) is the same up to and
//! including the sources, then:
//! u8 n_destinations (2..MAX_CLAIM_DESTINATIONS) || n_destinations *
//! ( s64le amount || u32le script_len || script ||
//!   u32le witness_script_len || witness_script ) || u16le excluded_veto.
//! The same binding tag and the same certificate-hash tag sign both versions;
//! the version field is in the signed bytes.
struct ClaimCertificate {
    uint16_t certificate_version{3};
    CertKind cert_kind{CertKind::CLAIM};
    Disposition disposition{Disposition::NONE};
    //! Which level of the control structure signs (pool.h). The level decides
    //! the groups, the thresholds and the delay.
    uint8_t level{0};
    uint8_t evidence_class{0};
    //! The hash of the claim package the keyholders reviewed (recovery BIP
    //! "Claim package"). Opaque to consensus; committed by the pending and
    //! reserve outputs so that watchers can match them to a claim.
    uint256 claim_hash;
    //! The value of vout[0]: the claimant output when the level has no delay,
    //! else the pending output.
    int64_t claimant_amount{0};
    //! What the destination receives. Equal to claimant_amount when the level
    //! has no delay; otherwise the difference is the fee of the completing
    //! transaction, fixed here by the keyholders so that whoever completes
    //! the release cannot choose it.
    int64_t destination_amount{0};
    int64_t reserve_amount{0};
    uint256 recovery_nonce;
    std::vector<SourceDescriptor> sources;
    //! The destination scriptPubKey.
    std::vector<unsigned char> claimant_script;
    //! Destination-shape disclosure for the destination; same rule as
    //! ReleaseItem::destination_witness_script.
    std::vector<unsigned char> claimant_witness_script;
    //! Veto holders (bit i = holder i) this release leaves out of its pending
    //! output's veto limb. Non-zero only under captured-veto fix A, and then
    //! the transaction must carry a removal certificate for exactly these.
    uint16_t excluded_veto{0};
    //! Version 4 only: the destinations, two or more, in the order of the
    //! outputs that pay them. Empty in a version 3 certificate. A version 4
    //! certificate has no claimant_script and no claimant_witness_script, and
    //! its destination_amount is the SUM of the amounts listed here.
    std::vector<ClaimDestination> destinations;
};

//! A veto (action 1) or the confirmation of a veto (action 2, captured-veto
//! fix C only) by veto holder `holder`. Byte layout: u8 version(=1) ||
//! u8 action || u8 holder. The Profile S signature is in the POOL_AUTH record.
//! Under the two-holder rule (option B, PROVISIONAL) a veto (action 1) has a
//! fourth byte, the second holder, above the first. A record of three bytes
//! has one holder (holder2 = 0xff).
struct VetoRecord {
    uint8_t version{1};
    uint8_t action{0};
    uint8_t holder{0};
    uint8_t holder2{0xff};
};
std::vector<unsigned char> EncodeVetoRecord(const VetoRecord& rec);
std::optional<VetoRecord> DecodeVetoRecord(const std::vector<unsigned char>& payload);

std::vector<unsigned char> EncodeClaimCertificate(const ClaimCertificate& cert);
std::optional<ClaimCertificate> DecodeClaimCertificate(const std::vector<unsigned char>& payload);

//! recovery_id = TaggedHash("PQRECOVERY/recovery-id/v1", network_id ||
//! activation_id || recovery_profile_id || recovery_policy_id ||
//! conditional_profile_hash || source_set_hash || source_classification_hash
//! || recovery_nonce) — the BIP's non-circular construction verbatim.
uint256 ComputeRecoveryId(const RecoveryRecord& rec);

//! TaggedHash("PQRECOVERY/source-set/v1", concat(EncodeSourceDescriptor))
//! over descriptors in input-index order.
uint256 SourceSetHash(const std::vector<SourceDescriptor>& sources);

//! TaggedHash("PQRECOVERY/source-classification/v1", one classification byte
//! per descriptor in input-index order).
uint256 SourceClassificationHash(const std::vector<SourceDescriptor>& sources);

//! TaggedHash("PQRECOVERY/recovery-outputs/v1", per listed vout:
//! u32le index || s64le value || u32le script_len || script bytes).
uint256 RecoveryOutputsHash(const CTransaction& tx, const std::vector<uint32_t>& recovery_vouts);

//! record_hash over the v1 ENTRY preimage (everything before the hash field).
uint256 ComputeRecordHash(const RecoveryRecord& rec);

//! v1 ENTRY body (including the trailing record_hash field, which is
//! recomputed from the preceding bytes — never trusted from the caller).
std::vector<unsigned char> EncodeEntryRecord(const RecoveryRecord& rec);

//! Strict v2 ENTRY decode: exact length, version 2, record_hash equal to the
//! recomputation. Returns std::nullopt on any violation (caller maps to
//! MALFORMED_QSAVE_RECOVERY_RECORD).
std::optional<RecoveryRecord> DecodeEntryRecord(const std::vector<unsigned char>& payload);

//! True iff `out` is a recovery-record carrier output under `recovery_magic`
//! (OP_RETURN, single data push, magic + kind + framing prefix present).
bool IsRecoveryCarrierOutput(const CTxOut& out, const std::vector<unsigned char>& recovery_magic);

//! Scan tx.vout for recovery carriers, enforce the framing rules above, and
//! reassemble at most ONE logical record per kind. Returns false with
//! `reason` (an errors:: constant) on duplicate kinds, framing violations,
//! index gaps/duplicates, or empty chunks. `found` is emptied first; vout
//! indexes of every carrier output are appended to `carrier_vouts` in
//! ascending order.
bool ExtractRecoveryCarriers(const CTransaction& tx,
                             const std::vector<unsigned char>& recovery_magic,
                             std::vector<RecoveryCarrierPayload>& found,
                             std::vector<uint32_t>& carrier_vouts,
                             const char*& reason);

//! The one chunk payload size of a canonical recovery carrier: entry record,
//! release record or claim certificate. Every chunk but the last carries
//! exactly this many payload bytes.
inline constexpr size_t RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES = 400;

//! The most bytes of one record that its OP_RETURN carriers hold: eight chunks
//! of RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES (3,200 bytes).
inline constexpr size_t MAX_OUTPUT_RECORD_BYTES = 8 * RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES;

//! The most bytes of a release record or a claim certificate that travels as
//! witness data. A record of
//! ONE source that the decoders admit always fits: a source descriptor is at
//! most 110,064 bytes (a scriptPubKey of 10,000 and an executed path of
//! 100,000, source.cpp), and a certificate adds at most eight destinations
//! with a disclosed script of 10,000 bytes each. The bytes are witness data of
//! a transaction in the block, so the block weight limit counts each one, the
//! recovery fee-rate cap is computed over them (RecoveryFeeWeight), and the
//! QSAVE cost of the transaction is charged one unit for each. A constant of
//! this build and not profile data, so that no profile hash changes.
inline constexpr size_t MAX_WITNESS_RECORD_BYTES = 200'000;

//! Whether a record of `kind` with a payload of `payload_bytes` travels as
//! witness data under the paired proof transaction. The kinds of
//! IsWitnessCarriedKind always do. A RELEASE record or a CLAIM_CERT does when,
//! and only when, it does not fit its OP_RETURN carriers
//! (payload_bytes > MAX_OUTPUT_RECORD_BYTES). The size decides, never the
//! sender: a record that fits is in the outputs and nowhere else, one that
//! does not is in the witness and nowhere else, so a release has ONE
//! encoding and every release that was valid before this rule is unchanged
//! byte for byte.
bool IsWitnessCarriedRecord(RecordKind kind, size_t payload_bytes);

//! The canonical-carrier rule for a transaction that creates or spends a
//! recovery output: the outputs from `first_carrier_vout` to the end are, byte for
//! byte, the carrier scripts BuildRecoveryCarrierScripts produces for
//! `payload` at RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES, each with value zero.
//! A record therefore has exactly one valid chunk split and one valid push
//! encoding. The caller rejects with qsave-carrier-layout-noncanonical.
bool CheckCanonicalRecordCarriers(const CTransaction& tx,
                                  const std::vector<unsigned char>& recovery_magic,
                                  RecordKind kind,
                                  const std::vector<unsigned char>& payload,
                                  uint32_t first_carrier_vout);

//! The part of a release record that the exact-transaction digest binds: the
//! tagged hash of the record encoded with an EMPTY proof artifact. The
//! artifact is left out because it signs the digest.
uint256 ReleaseRecordBinding(const ReleaseRecord& rec);

//! The same for a claim certificate: the tagged hash of the whole
//! certificate. The Profile S signatures are in another record (POOL_AUTH),
//! which the digest leaves out because they sign the certificate hash, which
//! commits to the digest.
uint256 ClaimCertificateBinding(const ClaimCertificate& cert);

//! The same for a veto record.
uint256 VetoRecordBinding(const VetoRecord& rec);

//! A run of canonical carriers: the outputs from `first_carrier_vout` on are,
//! byte for byte and with value zero, the carrier scripts of `payload`. On
//! success `next_vout` is the index after the run. CheckCanonicalRecordCarriers
//! is this with the run required to end the transaction.
bool CheckCanonicalRecordCarrierRun(const CTransaction& tx,
                                    const std::vector<unsigned char>& recovery_magic,
                                    RecordKind kind,
                                    const std::vector<unsigned char>& payload,
                                    uint32_t first_carrier_vout,
                                    uint32_t& next_vout);

//! What a transaction that spends a template output carries, read through the
//! carrier the profile names. PROVISIONAL: the carrier is not fixed and may change.
//!  - OP_RETURN carrier: every record is in the transaction's own outputs
//!    (ExtractRecoveryCarriers).
//!  - paired proof transaction: the small records (ENTRY, VETO, and a RELEASE
//!    or CLAIM_CERT of at most MAX_OUTPUT_RECORD_BYTES) are in the outputs; a
//!    witness-carried kind in an output is refused.
//!    If any witness-carried record exists, the transaction's last output is
//!    the reserved carrier output (pair.h rule 1) and the records are the
//!    witness of the proof transaction that spends it: one stack item per
//!    record, `recovery_magic(16) || kind(1) || payload`, kinds strictly
//!    ascending, no empty payload, nothing else. A RELEASE or CLAIM_CERT item
//!    is admitted there only above MAX_OUTPUT_RECORD_BYTES and at most
//!    MAX_WITNESS_RECORD_BYTES; a kind found both in the outputs and in the
//!    witness is refused. A carrier output with no proof transaction given is
//!    qsave-pair-proof-tx-missing.
struct CarriedRecords {
    std::vector<RecoveryCarrierPayload> records; //!< ascending kind
    std::vector<uint32_t> record_vouts;          //!< outputs that are OP_RETURN record carriers
    bool pair_carrier_output{false};             //!< the last output is the reserved carrier output
    //! The witness items of the proof transaction that follow
    //! its record items. They are the factor bundle of a release's fee-only
    //! inputs (pair.h ReadPairWitnessItems). Empty when there are none.
    //! ReadCarriedRecords has read them as canonical chunks (it refuses
    //! anything else); the bundle inside is the caller's to parse.
    std::vector<std::vector<unsigned char>> bundle_items;
};
//! Whether `record` travels as witness data under `profile`: the paired proof
//! transaction, and IsWitnessCarriedRecord. ReadCarriedRecords has held every
//! record it returns to this, so it also says where a record it returned was.
bool TravelsInWitness(const QSAVEProductionProfile& profile, const RecoveryCarrierPayload& record);
bool ReadCarriedRecords(const CTransaction& tx,
                        const CTransaction* proof_tx,
                        const QSAVEProductionProfile& profile,
                        CarriedRecords& out,
                        const char*& reason);

//! The one layout of everything after the plain outputs, under either carrier.
//! `ordered` are the records the transaction must carry, in order. Each record
//! that travels in outputs under this profile must be there as its canonical
//! carrier run, in that order; then, if any record travels as witness data,
//! exactly one more output: the reserved carrier output; then nothing. The
//! caller rejects with qsave-carrier-layout-noncanonical.
//! `pair_output_required`: the transaction has the reserved carrier output
//! even when no record travels as witness data (its proof transaction holds
//! the factor bundle of fee-only inputs).
bool CheckRecordLayout(const CTransaction& tx,
                       const QSAVEProductionProfile& profile,
                       uint32_t first_vout,
                       const std::vector<const RecoveryCarrierPayload*>& ordered,
                       bool pair_output_required = false);

//! Producer: the witness stack of the proof transaction for `records`
//! (ascending kind; only witness-carried kinds).
std::vector<std::vector<unsigned char>> BuildPairRecordWitness(
    const std::vector<unsigned char>& recovery_magic,
    const std::vector<RecoveryCarrierPayload>& records);

//! Reader of that witness; false with a reason for anything but the one form.
//! `bundle_start` null: every item is a record. Not null: the
//! records are the leading items that begin with the recovery magic (none
//! is allowed), and *bundle_start is the index of the first item after
//! them; what follows is read by pair.h ReadPairWitnessItems.
bool ReadPairRecordWitness(const CTransaction& proof_tx,
                           const std::vector<unsigned char>& recovery_magic,
                           std::vector<RecoveryCarrierPayload>& out,
                           const char*& reason,
                           size_t* bundle_start = nullptr);

//! Whether a proof transaction's witness is in the record form (its first
//! stack item starts with the recovery magic) and not the spend-bundle form.
bool IsPairRecordWitness(const CTransaction& proof_tx, const std::vector<unsigned char>& recovery_magic);

//! The weight the recovery fee-rate cap is computed from: the transaction and,
//! when its signatures travel in a proof transaction, that transaction too
//! (the spend pays for both).
int64_t RecoveryFeeWeight(const CTransaction& tx, const CTransaction* proof_tx);

//! Encode one record body as carrier output scriptPubKeys (test/RPC builder
//! side; chunking at `max_chunk_payload` bytes, 1..MaxRecordChunks(kind) chunks).
std::vector<std::vector<unsigned char>> BuildRecoveryCarrierScripts(
    const std::vector<unsigned char>& recovery_magic,
    RecordKind kind,
    const std::vector<unsigned char>& payload,
    size_t max_chunk_payload);

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_RECORD_H
