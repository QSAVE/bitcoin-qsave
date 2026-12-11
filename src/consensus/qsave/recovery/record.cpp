// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/record.h>

#include <consensus/qsave/errors.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/profile.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <primitives/transaction.h>
#include <script/script.h>

#include <algorithm>
#include <map>
#include <span>
#include <string>

namespace QSAVE {
namespace recovery {

namespace {

constexpr size_t MAGIC_LEN = 16;
constexpr size_t FRAME_LEN = MAGIC_LEN + 3; // magic || kind || chunk_index || chunk_total
constexpr uint8_t MAX_CHUNKS = 8;
static_assert(MAX_OUTPUT_RECORD_BYTES == MAX_CHUNKS * RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES);
constexpr size_t ENTRY_BODY_LEN = 2 + 14 * 32 + 32; // version + 14 fields + record_hash
constexpr uint16_t ENTRY_RECORD_VERSION = 2;
constexpr uint16_t RELEASE_RECORD_VERSION = 2;
constexpr uint8_t MAX_ROUTE_NUMBER = 2; // 1 pre-committed, 2 release-proved
//! Bound on a disclosed destination witness script (script.h MAX_SCRIPT_SIZE).
constexpr uint32_t MAX_DISCLOSED_SCRIPT_BYTES = 10000;

uint256 RecordTaggedHash(const std::string& tag, const std::vector<unsigned char>& msg)
{
    uint256 tag_hash;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size())
        .Finalize(tag_hash.begin());
    uint256 out;
    CSHA256()
        .Write(tag_hash.begin(), 32)
        .Write(tag_hash.begin(), 32)
        .Write(msg.data(), msg.size())
        .Finalize(out.begin());
    return out;
}

void AppendU256(std::vector<unsigned char>& out, const uint256& v)
{
    out.insert(out.end(), v.begin(), v.end());
}
void AppendU16(std::vector<unsigned char>& out, uint16_t v)
{
    out.push_back(v & 0xff);
    out.push_back((v >> 8) & 0xff);
}
void AppendU32(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back((v >> (8 * i)) & 0xff);
}
void AppendI64(std::vector<unsigned char>& out, int64_t v)
{
    const auto u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; ++i) out.push_back((u >> (8 * i)) & 0xff);
}

uint256 ReadU256(const std::vector<unsigned char>& in, size_t& pos)
{
    uint256 out;
    std::copy(in.begin() + pos, in.begin() + pos + 32, out.begin());
    pos += 32;
    return out;
}

bool IsKnownKind(uint8_t kind)
{
    switch (static_cast<RecordKind>(kind)) {
    case RecordKind::ENTRY:
    case RecordKind::RELEASE:
    case RecordKind::CLAIM_CERT:
    case RecordKind::FINALITY_CERT:
    case RecordKind::POOL_AUTH:
    case RecordKind::VETO:
    case RecordKind::REMOVAL:
    case RecordKind::RELEASE_ARTIFACT:
        return true;
    }
    return false;
}

//! The single data push of an OP_RETURN output, or nullopt when the script is
//! not exactly OP_RETURN + one canonical push.
std::optional<std::vector<unsigned char>> SingleOpReturnPush(const CTxOut& out)
{
    const CScript& spk = out.scriptPubKey;
    CScript::const_iterator it = spk.begin();
    opcodetype op;
    std::vector<unsigned char> data;
    if (!spk.GetOp(it, op, data) || op != OP_RETURN) return std::nullopt;
    if (!spk.GetOp(it, op, data) || op > OP_PUSHDATA4) return std::nullopt;
    if (it != spk.end()) return std::nullopt;
    return data;
}

//! v2 ENTRY preimage: every field before record_hash, in declaration order.
std::vector<unsigned char> EntryPreimage(const RecoveryRecord& rec)
{
    std::vector<unsigned char> out;
    AppendU16(out, rec.recovery_record_version);
    AppendU256(out, rec.network_id);
    AppendU256(out, rec.activation_id);
    AppendU256(out, rec.conditional_profile_hash);
    AppendU256(out, rec.automatic_factor_registry_hash);
    AppendU256(out, rec.post_quantum_native_registry_hash);
    AppendU256(out, rec.recovery_profile_id);
    AppendU256(out, rec.recovery_profile_hash);
    AppendU256(out, rec.recovery_policy_id);
    AppendU256(out, rec.recovery_nonce);
    AppendU256(out, rec.recovery_id);
    AppendU256(out, rec.source_set_hash);
    AppendU256(out, rec.source_classification_hash);
    AppendU256(out, rec.recovery_outputs_hash);
    AppendU256(out, rec.optional_watermark_assessment_hash);
    return out;
}

} // namespace

uint256 ComputeRecoveryId(const RecoveryRecord& rec)
{
    std::vector<unsigned char> pre;
    AppendU256(pre, rec.network_id);
    AppendU256(pre, rec.activation_id);
    AppendU256(pre, rec.recovery_profile_id);
    AppendU256(pre, rec.recovery_policy_id);
    AppendU256(pre, rec.conditional_profile_hash);
    AppendU256(pre, rec.source_set_hash);
    AppendU256(pre, rec.source_classification_hash);
    AppendU256(pre, rec.recovery_nonce);
    return RecordTaggedHash("PQRECOVERY/recovery-id/v1", pre);
}

uint256 SourceSetHash(const std::vector<SourceDescriptor>& sources)
{
    std::vector<unsigned char> pre;
    for (const SourceDescriptor& sd : sources) {
        const std::vector<unsigned char> enc = EncodeSourceDescriptor(sd);
        pre.insert(pre.end(), enc.begin(), enc.end());
    }
    return RecordTaggedHash("PQRECOVERY/source-set/v1", pre);
}

uint256 SourceClassificationHash(const std::vector<SourceDescriptor>& sources)
{
    std::vector<unsigned char> pre;
    for (const SourceDescriptor& sd : sources) {
        pre.push_back(static_cast<unsigned char>(sd.classification));
    }
    return RecordTaggedHash("PQRECOVERY/source-classification/v1", pre);
}

uint256 RecoveryOutputsHash(const CTransaction& tx, const std::vector<uint32_t>& recovery_vouts)
{
    std::vector<unsigned char> pre;
    for (const uint32_t vout : recovery_vouts) {
        AppendU32(pre, vout);
        const CTxOut& out = tx.vout.at(vout);
        AppendI64(pre, out.nValue);
        AppendU32(pre, static_cast<uint32_t>(out.scriptPubKey.size()));
        pre.insert(pre.end(), out.scriptPubKey.begin(), out.scriptPubKey.end());
    }
    return RecordTaggedHash("PQRECOVERY/recovery-outputs/v1", pre);
}

uint256 ComputeRecordHash(const RecoveryRecord& rec)
{
    return RecordTaggedHash("PQRECOVERY/record-hash/v1", EntryPreimage(rec));
}

std::vector<unsigned char> EncodeEntryRecord(const RecoveryRecord& rec)
{
    std::vector<unsigned char> out = EntryPreimage(rec);
    AppendU256(out, ComputeRecordHash(rec)); // never trust a caller-supplied hash
    return out;
}

std::optional<RecoveryRecord> DecodeEntryRecord(const std::vector<unsigned char>& payload)
{
    if (payload.size() != ENTRY_BODY_LEN) return std::nullopt; // short/overlong/trailing
    RecoveryRecord rec;
    rec.recovery_record_version =
        static_cast<uint16_t>(payload[0]) | (static_cast<uint16_t>(payload[1]) << 8);
    if (rec.recovery_record_version != ENTRY_RECORD_VERSION) return std::nullopt;
    size_t pos = 2;
    rec.network_id = ReadU256(payload, pos);
    rec.activation_id = ReadU256(payload, pos);
    rec.conditional_profile_hash = ReadU256(payload, pos);
    rec.automatic_factor_registry_hash = ReadU256(payload, pos);
    rec.post_quantum_native_registry_hash = ReadU256(payload, pos);
    rec.recovery_profile_id = ReadU256(payload, pos);
    rec.recovery_profile_hash = ReadU256(payload, pos);
    rec.recovery_policy_id = ReadU256(payload, pos);
    rec.recovery_nonce = ReadU256(payload, pos);
    rec.recovery_id = ReadU256(payload, pos);
    rec.source_set_hash = ReadU256(payload, pos);
    rec.source_classification_hash = ReadU256(payload, pos);
    rec.recovery_outputs_hash = ReadU256(payload, pos);
    rec.optional_watermark_assessment_hash = ReadU256(payload, pos);
    rec.record_hash = ReadU256(payload, pos);
    if (rec.record_hash != ComputeRecordHash(rec)) return std::nullopt;
    return rec;
}

std::vector<unsigned char> EncodeReleaseRecord(const ReleaseRecord& rec)
{
    std::vector<unsigned char> out;
    AppendU16(out, rec.release_record_version);
    out.push_back(rec.route_number);
    AppendU32(out, static_cast<uint32_t>(rec.items.size()));
    for (const ReleaseItem& item : rec.items) {
        AppendU256(out, item.recovery_nonce);
        AppendU32(out, static_cast<uint32_t>(item.sources.size()));
        for (const SourceDescriptor& sd : item.sources) {
            const std::vector<unsigned char> enc = EncodeSourceDescriptor(sd);
            out.insert(out.end(), enc.begin(), enc.end());
        }
        AppendU32(out, static_cast<uint32_t>(item.destination_witness_script.size()));
        out.insert(out.end(), item.destination_witness_script.begin(),
                   item.destination_witness_script.end());
    }
    AppendU32(out, static_cast<uint32_t>(rec.route_artifact.size()));
    out.insert(out.end(), rec.route_artifact.begin(), rec.route_artifact.end());
    return out;
}

std::optional<ReleaseRecord> DecodeReleaseRecord(const std::vector<unsigned char>& payload)
{
    constexpr uint32_t MAX_RELEASE_ITEMS = 4096;
    constexpr uint32_t MAX_SOURCES_PER_ITEM = 4096;
    constexpr uint32_t MAX_ARTIFACT_BYTES = 1 << 20;
    if (payload.size() < 2 + 1 + 4 + 4) return std::nullopt;
    ReleaseRecord rec;
    size_t pos = 0;
    rec.release_record_version =
        static_cast<uint16_t>(payload[0]) | (static_cast<uint16_t>(payload[1]) << 8);
    pos = 2;
    if (rec.release_record_version != RELEASE_RECORD_VERSION) return std::nullopt;
    rec.route_number = payload[pos++];
    if (rec.route_number < 1 || rec.route_number > MAX_ROUTE_NUMBER) return std::nullopt;
    if (payload.size() - pos < 4) return std::nullopt;
    uint32_t n_items = 0;
    for (int i = 0; i < 4; ++i) n_items |= static_cast<uint32_t>(payload[pos + i]) << (8 * i);
    pos += 4;
    if (n_items == 0 || n_items > MAX_RELEASE_ITEMS) return std::nullopt;
    rec.items.reserve(n_items);
    for (uint32_t k = 0; k < n_items; ++k) {
        ReleaseItem item;
        if (payload.size() - pos < 32 + 4) return std::nullopt;
        item.recovery_nonce = ReadU256(payload, pos);
        uint32_t n_sources = 0;
        for (int i = 0; i < 4; ++i) n_sources |= static_cast<uint32_t>(payload[pos + i]) << (8 * i);
        pos += 4;
        if (n_sources == 0 || n_sources > MAX_SOURCES_PER_ITEM) return std::nullopt;
        item.sources.reserve(n_sources);
        for (uint32_t i = 0; i < n_sources; ++i) {
            SourceDescriptor sd;
            if (!DecodeSourceDescriptor(payload, pos, sd)) return std::nullopt;
            item.sources.push_back(std::move(sd));
        }
        if (payload.size() - pos < 4) return std::nullopt;
        uint32_t dest_len = 0;
        for (int i = 0; i < 4; ++i) dest_len |= static_cast<uint32_t>(payload[pos + i]) << (8 * i);
        pos += 4;
        if (dest_len > MAX_DISCLOSED_SCRIPT_BYTES || payload.size() - pos < dest_len) return std::nullopt;
        item.destination_witness_script.assign(payload.begin() + pos, payload.begin() + pos + dest_len);
        pos += dest_len;
        rec.items.push_back(std::move(item));
    }
    if (payload.size() - pos < 4) return std::nullopt;
    uint32_t artifact_len = 0;
    for (int i = 0; i < 4; ++i) artifact_len |= static_cast<uint32_t>(payload[pos + i]) << (8 * i);
    pos += 4;
    if (artifact_len > MAX_ARTIFACT_BYTES || payload.size() - pos != artifact_len) {
        return std::nullopt; // truncation or trailing bytes
    }
    rec.route_artifact.assign(payload.begin() + pos, payload.end());
    return rec;
}

bool IsWitnessCarriedKind(RecordKind kind)
{
    return kind == RecordKind::POOL_AUTH || kind == RecordKind::REMOVAL || kind == RecordKind::RELEASE_ARTIFACT;
}

bool IsWitnessCarriedRecord(RecordKind kind, size_t payload_bytes)
{
    if (IsWitnessCarriedKind(kind)) return true;
    return (kind == RecordKind::RELEASE || kind == RecordKind::CLAIM_CERT) && payload_bytes > MAX_OUTPUT_RECORD_BYTES;
}

bool TravelsInWitness(const QSAVEProductionProfile& profile, const RecoveryCarrierPayload& record)
{
    return profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX && IsWitnessCarriedRecord(record.kind, record.payload.size());
}

int64_t RecoveryFeeWeight(const CTransaction& tx, const CTransaction* proof_tx)
{
    return GetTransactionWeight(tx) + (proof_tx != nullptr ? GetTransactionWeight(*proof_tx) : 0);
}

std::vector<std::vector<unsigned char>> BuildPairRecordWitness(
    const std::vector<unsigned char>& recovery_magic,
    const std::vector<RecoveryCarrierPayload>& records)
{
    std::vector<std::vector<unsigned char>> stack;
    for (const RecoveryCarrierPayload& r : records) {
        std::vector<unsigned char> item = recovery_magic;
        item.push_back(static_cast<unsigned char>(r.kind));
        item.insert(item.end(), r.payload.begin(), r.payload.end());
        stack.push_back(std::move(item));
    }
    return stack;
}

bool IsPairRecordWitness(const CTransaction& proof_tx, const std::vector<unsigned char>& recovery_magic)
{
    if (proof_tx.vin.size() != 1 || recovery_magic.size() != MAGIC_LEN) return false;
    const auto& stack = proof_tx.vin[0].scriptWitness.stack;
    return !stack.empty() && stack[0].size() > MAGIC_LEN &&
           std::equal(recovery_magic.begin(), recovery_magic.end(), stack[0].begin());
}

bool ReadPairRecordWitness(const CTransaction& proof_tx,
                           const std::vector<unsigned char>& recovery_magic,
                           std::vector<RecoveryCarrierPayload>& out,
                           const char*& reason,
                           size_t* bundle_start)
{
    out.clear();
    reason = errors::QSAVE_PAIR_WITNESS_NONCANONICAL;
    if (proof_tx.vin.size() != 1 || recovery_magic.size() != MAGIC_LEN) return false;
    const auto& full_stack = proof_tx.vin[0].scriptWitness.stack;
    if (full_stack.empty()) return false;
    // The record items: all of them, or the leading ones that begin
    // with the recovery magic.
    size_t n_records = full_stack.size();
    if (bundle_start != nullptr) {
        n_records = 0;
        while (n_records < full_stack.size() && full_stack[n_records].size() > MAGIC_LEN &&
               std::equal(recovery_magic.begin(), recovery_magic.end(), full_stack[n_records].begin())) {
            ++n_records;
        }
        *bundle_start = n_records;
    }
    // At most one item for each witness-carried kind.
    if (n_records > 3) return false;
    const std::span<const std::vector<unsigned char>> stack{full_stack.data(), n_records};
    for (const std::vector<unsigned char>& item : stack) {
        if (item.size() <= MAGIC_LEN + 1) return false; // no empty payload
        if (!std::equal(recovery_magic.begin(), recovery_magic.end(), item.begin())) return false;
        const uint8_t kind = item[MAGIC_LEN];
        const size_t payload_bytes = item.size() - MAGIC_LEN - 1;
        // A release record or a claim certificate is here only when it does
        // not fit its OP_RETURN carriers, and never above the
        // ceiling: one that fits has its one encoding in the outputs.
        if (!IsKnownKind(kind) || !IsWitnessCarriedRecord(static_cast<RecordKind>(kind), payload_bytes)) return false;
        if (!IsWitnessCarriedKind(static_cast<RecordKind>(kind)) && payload_bytes > MAX_WITNESS_RECORD_BYTES) return false;
        if (!out.empty() && static_cast<uint8_t>(out.back().kind) >= kind) return false; // ascending, none twice
        RecoveryCarrierPayload p;
        p.kind = static_cast<RecordKind>(kind);
        p.payload.assign(item.begin() + MAGIC_LEN + 1, item.end());
        out.push_back(std::move(p));
    }
    reason = nullptr;
    return true;
}

bool ReadCarriedRecords(const CTransaction& tx,
                        const CTransaction* proof_tx,
                        const QSAVEProductionProfile& profile,
                        CarriedRecords& out,
                        const char*& reason)
{
    out = CarriedRecords{};
    if (!profile.recovery.has_value()) {
        reason = errors::QSAVE_RECOVERY_PROFILE_MISSING;
        return false;
    }
    const std::vector<unsigned char>& magic = profile.recovery->recovery_magic;
    if (!ExtractRecoveryCarriers(tx, magic, out.records, out.record_vouts, reason)) return false;
    switch (profile.carrier_kind) {
    case CarrierKind::OUTPUT_OP_RETURN:
        // Every kind travels in outputs, except the one that exists only as
        // witness data.
        for (const RecoveryCarrierPayload& p : out.records) {
            if (p.kind == RecordKind::RELEASE_ARTIFACT) {
                reason = errors::MALFORMED_QSAVE_RECOVERY_RECORD;
                return false;
            }
        }
        if (proof_tx != nullptr) {
            reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
            return false;
        }
        return true;
    case CarrierKind::PAIRED_PROOF_TX: {
        for (const RecoveryCarrierPayload& p : out.records) {
            if (IsWitnessCarriedKind(p.kind)) {
                // Signatures in outputs under the witness carrier.
                reason = errors::QSAVE_PAIR_OPRETURN_CARRIER;
                return false;
            }
        }
        if (!CheckPairCarrierOutputs(tx, profile, out.pair_carrier_output, reason)) return false;
        if (!out.pair_carrier_output) {
            if (proof_tx != nullptr) {
                reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
                return false;
            }
            return true;
        }
        if (proof_tx == nullptr) {
            reason = errors::QSAVE_PAIR_PROOF_TX_MISSING;
            return false;
        }
        const COutPoint carrier_outpoint{tx.GetHash(), static_cast<uint32_t>(tx.vout.size() - 1)};
        if (!HasPairProofTxShape(*proof_tx, carrier_outpoint, *profile.pair)) {
            reason = errors::QSAVE_PAIR_PROOF_TX_SHAPE;
            return false;
        }
        std::vector<RecoveryCarrierPayload> witness_records;
        size_t bundle_start = 0;
        if (!ReadPairRecordWitness(*proof_tx, magic, witness_records, reason, &bundle_start)) return false;
        const auto& proof_stack = proof_tx->vin[0].scriptWitness.stack;
        if (bundle_start < proof_stack.size()) {
            // A factor bundle after the records. The two kinds of item
            // are told apart by how they begin: a record item with the 16
            // bytes of the recovery magic, a chunk item with the length byte
            // of its magic field (16) and then the spend magic. A profile in
            // which the recovery magic begins with that same run of bytes
            // could not tell them apart, and is refused this form.
            const std::vector<unsigned char>& spend_magic = profile.spend_magic;
            if (spend_magic.size() != MAGIC_LEN ||
                (magic[0] == MAGIC_LEN && std::equal(magic.begin() + 1, magic.end(), spend_magic.begin()))) {
                reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
                return false;
            }
            out.bundle_items.assign(proof_stack.begin() + bundle_start, proof_stack.end());
            // The items after the records are factor chunks in their one
            // canonical form, or the witness is not readable at all. Checked
            // here, so that no reader of this function takes another witness
            // for a release's.
            std::vector<QSAVECarrier> chunks;
            if (!ReadPairWitnessItems(out.bundle_items, spend_magic, profile.consensus_limits, chunks, reason)) return false;
            // A witness that is a bundle and nothing else belongs to a spend,
            // or to a release whose records are all in its outputs.
        }
        for (RecoveryCarrierPayload& p : witness_records) out.records.push_back(std::move(p));
        std::sort(out.records.begin(), out.records.end(),
                  [](const RecoveryCarrierPayload& a, const RecoveryCarrierPayload& b) { return a.kind < b.kind; });
        // One record of a kind, in one place: a release record or a claim
        // certificate in the outputs and another in the witness is refused.
        for (size_t i = 1; i < out.records.size(); ++i) {
            if (out.records[i - 1].kind == out.records[i].kind) {
                reason = errors::MALFORMED_QSAVE_RECOVERY_RECORD;
                return false;
            }
        }
        return true;
    }
    }
    reason = errors::QSAVE_UNKNOWN_PROFILE_VALUE;
    return false;
}

bool CheckRecordLayout(const CTransaction& tx,
                       const QSAVEProductionProfile& profile,
                       uint32_t first_vout,
                       const std::vector<const RecoveryCarrierPayload*>& ordered,
                       bool pair_output_required)
{
    if (!profile.recovery.has_value()) return false;
    const std::vector<unsigned char>& magic = profile.recovery->recovery_magic;
    const bool pair = profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX;
    uint32_t next = first_vout;
    bool any_witness = pair && pair_output_required;
    for (const RecoveryCarrierPayload* r : ordered) {
        if (r == nullptr) continue;
        if (pair && IsWitnessCarriedRecord(r->kind, r->payload.size())) {
            any_witness = true;
            continue;
        }
        if (!CheckCanonicalRecordCarrierRun(tx, magic, r->kind, r->payload, next, next)) return false;
    }
    if (any_witness) {
        // Exactly the reserved carrier output, last, value zero.
        if (!profile.pair.has_value() || next + 1 != tx.vout.size()) return false;
        if (tx.vout[next].nValue != 0 || tx.vout[next].scriptPubKey != profile.pair->carrier_script) return false;
        return true;
    }
    return next == tx.vout.size();
}

uint8_t MaxRecordChunks(RecordKind kind)
{
    return (kind == RecordKind::POOL_AUTH || kind == RecordKind::REMOVAL) ? 255 : MAX_CHUNKS;
}

std::vector<unsigned char> EncodeClaimCertificate(const ClaimCertificate& cert)
{
    std::vector<unsigned char> out;
    AppendU16(out, cert.certificate_version);
    out.push_back(static_cast<unsigned char>(cert.cert_kind));
    out.push_back(static_cast<unsigned char>(cert.disposition));
    out.push_back(cert.level);
    out.push_back(cert.evidence_class);
    AppendU256(out, cert.claim_hash);
    AppendI64(out, cert.claimant_amount);
    AppendI64(out, cert.destination_amount);
    AppendI64(out, cert.reserve_amount);
    AppendU256(out, cert.recovery_nonce);
    AppendU32(out, static_cast<uint32_t>(cert.sources.size()));
    for (const SourceDescriptor& sd : cert.sources) {
        const std::vector<unsigned char> enc = EncodeSourceDescriptor(sd);
        out.insert(out.end(), enc.begin(), enc.end());
    }
    if (cert.certificate_version == CLAIM_CERT_VERSION_LIST) {
        out.push_back(static_cast<unsigned char>(cert.destinations.size()));
        for (const ClaimDestination& d : cert.destinations) {
            AppendI64(out, d.amount);
            AppendU32(out, static_cast<uint32_t>(d.script.size()));
            out.insert(out.end(), d.script.begin(), d.script.end());
            AppendU32(out, static_cast<uint32_t>(d.witness_script.size()));
            out.insert(out.end(), d.witness_script.begin(), d.witness_script.end());
        }
    } else {
        AppendU32(out, static_cast<uint32_t>(cert.claimant_script.size()));
        out.insert(out.end(), cert.claimant_script.begin(), cert.claimant_script.end());
        AppendU32(out, static_cast<uint32_t>(cert.claimant_witness_script.size()));
        out.insert(out.end(), cert.claimant_witness_script.begin(), cert.claimant_witness_script.end());
    }
    AppendU16(out, cert.excluded_veto);
    return out;
}

bool CertificateDeclaresRetiredDisposition(const std::vector<unsigned char>& payload)
{
    return payload.size() >= 4 && payload[1] == 0 &&
           (payload[0] == CLAIM_CERT_VERSION_SINGLE || payload[0] == CLAIM_CERT_VERSION_LIST) &&
           payload[3] == RETIRED_DISPOSITION_PUBLIC_GOOD;
}

std::optional<ClaimCertificate> DecodeClaimCertificate(const std::vector<unsigned char>& payload)
{
    constexpr uint32_t MAX_SOURCES = 4096;
    // The shortest of either version: the fixed head, the source count, and
    // (v3) two script lengths or (v4) the destination count; every later
    // read checks what is left.
    if (payload.size() < 2 + 4 + 32 + 3 * 8 + 32 + 4 + 1) return std::nullopt;
    ClaimCertificate cert;
    size_t pos = 0;
    cert.certificate_version =
        static_cast<uint16_t>(payload[0]) | (static_cast<uint16_t>(payload[1]) << 8);
    pos = 2;
    if (cert.certificate_version != CLAIM_CERT_VERSION_SINGLE &&
        cert.certificate_version != CLAIM_CERT_VERSION_LIST) return std::nullopt;
    const uint8_t cert_kind = payload[pos++];
    const uint8_t disposition = payload[pos++];
    if (cert_kind > static_cast<uint8_t>(CertKind::FINALITY)) return std::nullopt;
    // Value 5 (the retired public-good disposition) and every
    // higher value are refused.
    if (disposition > static_cast<uint8_t>(Disposition::COSTS)) return std::nullopt;
    cert.cert_kind = static_cast<CertKind>(cert_kind);
    cert.disposition = static_cast<Disposition>(disposition);
    // A claim declares no disposition; a finality certificate declares one.
    if ((cert.cert_kind == CertKind::CLAIM) != (cert.disposition == Disposition::NONE)) return std::nullopt;
    cert.level = payload[pos++];
    cert.evidence_class = payload[pos++];
    cert.claim_hash = ReadU256(payload, pos);
    const auto read_i64 = [&](int64_t& v) {
        uint64_t u = 0;
        for (int i = 0; i < 8; ++i) u |= static_cast<uint64_t>(payload[pos + i]) << (8 * i);
        v = static_cast<int64_t>(u);
        pos += 8;
    };
    read_i64(cert.claimant_amount);
    read_i64(cert.destination_amount);
    read_i64(cert.reserve_amount);
    cert.recovery_nonce = ReadU256(payload, pos);
    uint32_t n_sources = 0;
    for (int i = 0; i < 4; ++i) n_sources |= static_cast<uint32_t>(payload[pos + i]) << (8 * i);
    pos += 4;
    if (n_sources == 0 || n_sources > MAX_SOURCES) return std::nullopt;
    cert.sources.reserve(n_sources);
    for (uint32_t i = 0; i < n_sources; ++i) {
        SourceDescriptor sd;
        if (!DecodeSourceDescriptor(payload, pos, sd)) return std::nullopt;
        cert.sources.push_back(std::move(sd));
    }
    const auto read_script = [&](std::vector<unsigned char>& out) {
        if (payload.size() - pos < 4) return false;
        uint32_t len = 0;
        for (int i = 0; i < 4; ++i) len |= static_cast<uint32_t>(payload[pos + i]) << (8 * i);
        pos += 4;
        if (len > MAX_DISCLOSED_SCRIPT_BYTES || payload.size() - pos < len) return false;
        out.assign(payload.begin() + pos, payload.begin() + pos + len);
        pos += len;
        return true;
    };
    if (cert.certificate_version == CLAIM_CERT_VERSION_LIST) {
        // Two or more destinations; a list of one is a version 3 certificate.
        if (payload.size() - pos < 1) return std::nullopt;
        const size_t n_destinations = payload[pos++];
        if (n_destinations < MIN_CLAIM_DESTINATIONS || n_destinations > MAX_CLAIM_DESTINATIONS) return std::nullopt;
        cert.destinations.resize(n_destinations);
        for (ClaimDestination& d : cert.destinations) {
            if (payload.size() - pos < 8) return std::nullopt;
            read_i64(d.amount);
            if (!read_script(d.script)) return std::nullopt;
            if (!read_script(d.witness_script)) return std::nullopt;
        }
    } else {
        if (!read_script(cert.claimant_script)) return std::nullopt;
        if (!read_script(cert.claimant_witness_script)) return std::nullopt;
    }
    if (payload.size() - pos != 2) return std::nullopt; // excluded_veto, then no trailing bytes
    cert.excluded_veto = static_cast<uint16_t>(payload[pos]) | (static_cast<uint16_t>(payload[pos + 1]) << 8);
    pos += 2;
    return cert;
}

std::vector<unsigned char> EncodeVetoRecord(const VetoRecord& rec)
{
    if (rec.holder2 == 0xff) return {rec.version, rec.action, rec.holder};
    return {rec.version, rec.action, rec.holder, rec.holder2};
}

std::optional<VetoRecord> DecodeVetoRecord(const std::vector<unsigned char>& payload)
{
    if ((payload.size() != 3 && payload.size() != 4) || payload[0] != 1) return std::nullopt;
    if (payload[1] != 1 && payload[1] != 2) return std::nullopt;
    VetoRecord rec;
    rec.action = payload[1];
    rec.holder = payload[2];
    if (payload.size() == 4) {
        // Two holders: a first veto only, ascending, and 0xff is not a holder.
        if (rec.action != 1 || payload[3] == 0xff || payload[3] <= rec.holder) return std::nullopt;
        rec.holder2 = payload[3];
    }
    return rec;
}

bool IsRecoveryCarrierOutput(const CTxOut& out, const std::vector<unsigned char>& recovery_magic)
{
    if (recovery_magic.size() != MAGIC_LEN) return false;
    const std::optional<std::vector<unsigned char>> push = SingleOpReturnPush(out);
    if (!push.has_value() || push->size() < FRAME_LEN) return false;
    return std::equal(recovery_magic.begin(), recovery_magic.end(), push->begin());
}

bool ExtractRecoveryCarriers(const CTransaction& tx,
                             const std::vector<unsigned char>& recovery_magic,
                             std::vector<RecoveryCarrierPayload>& found,
                             std::vector<uint32_t>& carrier_vouts,
                             const char*& reason)
{
    found.clear();
    carrier_vouts.clear();
    reason = nullptr;

    struct KindState {
        uint8_t total{0};
        uint8_t next_index{0};
        std::vector<unsigned char> payload;
    };
    std::map<uint8_t, KindState> kinds; // ascending kind, chunks in vout order

    for (uint32_t vout = 0; vout < tx.vout.size(); ++vout) {
        if (!IsRecoveryCarrierOutput(tx.vout[vout], recovery_magic)) continue;
        const std::vector<unsigned char> push = *SingleOpReturnPush(tx.vout[vout]);
        const uint8_t kind = push[MAGIC_LEN];
        const uint8_t chunk_index = push[MAGIC_LEN + 1];
        const uint8_t chunk_total = push[MAGIC_LEN + 2];
        if (!IsKnownKind(kind) || chunk_total == 0 ||
            chunk_total > MaxRecordChunks(static_cast<RecordKind>(kind)) ||
            chunk_index >= chunk_total || push.size() == FRAME_LEN /* empty chunk */) {
            reason = errors::MALFORMED_QSAVE_RECOVERY_RECORD;
            return false;
        }
        KindState& st = kinds[kind];
        if (st.total == 0) {
            if (chunk_index != 0) { // chunks must appear 0..total-1 in vout order
                reason = errors::MALFORMED_QSAVE_RECOVERY_RECORD;
                return false;
            }
            st.total = chunk_total;
        } else if (st.total != chunk_total || chunk_index != st.next_index) {
            // total mismatch, duplicate index, gap, or a second logical record
            // of the same kind.
            reason = errors::MALFORMED_QSAVE_RECOVERY_RECORD;
            return false;
        }
        st.payload.insert(st.payload.end(), push.begin() + FRAME_LEN, push.end());
        ++st.next_index;
        carrier_vouts.push_back(vout);
    }

    for (const auto& [kind, st] : kinds) {
        if (st.next_index != st.total) { // missing trailing chunk(s)
            reason = errors::MALFORMED_QSAVE_RECOVERY_RECORD;
            return false;
        }
        RecoveryCarrierPayload p;
        p.kind = static_cast<RecordKind>(kind);
        p.payload = st.payload;
        found.push_back(std::move(p));
    }
    return true;
}

uint256 ReleaseRecordBinding(const ReleaseRecord& rec)
{
    ReleaseRecord stripped = rec;
    stripped.route_artifact.clear();
    return RecordTaggedHash("PQRECOVERY/release-record-binding/v1", EncodeReleaseRecord(stripped));
}

uint256 ClaimCertificateBinding(const ClaimCertificate& cert)
{
    return RecordTaggedHash("PQRECOVERY/claim-certificate-binding/v2", EncodeClaimCertificate(cert));
}

uint256 VetoRecordBinding(const VetoRecord& rec)
{
    return RecordTaggedHash("PQRECOVERY/veto-record-binding/v1", EncodeVetoRecord(rec));
}

bool CheckCanonicalRecordCarrierRun(const CTransaction& tx,
                                    const std::vector<unsigned char>& recovery_magic,
                                    RecordKind kind,
                                    const std::vector<unsigned char>& payload,
                                    uint32_t first_carrier_vout,
                                    uint32_t& next_vout)
{
    const std::vector<std::vector<unsigned char>> scripts = BuildRecoveryCarrierScripts(
        recovery_magic, kind, payload, RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES);
    if (scripts.empty()) return false;
    if (tx.vout.size() < first_carrier_vout ||
        tx.vout.size() - first_carrier_vout < scripts.size()) {
        return false;
    }
    for (size_t i = 0; i < scripts.size(); ++i) {
        const CTxOut& out = tx.vout[first_carrier_vout + i];
        if (out.nValue != 0) return false;
        if (out.scriptPubKey.size() != scripts[i].size() ||
            !std::equal(scripts[i].begin(), scripts[i].end(), out.scriptPubKey.begin())) {
            return false;
        }
    }
    next_vout = first_carrier_vout + static_cast<uint32_t>(scripts.size());
    return true;
}

bool CheckCanonicalRecordCarriers(const CTransaction& tx,
                                  const std::vector<unsigned char>& recovery_magic,
                                  RecordKind kind,
                                  const std::vector<unsigned char>& payload,
                                  uint32_t first_carrier_vout)
{
    uint32_t next = 0;
    return CheckCanonicalRecordCarrierRun(tx, recovery_magic, kind, payload, first_carrier_vout, next) &&
           next == tx.vout.size();
}

std::vector<std::vector<unsigned char>> BuildRecoveryCarrierScripts(
    const std::vector<unsigned char>& recovery_magic,
    RecordKind kind,
    const std::vector<unsigned char>& payload,
    size_t max_chunk_payload)
{
    std::vector<std::vector<unsigned char>> scripts;
    if (recovery_magic.size() != MAGIC_LEN || max_chunk_payload == 0 || payload.empty()) {
        return scripts;
    }
    const size_t n_chunks = (payload.size() + max_chunk_payload - 1) / max_chunk_payload;
    if (n_chunks > MaxRecordChunks(kind)) return scripts;
    for (size_t i = 0; i < n_chunks; ++i) {
        std::vector<unsigned char> push = recovery_magic;
        push.push_back(static_cast<unsigned char>(kind));
        push.push_back(static_cast<unsigned char>(i));
        push.push_back(static_cast<unsigned char>(n_chunks));
        const size_t begin = i * max_chunk_payload;
        const size_t end = std::min(payload.size(), begin + max_chunk_payload);
        push.insert(push.end(), payload.begin() + begin, payload.begin() + end);
        CScript script;
        script << OP_RETURN << push;
        scripts.emplace_back(script.begin(), script.end());
    }
    return scripts;
}

} // namespace recovery
} // namespace QSAVE
