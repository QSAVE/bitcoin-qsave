// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: source descriptors + universal recovery
// classifier.
//
// The recovery profile's universal scope is implemented HERE, without editing
// ClassifyPrevout or any legacy profile: exact registered native paths are
// POST_QUANTUM_NATIVE; every other non-provably-unspendable input — including
// bare script, bare multisig, unknown witness versions and non-standard
// shapes — is UNMIGRATED_TWO_FACTOR_REQUIRED. Nothing is exempted by a parser
// that only knows common templates: an executed path the
// extractor does not recognize is bound through an opaque canonical
// scriptSig+witness serialization, never skipped.

#ifndef BITCOIN_CONSENSUS_QSAVE_RECOVERY_SOURCE_H
#define BITCOIN_CONSENSUS_QSAVE_RECOVERY_SOURCE_H

#include <consensus/qsave/bundle.h> // PrevoutScriptType
#include <primitives/transaction.h> // COutPoint, CTxIn, CTxOut
#include <uint256.h>

#include <cstdint>
#include <vector>

namespace QSAVE {
namespace recovery {

struct QSAVERecoveryProfile; // fwd; consensus/qsave/recovery/profile.h

//! Conditional-spending classification of one input under a recovery profile
//! (conditional-spending BIP "Transaction state model"). The default for
//! anything unknown is UNMIGRATED_TWO_FACTOR_REQUIRED — enforcement can never
//! be escaped by novelty. PROVABLY_UNSPENDABLE exists for completeness (an
//! OP_RETURN prevout cannot be spent, so it never actually reaches entry
//! validation); it is classified rather than exempted.
enum class RecoveryInputClass : uint8_t {
    UNMIGRATED_TWO_FACTOR_REQUIRED = 0,
    POST_QUANTUM_NATIVE = 1,
    PROVABLY_UNSPENDABLE = 2,
    //! A pay-to-anchor output, exactly OP_1 <0x4e73>. It holds no key and
    //! anyone can spend it under the rules of today, so there is no owner for
    //! a second factor to protect: its input is outside the second-factor
    //! scope and needs no recovery. Every OTHER input of the transaction keeps
    //! its own rule. Such an input may not stand in a transfer to recovery
    //! (redirect.cpp), so this value never appears in a source descriptor and
    //! the descriptor decoder refuses it.
    KEYLESS_ANCHOR = 3,
};

//! How the executed-path descriptor bytes were produced. EXTRACTED covers the
//! paths the extractor reconstructs exactly (revealed P2SH redeem script,
//! P2WSH witness script, P2TR control-block path); MARKER covers bare/key
//! paths where the spk itself is the whole path, which includes a bare script
//! that matches no template; OPAQUE is the canonical
//! scriptSig+witness fallback for everything else (a witness program this
//! node does not know).
enum class ExecutedPathKind : uint8_t {
    MARKER = 0,
    EXTRACTED = 1,
    OPAQUE = 2,
};

//! Canonical per-input descriptor (recovery BIP §"Rapid release" witness
//! content rule): everything a node needs to recompute source_set_hash /
//! source_classification_hash / recovery_id from current transaction data
//! plus the UTXO view — never a historical index.
struct SourceDescriptor {
    uint32_t input_index{0};
    COutPoint outpoint;
    int64_t amount{0};
    std::vector<unsigned char> script_pub_key;
    bool coinbase{false};
    PrevoutScriptType base_type{PrevoutScriptType::UNKNOWN_NONSTANDARD};
    RecoveryInputClass classification{RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED};
    ExecutedPathKind executed_path_kind{ExecutedPathKind::OPAQUE};
    //! MARKER: empty. EXTRACTED: the revealed redeem/witness/leaf script.
    //! OPAQUE: canonical serialization of scriptSig || 0x00 || each witness
    //! element (CompactSize-prefixed), binding the exact spend shape.
    std::vector<unsigned char> executed_path;
};

//! Classify one spent input under the recovery profile's universal scope.
//! `prevout` comes from the live UTXO view; `txin` supplies the scriptSig and
//! witness of the spending input (executed-path recovery).
RecoveryInputClass ClassifyRecoveryInput(const QSAVERecoveryProfile& rec,
                                         const CTxOut& prevout,
                                         const CTxIn& txin);

//! Build the canonical descriptor for one input. Deterministic; uses
//! ClassifyPrevout for the base type only (nested-P2SH disambiguation)
//! and never edits it.
SourceDescriptor BuildSourceDescriptor(const QSAVERecoveryProfile& rec,
                                       uint32_t input_index,
                                       const CTxIn& txin,
                                       const CTxOut& prevout,
                                       bool coinbase);

//! Canonical byte encoding of one descriptor (the preimage unit of
//! source_set_hash; record.h owns the set-level hashes).
std::vector<unsigned char> EncodeSourceDescriptor(const SourceDescriptor& sd);

//! Strict decode of one descriptor starting at `pos` in `in`; advances `pos`
//! past it. Returns false on truncation, unknown enum values, or field-size
//! violations (caller maps to MALFORMED_QSAVE_RECOVERY_RECORD). Decode∘encode
//! is the identity on every accepted input.
bool DecodeSourceDescriptor(const std::vector<unsigned char>& in, size_t& pos, SourceDescriptor& out);

} // namespace recovery
} // namespace QSAVE

#endif // BITCOIN_CONSENSUS_QSAVE_RECOVERY_SOURCE_H
