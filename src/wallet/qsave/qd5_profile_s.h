// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE registered route, QD5 Profile S: wallet-side key derivation, signing
// and registration record construction. Non-consensus; bitcoin_wallet only.
//
// Sources: the QD5 signature-authority profile and the QD4 record format,
// which Profile S leaves unchanged.
//
// This file fixes none of the following (each is a parameter, never a constant
// on a code path):
//   - the parameter set: every function takes a ParamSet;
//   - the authority_profile byte: every function takes it;
//     PROFILE_S_SUGGESTED_AUTHORITY_PROFILE (0x03) is the specification's
//     suggestion and is used by tests and vectors only;
//   - twelve-word seeds: nothing here measures entropy; the
//     caller decides whether to admit a seed.
//
// Secret handling. The secrets are wallet_seed, qd4_root, scan_key,
// authority_secret, commitment_blind (secret until the reveal), the BIP32 node
// and the SLH-DSA secret key. They are used only as HMAC / SHA-2 / secp256k1
// signing inputs. No branch or index in this file depends on them. Local copies
// are wiped before return. See crypto/slhdsa_sign.h for the SLH-DSA part. This
// is a statement about the source; it has not been checked with a timing tool.

#ifndef BITCOIN_WALLET_QSAVE_QD5_PROFILE_S_H
#define BITCOIN_WALLET_QSAVE_QD5_PROFILE_S_H

#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace wallet::qsave::qd5 {

//! The value the QD5 signature-authority profile suggests (0x03). NOT assigned.
inline constexpr uint8_t PROFILE_S_SUGGESTED_AUTHORITY_PROFILE = 0x03;

//! The QD5 signature-authority profile: HKDF-Extract salt for the SLH-DSA key generation seeds.
inline constexpr char KEYGEN_SALT[] = "QD5/v1/slh-dsa-keygen";

using Hash32 = std::array<unsigned char, 32>;

//! One SLH-DSA key pair.
struct ProfileSKey {
    slhdsa::SecretKey sk;          //!< SK.seed || SK.prf || PK.seed || PK.root (4n bytes)
    std::vector<unsigned char> pk; //!< PK.seed || PK.root (2n bytes) = authority_commitment
};

//! The QD5 signature-authority profile:
//!   keygen_seed = HKDF-Expand-SHA512(
//!       PRK  = HKDF-Extract-SHA512(salt = "QD5/v1/slh-dsa-keygen", IKM = authority_secret),
//!       info = byte(authority_profile), L = 3n)
//!   SK.seed, SK.prf, PK.seed = the three n-byte thirds, in that order
//!   (pk, sk) = slh_keygen_internal(SK.seed, SK.prf, PK.seed)
//! Returns false on an unknown parameter set or an authority_secret that is
//! not 32 bytes.
bool DeriveProfileSKey(slhdsa::ParamSet ps, uint8_t authority_profile,
                       std::span<const unsigned char> authority_secret, ProfileSKey& out);

//! The QD4 record format and the QD5 signature-authority profile:
//!   authorization_message = TH("QD4/v1/authorization",
//!       deterministic_cbor({0: factor_id (bstr), 1: factor_version (uint), 2: pq2f_transaction_message (bstr)}))
//! The three inputs are defined by the factor registry and the conditional-
//! spending message, which are defined elsewhere; they are opaque here.
Hash32 AuthorizationMessage(std::span<const unsigned char> factor_id, uint64_t factor_version,
                            std::span<const unsigned char> pq2f_transaction_message);

//! The QD5 signature-authority profile: spend_authorization = SLH-DSA.Sign(sk, authorization_message),
//! pure mode, empty context string. `addrnd` empty = deterministic; n bytes =
//! hedged (a verifier cannot tell them apart).
bool SignAuthorization(slhdsa::ParamSet ps, std::span<const unsigned char> sk, const Hash32& authorization_message,
                       std::span<const unsigned char> addrnd, std::vector<unsigned char>& sig);

//! What a single-address registration is made from.
struct RegistrationRequest {
    slhdsa::ParamSet param_set;
    uint8_t authority_profile;  //!< record byte 6
    uint8_t format_id;          //!< 0x41 single, 0x43 checkable single (BuildRegistration); 0x42 batch (BuildBatchRegistration)
    uint8_t network_id;         //!< 0x00 mainnet, 0x01 testnet, 0x02 signet, 0x03 regtest
    uint8_t source_family;      //!< the QD4 record format: 0x00 P2PKH, 0x01 P2SH-P2WPKH, 0x02 P2WPKH, 0x03 P2TR key path
    uint16_t account;
    uint8_t change;             //!< 0 or 1
    uint32_t address_index;     //!< the locator item index: the address index (31 bits), or for a batch the batch index (below 2^25)
    uint8_t revision;           //!< 0 = register. Supersession (revision > 0) is not built here.
};

//! Every value of one registration. `authority_secret`, `commitment_blind`,
//! and `key.sk` are SECRET; the rest is the public record and the material of
//! the later reveal.
struct Registration {
    std::array<unsigned char, 16> header_core;
    std::vector<unsigned char> script_pub_key;
    std::vector<unsigned char> asset_descriptor_cbor;
    Hash32 asset_hash;
    Hash32 leaf_context;
    Hash32 authority_secret;   // SECRET
    Hash32 commitment_blind;   // secret until reveal
    ProfileSKey key;           // key.sk SECRET
    Hash32 authority_hash;
    Hash32 claim_context_hash;
    Hash32 registration_message;
    std::vector<unsigned char> bip322_full_signature;
    std::vector<unsigned char> source_control_proof_cbor;
    Hash32 source_control_proof_hash;
    Hash32 leaf_body_hash;
    Hash32 leaf_hash;          //!< = commitment_root for a single record
    std::array<unsigned char, 16> scan_tag;
    std::array<unsigned char, 4> checksum;
    std::vector<unsigned char> record; //!< 68 bytes (0x41) or 80 bytes (0x43)
};

//! The record bytes for a header and a commitment root: scan tag, checksum
//! and, for format 0x43, the address tag (the QD4 record format). Exported for the
//! multisignature signer registration (qd5_multisig.h), which builds its own
//! leaf and shares everything after it.
void FinishRecordForRoot(std::span<const unsigned char> wallet_seed, std::span<const unsigned char, 16> header_core, const Hash32& commitment_root,
                         std::span<const unsigned char> script_pub_key_for_tag, std::array<unsigned char, 16>& scan_tag,
                         std::array<unsigned char, 4>& checksum, std::vector<unsigned char>& record);

//! Build a QD4 single-address record under Profile S from the wallet seed
//! (the QD4 record format with the QD5 signature-authority commitment).
//! Returns false on an unsupported request (see RegistrationRequest), a seed
//! shorter than 16 bytes, or a BIP32 invalid-child condition.
bool BuildRegistration(std::span<const unsigned char> wallet_seed, const RegistrationRequest& req, Registration& out);

//! A batch record (QD4 format 0x42): 64 leaves for address indexes
//! item_index * 64 + 0 to 63 of one family, account and branch, under one
//! 68-byte record whose commitment root is the root of the ordered tree. Every
//! leaf has its own script, blind, source proof and SLH-DSA key. The secrets of
//! each leaf are as for Registration.
struct BatchRegistration {
    std::array<unsigned char, 16> header_core{};
    std::vector<Registration> leaves;        //!< 64; `record`, `scan_tag` and `checksum` of a leaf are empty
    std::vector<std::vector<Hash32>> levels; //!< levels[0] = the 64 leaf hashes ... levels[6] = the root
    Hash32 commitment_root{};
    std::array<unsigned char, 16> scan_tag{};
    std::array<unsigned char, 4> checksum{};
    std::vector<unsigned char> record;       //!< 68 bytes
    //! The six sibling hashes for a leaf, from the leaf upwards, concatenated (192 bytes).
    std::vector<unsigned char> MerklePath(uint32_t leaf_index) const;
};

//! Build a batch record. `req.format_id` must be 0x42 and `req.address_index`
//! is the BATCH index, which must be below 2^25 so that every address index is
//! a BIP32 non-hardened index. Runs 64 SLH-DSA key generations.
bool BuildBatchRegistration(std::span<const unsigned char> wallet_seed, const RegistrationRequest& req, BatchRegistration& out);

//! BIP322 "full" signature over a message for a script of one of the four
//! single-key source families (the QD4 record format), with every to_sign field at its
//! default (version 0, lock time 0, sequence 0). ECDSA (families 0x00 to 0x02):
//! nonce per RFC 6979 with no extra entropy and no low-R grinding, SIGHASH_ALL.
//! BIP340 (family 0x03, BIP86 key path): SIGHASH_DEFAULT, auxiliary input
//! `bip340_aux`, which the QD4 record format fixes as TH("QD4/v1/bip340-aux",
//! source_aux) and which must be 32 bytes; it is ignored for the other families.
//! Returns false if the key is invalid or does not give the script.
bool SignBip322Full(uint8_t source_family, const unsigned char private_key[32], std::span<const unsigned char> script_pub_key,
                    std::span<const unsigned char> message, std::span<const unsigned char> bip340_aux,
                    std::vector<unsigned char>& full_signature);

//! BIP322 "full" signature for a P2WPKH script over a 32-byte message: the
//! serialized to_sign transaction with its witness. ECDSA nonce per RFC 6979
//! with no extra entropy and no low-R grinding (the QD4 record format), SIGHASH_ALL.
//! Returns false if the key is invalid or does not match the script.
bool SignBip322FullP2WPKH(const unsigned char private_key[32], std::span<const unsigned char> script_pub_key,
                          std::span<const unsigned char> message, std::vector<unsigned char>& full_signature);

//! Check a BIP322 full signature for a P2WPKH script with the node's own
//! script interpreter. Requires the canonical shape produced above (version 0,
//! one input spending to_spend:0 with an empty scriptSig and sequence 0, one
//! zero-value OP_RETURN output, locktime 0, no trailing bytes).
bool VerifyBip322FullP2WPKH(std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message,
                            std::span<const unsigned char> full_signature);

} // namespace wallet::qsave::qd5

#endif // BITCOIN_WALLET_QSAVE_QD5_PROFILE_S_H
