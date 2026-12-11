// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: wallet-side material for the multisignature second factor
// (consensus/qsave/registered/multisig_factor.h) and for a recovery-pool
// keyholder or veto holder. Non-consensus; bitcoin_wallet only.
//
// Two things here are wallet conventions
// that consensus never sees, and a different wallet could choose otherwise:
//   - the BIP32 path of a signer's classical key:
//       m / 48' / coin' / account' / t' / change / index
//     with t = 0 for bare, 1 for P2SH and 2 for P2WSH multisignature (BIP48
//     assigns 2' to P2WSH; 0' and 1' as used here are NOT BIP48 values);
//   - the context a pool keyholder's Profile S key is derived under.

#ifndef BITCOIN_WALLET_QSAVE_QD5_MULTISIG_H
#define BITCOIN_WALLET_QSAVE_QD5_MULTISIG_H

#include <wallet/qsave/qd5_profile_s.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace wallet::qsave::qd5 {

//! One signer's classical key for a multisignature script.
struct SignerKey {
    std::array<unsigned char, 32> private_key; // SECRET
    std::array<unsigned char, 33> public_key;
};

//! m/48'/coin'/account'/t'/change/index, coin = 0 on mainnet and 1 elsewhere.
bool DeriveSignerKey(std::span<const unsigned char> wallet_seed, uint8_t network_id, uint8_t family, uint16_t account,
                     uint8_t change, uint32_t address_index, SignerKey& out);

struct MultisigSignerRequest {
    slhdsa::ParamSet param_set;
    uint8_t authority_profile;
    uint8_t format_id;     //!< 0x41 or 0x43
    uint8_t network_id;
    uint8_t family;        //!< 0x10 bare, 0x11 P2SH, 0x12 P2WSH
    uint16_t account;
    uint8_t change;
    uint32_t address_index;
    uint8_t position;      //!< this signer's key position in the policy script
};

//! Build one signer's record for `policy_script`. The signer's classical key,
//! derived from the seed at the request's path, must be the key at `position`.
//! `out.bip322_full_signature` holds the signer proof (one signature and the
//! SIGHASH_ALL byte), and `out.script_pub_key` the script's scriptPubKey.
bool BuildMultisigSignerRegistration(std::span<const unsigned char> wallet_seed, const MultisigSignerRequest& req,
                                     std::span<const unsigned char> policy_script, Registration& out);

//! A recovery-pool keyholder or veto holder: a classical key and a Profile S
//! key from one seed.
//!   classical key   m/48'/coin'/account'/2'/0/index
//!   authority_secret = HKDF-Expand-SHA512(qd4_root, "QD4/v1/authority-secret" || context, 32)
//!   context          = TH("QSAVE/pool/holder-context/v1", network_id || role || classical public key)
//! role: 0 keyholder, 1 veto holder.
struct PoolHolderKey {
    SignerKey classical;
    ProfileSKey pq;         // pq.sk SECRET
    Hash32 pq_key_hash;     //!< TH("QD4/v1/authority", authority_profile || pq.pk): the value a profile names
};
bool DerivePoolHolderKey(std::span<const unsigned char> wallet_seed, slhdsa::ParamSet param_set, uint8_t authority_profile,
                         uint8_t network_id, uint8_t role, uint16_t account, uint32_t index, PoolHolderKey& out);

} // namespace wallet::qsave::qd5

#endif // BITCOIN_WALLET_QSAVE_QD5_MULTISIG_H
