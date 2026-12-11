// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: SLH-DSA (FIPS 205, August 2024) key generation and signing for the
// SHA-2 parameter sets. WALLET SIDE ONLY: nothing here is on the consensus
// path. Verification is in crypto/slhdsa.h.
//
// Secret handling. The secret inputs are SK.seed and SK.prf. They are only ever
// fed to SHA-256 / HMAC as data. No branch, loop bound, array index or memory
// address in this file depends on them or on any value derived from them that
// the signature does not publish: the WOTS+ chain lengths and the FORS leaf
// indices are functions of the message digest, and idx_tree / idx_leaf are
// functions of (R, PK, M), all of which a verifier recomputes from the public
// signature. Buffers holding SK.seed-derived values are wiped before return.
// This is a statement about the source as written; it has not been checked
// with a timing harness or a binary-level tool.

#ifndef BITCOIN_CRYPTO_SLHDSA_SIGN_H
#define BITCOIN_CRYPTO_SLHDSA_SIGN_H

#include <crypto/slhdsa.h>
#include <support/allocators/secure.h>

#include <cstddef>
#include <span>
#include <vector>

namespace slhdsa {

//! Secret key bytes, held in locked, wiped-on-free memory.
using SecretKey = std::vector<unsigned char, secure_allocator<unsigned char>>;

//! FIPS 205 Algorithm 18, slh_keygen_internal(SK.seed, SK.prf, PK.seed).
//! Each seed must be exactly n bytes. On success:
//!   sk = SK.seed || SK.prf || PK.seed || PK.root   (4n bytes)
//!   pk = PK.seed || PK.root                         (2n bytes)
//! Returns false on an unknown parameter set or a wrong seed length.
bool KeyGenInternal(ParamSet ps,
                    std::span<const unsigned char> sk_seed,
                    std::span<const unsigned char> sk_prf,
                    std::span<const unsigned char> pk_seed,
                    SecretKey& sk,
                    std::vector<unsigned char>& pk,
                    HashStats* stats = nullptr);

//! FIPS 205 Algorithm 19, slh_sign_internal(M, SK, addrnd).
//! `addrnd` is either empty (the deterministic variant: opt_rand = PK.seed) or
//! exactly n bytes of fresh randomness (the hedged variant). The produced
//! signature is verified against the public key held in SK before it is
//! returned; a signature that does not verify is wiped and false is returned.
//! `stats`, if given, counts the hashing of signing itself (the self-check
//! verification is not included).
//! Returns false on an unknown parameter set, a secret key that is not 4n
//! bytes, or an addrnd that is neither empty nor n bytes.
bool SignInternal(ParamSet ps,
                  std::span<const unsigned char> sk,
                  std::span<const unsigned char> msg,
                  std::span<const unsigned char> addrnd,
                  std::vector<unsigned char>& sig,
                  HashStats* stats = nullptr);

//! FIPS 205 Algorithm 22, slh_sign(M, ctx, SK): pure SLH-DSA over
//! M' = 0x00 || byte(|ctx|) || ctx || M. Additionally returns false when
//! |ctx| > 255. `addrnd` as for SignInternal.
bool Sign(ParamSet ps,
          std::span<const unsigned char> sk,
          std::span<const unsigned char> msg,
          std::span<const unsigned char> ctx,
          std::span<const unsigned char> addrnd,
          std::vector<unsigned char>& sig);

} // namespace slhdsa

#endif // BITCOIN_CRYPTO_SLHDSA_SIGN_H
