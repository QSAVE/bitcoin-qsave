// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: HKDF with HMAC-SHA-512 (RFC 5869), any output length up to 255*64
// bytes. Wallet side: the inputs are secret. Both functions only feed their
// inputs to HMAC-SHA-512 as data; the loop count depends on the public output
// length alone.

#ifndef BITCOIN_CRYPTO_HKDF_SHA512_H
#define BITCOIN_CRYPTO_HKDF_SHA512_H

#include <cstddef>
#include <span>

inline constexpr size_t HKDF_SHA512_PRK_BYTES = 64;

//! RFC 5869 section 2.2: PRK = HMAC-SHA-512(salt, IKM).
void HkdfSha512Extract(std::span<const unsigned char> salt, std::span<const unsigned char> ikm,
                       unsigned char prk[HKDF_SHA512_PRK_BYTES]);

//! RFC 5869 section 2.3: OKM = first out.size() bytes of T(1) || T(2) || ...,
//! T(i) = HMAC-SHA-512(PRK, T(i-1) || info || byte(i)).
//! Returns false (out untouched) if out.size() > 255 * 64.
bool HkdfSha512Expand(std::span<const unsigned char> prk, std::span<const unsigned char> info,
                      std::span<unsigned char> out);

#endif // BITCOIN_CRYPTO_HKDF_SHA512_H
