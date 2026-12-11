// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: SLH-DSA (FIPS 205, August 2024) signature VERIFICATION for the SHA-2
// parameter sets, written from the standard on the node's own SHA-256 and
// SHA-512. This header is the only SLH-DSA surface on the consensus path.
// Key generation and signing live in crypto/slhdsa_sign.h and are wallet-side.
//
// No parameter set is hard-coded: every entry point takes a ParamSet value and
// looks the parameters up in one table (FIPS 205 Table 2). A QD5 Profile S
// registry entry names its parameter set.
//
// Verification handles public data only (public key, message, signature), so it
// has no constant-time requirement.

#ifndef BITCOIN_CRYPTO_SLHDSA_H
#define BITCOIN_CRYPTO_SLHDSA_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace slhdsa {

//! The six SHA-2 parameter sets of FIPS 205 Table 2. The numeric value of each
//! enumerator is the last arc of the NIST algorithm OID
//! 2.16.840.1.101.3.4.3.x (id-slh-dsa-sha2-128s = 20 ... id-slh-dsa-sha2-256f =
//! 25), so the selector byte is not an invented numbering. Any other value is
//! unknown and every entry point fails closed on it.
enum class ParamSet : uint8_t {
    SHA2_128S = 20,
    SHA2_128F = 21,
    SHA2_192S = 22,
    SHA2_192F = 23,
    SHA2_256S = 24,
    SHA2_256F = 25,
};

//! FIPS 205 Table 2 row, plus the derived lengths.
struct Params {
    ParamSet id;
    const char* name;    //!< e.g. "SLH-DSA-SHA2-128s"
    uint32_t n;          //!< security parameter, bytes
    uint32_t h;          //!< total hypertree height
    uint32_t d;          //!< hypertree layers
    uint32_t hp;         //!< h' = h/d, XMSS tree height
    uint32_t a;          //!< FORS tree height
    uint32_t k;          //!< FORS tree count
    uint32_t m;          //!< H_msg output bytes
    uint32_t wots_len;   //!< len = 2n + 3 for lg_w = 4
    size_t pk_bytes;     //!< 2n
    size_t sk_bytes;     //!< 4n
    size_t sig_bytes;    //!< (1 + k(1+a) + h + d*len) * n
};

//! Largest values over the table, for fixed-size stack buffers.
inline constexpr size_t MAX_N = 32;
inline constexpr size_t MAX_WOTS_LEN = 2 * MAX_N + 3;
inline constexpr size_t MAX_FORS_K = 35;
inline constexpr size_t MAX_M = 49;
//! FIPS 205 section 10.2: a context string is at most 255 bytes.
inline constexpr size_t MAX_CONTEXT_BYTES = 255;

//! Table lookup. Returns nullptr for a value that is not one of the six
//! enumerators (fail closed: callers must treat nullptr as "reject").
const Params* GetParams(ParamSet ps);
//! Same, from an untrusted byte (e.g. a registry entry field).
const Params* GetParams(uint8_t ps_byte);

//! Optional, non-consensus instrumentation of one verification (or, on the
//! wallet side, of one key generation or signing; there PRF calls are counted
//! as SHA-256 blocks only, and PRF_msg is not counted). Counts are of
//! the FIPS 205 tweakable-hash calls and of the underlying compression-function
//! invocations (SHA-256 blocks of 64 bytes, SHA-512 blocks of 128 bytes),
//! including the one-off PK.seed midstate blocks.
struct HashStats {
    uint64_t f_calls{0};        //!< F
    uint64_t h_calls{0};        //!< H
    uint64_t t_calls{0};        //!< T_l (WOTS public keys, FORS roots)
    uint64_t hmsg_calls{0};     //!< H_msg (always 1 on a full-length signature)
    uint64_t sha256_blocks{0};  //!< SHA-256 compression-function invocations
    uint64_t sha512_blocks{0};  //!< SHA-512 compression-function invocations
};
//! The name used on the verification path.
using VerifyStats = HashStats;

//! FIPS 205 Algorithm 20, slh_verify_internal(M, SIG, PK).
//! Returns false (never throws, never aborts) on: unknown parameter set, a
//! public key that is not exactly 2n bytes, a signature that is not exactly
//! sig_bytes, or a signature that does not verify.
bool VerifyInternal(ParamSet ps,
                    std::span<const unsigned char> pk,
                    std::span<const unsigned char> msg,
                    std::span<const unsigned char> sig,
                    VerifyStats* stats = nullptr);

//! FIPS 205 Algorithm 24, slh_verify(M, SIG, ctx, PK): pure SLH-DSA. The
//! message actually verified is M' = 0x00 || byte(|ctx|) || ctx || M.
//! QD5 Profile S uses the empty context string. Returns false additionally
//! when |ctx| > 255.
bool Verify(ParamSet ps,
            std::span<const unsigned char> pk,
            std::span<const unsigned char> msg,
            std::span<const unsigned char> ctx,
            std::span<const unsigned char> sig,
            VerifyStats* stats = nullptr);

} // namespace slhdsa

#endif // BITCOIN_CRYPTO_SLHDSA_H
