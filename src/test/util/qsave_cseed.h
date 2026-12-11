// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE QD4 seed<->authority binding — the SHARED C_seed REFERENCE (native).
//
// ROLE. The QD4 seed<->authority binding proves the derivation-path wallet seed
// IS the registered-authority seed (anti-splice). The construct is a shared
// commitment
//
//     C_seed = ComputeCseed(wallet_seed)
//
// journaled by BOTH the wallet-derivation proof and the authority-registration
// proof and checked EQUAL. This file is the SHARED NATIVE REFERENCE — the exact
// value the two IN-CIRCUIT gadgets must reproduce. It is
// ADDITIVE and standalone: it does not touch any frozen AIR. Same
// de-risking pattern used for RIPEMD160 before leaf-binding: lock the reference
// value with independent native tests FIRST, then arithmetize against it.
//
// ============================ THE CONSTRUCTION ===========================
//
// ComputeCseed(wallet_seed) = stark::PoseidonHash (the existing rate-8/capacity-4
// sponge, poseidon.h — multi-block, length-domain-separated) over the input
// vector
//
//     [ DOMAIN_TAG_CSEED , Fp(seed_len) , <injective BE-32 packed seed lanes> ]
//
// output = the 4 squeezed Poseidon-capacity words, each serialized to 8 bytes
// little-endian (Fp::Serialize), concatenated to 32 bytes — the SAME
// serialization as statement.cpp's AuthorityCommitment/Cx.
//
// INJECTIVE BE-32 PACKING. Identical principle to statement.cpp's
// AuthorityCommitment: each lane packs 4 seed bytes big-endian,
//     lane[i] = S[4i]<<24 | S[4i+1]<<16 | S[4i+2]<<8 | S[4i+3]
// so each lane is < 2^32 < p and the byte->field map is injective by
// construction (no range gadget needed). The seed is VARIABLE length (16..64
// bytes typical); we pack ceil(seed_len/4) lanes, the final partial lane
// zero-padding the missing LOW bytes (indices >= seed_len contribute 0).
//
// EXPLICIT seed_len LANE (SOUNDNESS-CRITICAL, not optional). We absorb
// Fp(seed_len) as a DEDICATED field element. WITHOUT it, two seeds of DIFFERENT
// byte-length but the SAME lane count collide: a 13-byte seed [b0..b12] and a
// 16-byte seed [b0..b12, 0,0,0] both pack to 4 lanes with identical lane values,
// so the sponge (which domain-separates only on the NUMBER OF FIELD ELEMENTS,
// not the seed byte-length) sees the same input — a real collision between two
// valid / attacker-craftable seeds. The explicit length lane kills it. We do
// NOT rely on the sponge's length-domain-separation alone.
//
// DOMAIN_TAG_CSEED. A fixed Fp constant DISTINCT from the C_k / Cx /
// AuthorityCommitment construction (whose input is the bare packed lanes, with
// NO leading tag). Prepending this tag guarantees a C_seed value can never equal
// a C_k or Cx — no cross-construct splice. It is derived from a clear label by
// the SAME nothing-up-my-sleeve convention poseidon.h uses for its round
// constants:
//
//     DOMAIN_TAG_CSEED_RAW = LE64( SHA256("QD4/v1/seed-commit")[0:8] ) mod p
//
// i.e. the low 8 bytes of the label hash read little-endian, reduced mod the
// Goldilocks prime. For this label the value is already canonical (< p), so
// Fp::FromRaw is exact. qsave_cseed_tests.cpp RE-DERIVES this from the ASCII
// label via CSHA256 (independently of the constant below) and asserts equality.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CSEED_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CSEED_H

#include <consensus/qsave/stark/field.h>

#include <cstdint>
#include <span>

namespace QSAVE::seedproof {

//! DOMAIN_TAG_CSEED = LE64(SHA256("QD4/v1/seed-commit")[0:8]) mod p (Goldilocks).
//! Canonical (< p) — verified and re-derived from the label by
//! qsave_cseed_tests.cpp. Distinct from the C_k/Cx family (which carries no tag).
inline constexpr uint64_t DOMAIN_TAG_CSEED_RAW = 0x196b6cf65243fd49ULL;

//! DOMAIN_TAG_CSEED as a canonical Goldilocks Fp. FromRaw is exact because the
//! raw value is < p (asserted by the provenance test).
inline stark::Fp DomainTagCseed() { return stark::Fp::FromRaw(DOMAIN_TAG_CSEED_RAW); }

//! Compute the shared C_seed = Poseidon([DOMAIN_TAG_CSEED, Fp(seed_len),
//! <BE-32 packed seed lanes>]) and serialize the 4 squeezed capacity words to
//! `out32` (8 bytes little-endian each). `wallet_seed` is VARIABLE length; the
//! final partial lane zero-pads the missing low bytes. This is the reference the
//! two in-circuit gadgets must reproduce byte-for-byte. Scratch
//! holding the packed seed is cleansed before return.
void ComputeCseed(std::span<const unsigned char> wallet_seed, unsigned char out32[32]);

} // namespace QSAVE::seedproof

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CSEED_H
