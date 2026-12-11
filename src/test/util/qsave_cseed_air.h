// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE QD4 seed<->authority binding — the SHARED in-circuit C_seed GADGET
// arithmetization (the Poseidon-sponge sub-trace over the C_seed input vector).
//
// ROLE. The clause-2 (ckd_air) and clause-1 (hkdf_air) proofs each journal
//     C_seed = Poseidon([ DOMAIN_TAG_CSEED, Fp(seed_len), <injective BE-32 seed lanes> ])
// and it is checked EQUAL, proving the derivation-path wallet seed IS the
// registered-authority seed (anti-splice). The Poseidon-sponge arithmetization of
// that construct is CLAUSE-INDEPENDENT: it operates only on the C_seed input vector
// and its decoupled sponge sub-trace, never on any per-clause AIR trace/column. To
// avoid the drift anti-pattern of a hand-copied second gadget, that arithmetization
// lives HERE ONCE and BOTH clauses call it — byte-identical by construction.
//
// PER-CLAUSE (NOT here). The live-wire input-binding and length-tie — which read a
// specific AIR's OWN seed register at that AIR's OWN seed row to bind these lanes to
// the real seed the derivation consumes — stay in each caller, because they are the
// part that differs per clause.
//
// These functions reproduce the standalone native reference ComputeCseed(wallet_seed)
// (cseed.h) EXACTLY; see cseed.h for the construction (DOMAIN_TAG_CSEED, the explicit
// seed_len lane, injective BE-32 packing) and the soundness argument.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CSEED_AIR_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CSEED_AIR_H

#include <consensus/qsave/stark/field.h>

#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::cseedair {

//! Assemble the C_seed input vector [ DOMAIN_TAG_CSEED, Fp(seed_len), <BE-32 seed
//! lanes> ] — byte-for-byte IDENTICAL to ComputeCseed's packing (cseed.cpp): each
//! lane packs 4 seed bytes big-endian, the final PARTIAL lane zero-padding the
//! missing LOW bytes (indices >= seed_len contribute 0, NOT b1's 0x80 sha-pad byte).
std::vector<stark::Fp> CseedAssembleInput(std::span<const unsigned char> seed);

//! Build the C_seed sub-trace as a rate-8 Poseidon SPONGE, one 32-row block per rate
//! chunk (the FIRST-BLOCK architecture; NBLK == 1 for the 16B TV1, extensible to N).
//! Serializes C_seed (LE of the final output lanes 0..3) into `cseed_out` and
//! cross-locks the whole result against stark::PoseidonHash — fail-closed on any
//! divergence.
bool CseedBuildSubTrace(const std::vector<stark::Fp>& input,
                        std::vector<std::vector<stark::Fp>>& sub, uint32_t& nblk_out,
                        unsigned char cseed_out[32]);

//! In-circuit C_seed round + sponge constraints: (a) every block's 30 round
//! transitions + local SBOX[i] == (STATE[i]+RC_lr[i])^7; (b) the inter-block sponge
//! ABSORPTION; (c) the inert-tail zero. All == hold.
bool CseedRoundsHold(const std::vector<std::vector<stark::Fp>>& sub, uint32_t nblk,
                     const std::vector<stark::Fp>& input);

//! C_seed output-boundary: the LAST block's output-row STATE[0..3] == fp4(journal
//! C_seed) (Poseidon OUTPUT, not a free field) + its inert-tail zeroing.
bool CseedOutputBound(const std::vector<std::vector<stark::Fp>>& sub, uint32_t nblk,
                      const unsigned char cseed[32]);

} // namespace QSAVE::seedproof::cseedair

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_CSEED_AIR_H
