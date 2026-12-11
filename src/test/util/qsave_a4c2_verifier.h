// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation clause-2: the 2-WAY SEGMENT VERIFIER.
//
// This is the composition check that ties the two segment proofs of the
// NON-HARDENED BIP32 step m/0' -> m/0'/1:
//
//   seg-1  the k*G proof (ec_complete_air.h): PUBLIC point P = k_par*G, with a
//          journaled commitment C_k = Poseidon(pack8_BE(k_par)) (the k*G-side C_k gadget).
//   seg-2  the non-hardened CKD/HMAC AIR (ckd_air.h): consumes serP(P) as its
//          HMAC message input, with a journaled C_k = Poseidon(pack8_BE(k_par))
//          (the CKD-side C_k gadget), and outputs the child (k_i, I_R').
//
// The verifier operates ENTIRELY on the two segments' PUBLIC journal fields
// (C_k, serP, P) plus each segment's own native circuit result. It is ADDITIVE
// and READ-ONLY on the segment AIRs (ec_complete_air / ckd_air), the
// hardened path and the other AIR files (secp_air, hkdf_air, stark/, statement,
// commit_air): it reads their journals/results, it does NOT modify them.
//
// ============================ THE 2-WAY LINK ==============================
//
// [#6] PER-SEGMENT DISPATCH. Each segment is verified against its OWN circuit —
//      seg-1 against the k*G AIR (shape: GetKgAirShape().columns cols), seg-2
//      against the non-hardened CKD AIR (shape: 512 rows x CKD_NUM_COLUMNS cols).
//      Two GENUINELY-DIFFERENT segments, each checked against its own shape. At
//      native scope that means: the segment's own native check
//      reproduced its journal, AND its declared circuit-kind + trace shape match
//      the slot. Feeding a segment to the wrong slot (a k*G journal dispatched to
//      the CKD circuit, or vice versa) is a circuit/shape swap and REJECTS. (The
//      full STARK per-verification-key dispatch — one VK per circuit — lands with
//      the STARK-prove pass; the kind+shape identity is its native stand-in.)
//
//      seg1.C_k == seg2.C_k   — the 2-way C_k EQUALITY (the binding). Equal C_k
//      => equal k_par by Poseidon collision-resistance, so seg-2's parent key IS
//      the key whose pubkey seg-1 proved. An attacker wanting a victim's P with a
//      self-chosen k_par' would need C(victim k) == C(k_par'), i.e. victim k ==
//      k_par' — impossible without the victim's secret.
//
// [#5] P <-> serP VERIFIER BYTE-EQUALITY. seg1.P serializes byte-for-byte to the
//      serP input seg-2 consumed in its HMAC message: SerpCompressed(seg1.P) ==
//      seg2.serp, with serP CANONICAL (the parity byte == P's actual y-parity,
//      byte-equal to libsecp — SerpCompressed is already locked to it). So a
//      prover cannot feed a different / malleated pubkey than seg-1 proved.
//
// The link holds iff BOTH segments verify against their own circuit AND
// seg1.C_k == seg2.C_k AND SerpCompressed(seg1.P) == seg2.serp.
//
// ================================ SCOPE ==================================
//
// 2-WAY. Binding seg-0 (the hardened m/0' output) to k_par — the 3-way —
// is the chain verifier's obligation (a4d_chain_verifier), NOT this module's. This verifier does not touch
// the hardened path and adds NO C_k gadget to it.
//
// BLINDING: NOT NEEDED here. The verifier operates on PUBLIC journal
// fields (C_k, serP, P) only — it introduces NO new SECRET witness lanes (unlike
// the segment AIRs, whose k_par-derived lanes are masked at prove time). There is
// therefore no zero-knowledge blinding in this module.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_A4C2_VERIFIER_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_A4C2_VERIFIER_H

#include <consensus/qsave/seedproof/ec_complete_air.h>

#include <array>
#include <cstdint>
#include <span>

namespace QSAVE::seedproof::a4c2 {

using eccomplete::AffinePoint;

//! Which segment circuit produced a journal. The per-segment dispatch ([#6])
//! verifies a segment against the circuit named here; a mismatch is a swap.
enum class SegmentKind {
    Seg1KG,   //!< seg-1: the k*G AIR (ec_complete_air), journals P + C_k.
    Seg2CKD,  //!< seg-2: the non-hardened CKD/HMAC AIR (ckd_air), journals serP + C_k + child.
};

//! A segment's PUBLIC result: its journal fields + the outcome of its OWN native
//! circuit check + its trace shape. This is exactly what the 2-way verifier reads;
//! it carries no secret witness. Fields not owned by a segment stay zero.
struct SegmentResult {
    SegmentKind kind{SegmentKind::Seg1KG};
    bool own_circuit_ok{false};   //!< the segment's OWN native circuit reproduced its journal
    uint32_t rows{0};             //!< trace rows (seg-1: (nbits+1)*32 ; seg-2: 512)
    uint32_t columns{0};          //!< trace columns (seg-1: kG cols ; seg-2: CKD_NUM_COLUMNS)

    std::array<unsigned char, 32> ck{};  //!< journaled C_k (BOTH segments)

    // seg-1 (Seg1KG) only:
    AffinePoint P{};                     //!< journaled public point P = k_par*G

    // seg-2 (Seg2CKD) only:
    std::array<unsigned char, 33> serp{};        //!< journaled serP(P) consumed as HMAC message input
    std::array<unsigned char, 32> child_priv{};  //!< journaled child key k_i
    std::array<unsigned char, 32> child_chain{}; //!< journaled child chain code I_R'
};

//! Build seg-1's PUBLIC result by running the k*G segment's OWN native circuit for
//! scalar `k32` (`nbits`-bit ladder): the k*G AIR readout (-> P) and the
//! k*G-side Poseidon C_k gadget (-> C_k). `own_circuit_ok` is true iff the
//! whole own-circuit native check passed and reproduced the journal. Fail-closed.
SegmentResult BuildSeg1KG(std::span<const unsigned char> k32, uint32_t nbits);

//! Build seg-2's PUBLIC result by running the non-hardened CKD segment's OWN
//! native circuit for parent (`k_par32`, `c_par32`) at non-hardened `index`
//! (< 2^31): the seg-2 CKD/HMAC AIR (-> serP, child) and the C_k gadget
//! (-> C_k). `own_circuit_ok` is true iff the whole own-circuit native check
//! passed and reproduced the journal. Fail-closed.
SegmentResult BuildSeg2CKD(std::span<const unsigned char> k_par32,
                           std::span<const unsigned char> c_par32,
                           uint32_t index);

//! [#6] PER-SEGMENT DISPATCH: verify one segment against the circuit named by
//! `expected`. Returns true iff the segment's declared kind == `expected`, its
//! trace shape matches that circuit's shape, AND its own native circuit check
//! passed. A kind or shape mismatch (a circuit/shape swap) REJECTS. Fail-closed.
bool DispatchVerifySegment(SegmentKind expected, const SegmentResult& seg);

//! Outcome of the 2-way link check. `linked` is the AND of all four.
struct LinkResult {
    bool seg1_dispatch_ok{false}; //!< [#6] seg-1 verified against the k*G circuit
    bool seg2_dispatch_ok{false}; //!< [#6] seg-2 verified against the non-hardened CKD circuit
    bool ck_equal{false};         //!< seg1.C_k == seg2.C_k (byte-equal 2-way binding)
    bool serp_equal{false};       //!< [#5] SerpCompressed(seg1.P) == seg2.serp (canonical byte-equal)
    bool linked{false};           //!< all of the above
};

//! The 2-WAY SEGMENT VERIFIER. `seg1` MUST be a Seg1KG result and `seg2` a
//! Seg2CKD result. Runs the per-segment dispatch ([#6]) on each, the C_k equality,
//! and the P<->serP byte-equality ([#5]). `linked` iff all hold. Deterministic,
//! fail-closed; operates only on the public journal fields (no secret lanes).
LinkResult VerifyA4c2Link(const SegmentResult& seg1, const SegmentResult& seg2);

} // namespace QSAVE::seedproof::a4c2

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_A4C2_VERIFIER_H
