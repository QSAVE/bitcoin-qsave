// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

#include <test/util/qsave_a4c2_verifier.h>

#include <test/util/qsave_ckd_air.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>

#include <cstdint>

namespace QSAVE::seedproof::a4c2 {

using eccomplete::KgAirCheck;
using eccomplete::KgCkGadgetCheck;
using eccomplete::KgSegmentCkNativeCheck;
using eccomplete::KgAirNativeCheck;
using eccomplete::GetKgAirShape;
using eccomplete::SerpCompressed;
using ckdair::Seg2NativeResult;
using ckdair::SelfCheckSeg2NonHardened_TESTONLY;
using ckdair::Seg2Layout_TESTONLY;
using ckdair::CKD_NUM_COLUMNS;

namespace {

//! seg-2 non-hardened index scope (< 2^31); a hardened index is out of circuit.
constexpr uint32_t HARDENED_BIT = 0x80000000u;

//! The trace shape a segment MUST present to pass dispatch against `kind`. seg-1's
//! row count is nbits-dependent, so only its column identity is pinned (kG cols);
//! seg-2 is a fixed 512 x CKD_NUM_COLUMNS block.
struct ExpectedShape {
    bool pin_rows;     //!< whether `rows` is a fixed identity for this circuit
    uint32_t rows;     //!< required rows when pin_rows
    uint32_t columns;  //!< required columns (always pinned — the circuit's width)
};

ExpectedShape ShapeFor(SegmentKind kind)
{
    if (kind == SegmentKind::Seg1KG) {
        // k*G AIR: (nbits+1)*32 rows (variable), fixed column width.
        return ExpectedShape{/*pin_rows=*/false, /*rows=*/0, /*columns=*/GetKgAirShape().columns};
    }
    // Non-hardened CKD/HMAC AIR: fixed 4-block 512-row x CKD_NUM_COLUMNS shape.
    const auto L = Seg2Layout_TESTONLY();
    return ExpectedShape{/*pin_rows=*/true, /*rows=*/L.rows, /*columns=*/L.columns};
}

} // namespace

SegmentResult BuildSeg1KG(std::span<const unsigned char> k32, uint32_t nbits)
{
    SegmentResult s;
    s.kind = SegmentKind::Seg1KG;

    // seg-1's OWN circuit: the k*G AIR readout (-> P) plus the
    // k*G-side in-circuit Poseidon C_k gadget (-> journaled C_k). Read-only reuse.
    const KgAirCheck p = KgAirNativeCheck(k32, nbits);
    const KgCkGadgetCheck g = KgSegmentCkNativeCheck(k32, nbits);

    s.rows = p.rows;
    s.columns = p.columns;
    s.P = p.point;
    s.ck = g.ck;

    // own_circuit_ok: the whole own-circuit native check passed and reproduced the
    // journal (readout point locked to k*G; C_k gadget input/output bound to the
    // ladder scalar; C_k == the native reference value). Fail-closed.
    s.own_circuit_ok =
        p.built && p.check_passed && p.point_locked &&
        g.built && g.kg_check_passed && g.ck_rounds_ok && g.input_bound &&
        g.ck_output_bound && g.sbl_lt_n && g.ck_matches_ref;

    // Shape sanity: a non-empty ladder at the pinned k*G column width.
    if (s.rows == 0 || s.columns != GetKgAirShape().columns) s.own_circuit_ok = false;

    return s;
}

SegmentResult BuildSeg2CKD(std::span<const unsigned char> k_par32,
                           std::span<const unsigned char> c_par32,
                           uint32_t index)
{
    SegmentResult s;
    s.kind = SegmentKind::Seg2CKD;

    // seg-2's OWN circuit: the non-hardened CKD/HMAC AIR native check (-> serP,
    // child) with the C_k gadget (-> journaled C_k). Read-only reuse.
    const Seg2NativeResult r = SelfCheckSeg2NonHardened_TESTONLY(k_par32, c_par32, index);

    s.rows = r.rows;
    s.columns = r.columns;
    s.ck = r.ck;
    s.serp = r.serp;
    s.child_priv = r.child_priv;
    s.child_chain = r.child_chain;

    s.own_circuit_ok =
        (index < HARDENED_BIT) &&
        r.built && r.sha_check_passed && r.serp_msg_bound && r.ck_rounds_ok &&
        r.ck_input_bound && r.ck_output_bound && r.child_locked && r.ck_matches_ref;

    if (s.columns != CKD_NUM_COLUMNS || s.rows != Seg2Layout_TESTONLY().rows) {
        s.own_circuit_ok = false;
    }

    return s;
}

bool DispatchVerifySegment(SegmentKind expected, const SegmentResult& seg)
{
    // [#6] a segment fed to the wrong slot is a circuit-id swap -> REJECT.
    if (seg.kind != expected) return false;

    // [#6] its trace shape must match the expected circuit's shape -> a shape swap
    // (e.g. a CKD 1441-col proof handed to the kG slot) REJECTS.
    const ExpectedShape want = ShapeFor(expected);
    if (seg.columns != want.columns) return false;
    if (want.pin_rows && seg.rows != want.rows) return false;
    if (!want.pin_rows && seg.rows == 0) return false;

    // and its own native circuit must have reproduced its journal.
    return seg.own_circuit_ok;
}

LinkResult VerifyA4c2Link(const SegmentResult& seg1, const SegmentResult& seg2)
{
    LinkResult r;

    // [#6] per-segment dispatch: each against its OWN circuit/shape.
    r.seg1_dispatch_ok = DispatchVerifySegment(SegmentKind::Seg1KG, seg1);
    r.seg2_dispatch_ok = DispatchVerifySegment(SegmentKind::Seg2CKD, seg2);

    // seg1.C_k == seg2.C_k — the 2-way binding (equal C_k => equal k_par).
    r.ck_equal = (seg1.ck == seg2.ck);

    // [#5] P <-> serP byte-equality, serP canonical (parity == P's y-parity):
    // seg1.P serializes byte-for-byte to the serP seg-2 consumed in its HMAC message.
    const std::array<unsigned char, 33> ser1 = SerpCompressed(seg1.P);
    r.serp_equal = (ser1 == seg2.serp);

    r.linked = r.seg1_dispatch_ok && r.seg2_dispatch_ok && r.ck_equal && r.serp_equal;
    return r;
}

} // namespace QSAVE::seedproof::a4c2
