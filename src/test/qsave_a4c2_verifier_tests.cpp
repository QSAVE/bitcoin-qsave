// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the 2-WAY SEGMENT VERIFIER tests (native trace check, no STARK).
//
// Ties the two segments of the non-hardened BIP32 step m/0' -> m/0'/1:
//   seg-1  k*G proof  (ec_complete_air): PUBLIC P = k_par*G, journaled C_k.
//   seg-2  non-hardened CKD/HMAC (ckd_air): consumes serP(P), journaled C_k.
//
// Locks the fixture m/0'/1 (k_par = m/0' key edb2e14f..afea) and checks the three
// link obligations native-verified:
//   [#6] per-segment dispatch  — each verified against its OWN circuit/shape;
//        seg1.C_k == seg2.C_k   — the 2-way C_k binding;
//   [#5] P<->serP byte-equality — SerpCompressed(seg1.P) == seg2.serp, canonical.
// Plus the negatives genuinely REJECTING: mismatched C_k, wrong/malleated
// P->serP feed, and a cross-segment circuit/shape swap.

#include <test/util/qsave_a4c2_verifier.h>
#include <test/util/qsave_ckd_air.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/secp_air.h>
#include <consensus/qsave/seedproof/statement.h>

#include <key.h>
#include <pubkey.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstring>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::a4c2;
using QSAVE::seedproof::eccomplete::AffinePoint;
using QSAVE::seedproof::eccomplete::ComputeCk;
using QSAVE::seedproof::eccomplete::ScalarMulG;
using QSAVE::seedproof::eccomplete::SerpCompressed;
using QSAVE::seedproof::eccomplete::GetKgAirShape;
using QSAVE::seedproof::secpspike::U256ToBytesBE;

BOOST_FIXTURE_TEST_SUITE(qsave_a4c2_verifier_tests, BasicTestingSetup)

namespace {

std::array<unsigned char, 32> Hex32(const std::string& h)
{
    BOOST_REQUIRE_EQUAL(h.size(), 64U);
    std::array<unsigned char, 32> k{};
    for (size_t i = 0; i < 32; ++i)
        k[i] = static_cast<unsigned char>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    return k;
}

std::string Hex(const std::array<unsigned char, 32>& v) { return HexStr(v); }
std::string Hex33(const std::array<unsigned char, 33>& v) { return HexStr(v); }

// serialize an AffinePoint to 64 big-endian bytes x||y.
std::array<unsigned char, 64> PointBytes(const AffinePoint& p)
{
    std::array<unsigned char, 64> out{};
    U256ToBytesBE(p.x, out.data());
    U256ToBytesBE(p.y, out.data() + 32);
    return out;
}

// ---- Fixture m/0'/1 (BIP32 TV1, seed 000102..0f) --------------------------
// seg-1 scalar = m/0' key; P = k_par*G; serP(P); shared C_k; the child at index 1.
constexpr const char* kSeg1Scalar  = "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea";
constexpr const char* kSeg2Cpar    = "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141";
constexpr const char* kPx          = "5a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56";
constexpr const char* kPy          = "7f717885be239daadce76b568958305183ad616ff74ed4dc219a74c26d35f839";
constexpr const char* kSerP        = "035a784662a4a20a65bf6aab9ae98a6c068a81c52e4b032c0fb5400c706cfccc56";
constexpr const char* kCk          = "cb58b41a2541b6d4033973a7982d7d391ea577406e0bc7a8211c1fe9419dcf6e";
constexpr const char* kChildPriv   = "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368";
constexpr const char* kChildChain  = "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19";
// A foreign valid < n scalar (BIP32 TV1 master I_L) — a DIFFERENT parent key.
constexpr const char* kForeignKpar = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";

} // namespace

// ---------------------------------------------------------------------------
// Happy path: the 2-way link LOCKS the fixture m/0'/1. Both segments verify
// against their own circuit; seg1.C_k == seg2.C_k == cb58b41a..; and
// SerpCompressed(seg1.P) == seg2.serp == 035a7846..cc56.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4c2_link_locks_fixture_m0h_1)
{
    const auto k_par = Hex32(kSeg1Scalar);
    const auto c_par = Hex32(kSeg2Cpar);

    const SegmentResult seg1 = BuildSeg1KG(k_par, /*nbits=*/256);
    const SegmentResult seg2 = BuildSeg2CKD(k_par, c_par, /*index=*/1);

    // Each segment verified against its OWN circuit.
    BOOST_REQUIRE(seg1.own_circuit_ok);
    BOOST_REQUIRE(seg2.own_circuit_ok);
    BOOST_CHECK(seg1.kind == SegmentKind::Seg1KG);
    BOOST_CHECK(seg2.kind == SegmentKind::Seg2CKD);
    BOOST_CHECK_EQUAL(seg1.columns, GetKgAirShape().columns); // kG width
    BOOST_CHECK_EQUAL(seg2.columns, QSAVE::seedproof::ckdair::CKD_NUM_COLUMNS);
    BOOST_CHECK_EQUAL(seg2.rows, 512u);

    // seg-1 journaled P locks to the fixture coordinates (x, y).
    const auto pb = PointBytes(seg1.P);
    BOOST_CHECK_EQUAL(HexStr(std::span<const unsigned char>(pb.data(), 32)), std::string(kPx));
    BOOST_CHECK_EQUAL(HexStr(std::span<const unsigned char>(pb.data() + 32, 32)), std::string(kPy));

    // [#5] SerpCompressed(seg1.P) is canonical (0x03 odd-y prefix) and == seg2.serp.
    const std::array<unsigned char, 33> ser1 = SerpCompressed(seg1.P);
    BOOST_CHECK_EQUAL(Hex33(ser1), std::string(kSerP));
    BOOST_CHECK_EQUAL(Hex33(seg2.serp), std::string(kSerP));
    BOOST_CHECK(ser1 == seg2.serp);
    // parity byte-equal to libsecp's compressed pubkey (canonicity of the byte).
    {
        CKey key; key.Set(k_par.data(), k_par.data() + 32, /*fCompressedIn=*/true);
        BOOST_REQUIRE(key.IsValid());
        const CPubKey pub = key.GetPubKey();
        BOOST_REQUIRE_EQUAL(pub.size(), 33U);
        BOOST_CHECK(std::memcmp(ser1.data(), pub.begin(), 33) == 0);
    }

    // seg1.C_k == seg2.C_k == cb58b41a.. == AuthorityCommitment(k_par).
    BOOST_CHECK_EQUAL(Hex(seg1.ck), std::string(kCk));
    BOOST_CHECK_EQUAL(Hex(seg2.ck), std::string(kCk));
    BOOST_CHECK(seg1.ck == seg2.ck);
    BOOST_CHECK(seg1.ck == ComputeCk(k_par));

    // seg-2 child journal locks to m/0'/1.
    BOOST_CHECK_EQUAL(Hex(seg2.child_priv), std::string(kChildPriv));
    BOOST_CHECK_EQUAL(Hex(seg2.child_chain), std::string(kChildChain));

    // The 2-way verifier: every obligation native-verified, linked == true.
    const LinkResult r = VerifyA4c2Link(seg1, seg2);
    BOOST_CHECK(r.seg1_dispatch_ok); // [#6]
    BOOST_CHECK(r.seg2_dispatch_ok); // [#6]
    BOOST_CHECK(r.ck_equal);         // seg1.C_k == seg2.C_k
    BOOST_CHECK(r.serp_equal);       // [#5]
    BOOST_CHECK(r.linked);

    BOOST_TEST_MESSAGE("2-way segment link (m/0'/1): linked=" << r.linked
                       << " seg1_dispatch=" << r.seg1_dispatch_ok
                       << " seg2_dispatch=" << r.seg2_dispatch_ok
                       << " ck_equal=" << r.ck_equal << " serp_equal=" << r.serp_equal
                       << " C_k=" << Hex(seg1.ck));
}

// ---------------------------------------------------------------------------
// Negatives — each REJECTING (the required result).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4c2_link_negatives)
{
    const auto k_par = Hex32(kSeg1Scalar);
    const auto c_par = Hex32(kSeg2Cpar);

    const SegmentResult seg1 = BuildSeg1KG(k_par, /*nbits=*/256);
    const SegmentResult seg2 = BuildSeg2CKD(k_par, c_par, /*index=*/1);
    BOOST_REQUIRE(seg1.own_circuit_ok && seg2.own_circuit_ok);
    BOOST_REQUIRE(VerifyA4c2Link(seg1, seg2).linked); // control: the honest link holds

    // (A) MISMATCHED C_k [the binding]. A FOREIGN parent yields an individually
    //     valid seg-2 whose C_k commits a DIFFERENT k_par -> the link REJECTS.
    {
        const auto kfar = Hex32(kForeignKpar);
        const SegmentResult seg2_far = BuildSeg2CKD(kfar, c_par, /*index=*/1);
        BOOST_REQUIRE(seg2_far.own_circuit_ok);      // seg-2 is itself valid...
        BOOST_CHECK(seg2_far.ck != seg1.ck);         // ...but commits a different k_par
        const LinkResult r = VerifyA4c2Link(seg1, seg2_far);
        BOOST_CHECK(!r.ck_equal);                    // seg1.C_k != seg2.C_k
        BOOST_CHECK(!r.linked);                      // REJECT
    }
    // (A') isolated byte-level C_k mismatch: flip one C_k byte, all else intact.
    {
        SegmentResult seg1_bad = seg1;
        seg1_bad.ck[0] ^= 0x01;
        const LinkResult r = VerifyA4c2Link(seg1_bad, seg2);
        BOOST_CHECK(!r.ck_equal);
        BOOST_CHECK(r.serp_equal);                   // serP still matches...
        BOOST_CHECK(!r.linked);                      // ...but the C_k binding REJECTS
    }

    // (B) WRONG P->serP FEED [#5]. seg-2 consumed the serP of a DIFFERENT point.
    {
        AffinePoint Pother;
        BOOST_REQUIRE(ScalarMulG(Hex32(kForeignKpar), Pother));
        SegmentResult seg2_wrongserp = seg2;
        seg2_wrongserp.serp = SerpCompressed(Pother); // a different pubkey's serP
        BOOST_CHECK(seg2_wrongserp.serp != seg2.serp);
        const LinkResult r = VerifyA4c2Link(seg1, seg2_wrongserp);
        BOOST_CHECK(!r.serp_equal);                  // SerpCompressed(seg1.P) != seg2.serp
        BOOST_CHECK(!r.linked);                      // REJECT
    }
    // (B') MALLEATED PARITY byte: same x, flipped 0x03 -> 0x02 prefix.
    {
        SegmentResult seg2_flip = seg2;
        BOOST_REQUIRE_EQUAL(seg2_flip.serp[0], 0x03); // odd-y canonical prefix
        seg2_flip.serp[0] = 0x02;                     // wrong parity
        const LinkResult r = VerifyA4c2Link(seg1, seg2_flip);
        BOOST_CHECK(!r.serp_equal);                  // parity byte differs -> not byte-equal
        BOOST_CHECK(!r.linked);                      // REJECT
    }

    // (C) CROSS-SEGMENT CIRCUIT/SHAPE SWAP [#6]. A segment dispatched to the wrong
    //     circuit REJECTS on kind + shape.
    {
        // seg-2 (CKD, CKD_NUM_COLUMNS cols) handed to the kG slot -> REJECT.
        BOOST_CHECK(!DispatchVerifySegment(SegmentKind::Seg1KG, seg2));
        // seg-1 (kG, kG cols) handed to the CKD slot -> REJECT.
        BOOST_CHECK(!DispatchVerifySegment(SegmentKind::Seg2CKD, seg1));
        // controls: each against its OWN circuit passes.
        BOOST_CHECK(DispatchVerifySegment(SegmentKind::Seg1KG, seg1));
        BOOST_CHECK(DispatchVerifySegment(SegmentKind::Seg2CKD, seg2));
        // Whole-link with the two segments SWAPPED into the wrong slots -> REJECT
        // (seg1 slot expects Seg1KG, gets a Seg2CKD; and vice versa).
        const LinkResult r = VerifyA4c2Link(/*seg1=*/seg2, /*seg2=*/seg1);
        BOOST_CHECK(!r.seg1_dispatch_ok);
        BOOST_CHECK(!r.seg2_dispatch_ok);
        BOOST_CHECK(!r.linked);
    }

    // (D) OWN-CIRCUIT FAILURE propagates: a hardened index is out of the
    //     non-hardened seg-2 circuit -> not built -> dispatch + link REJECT.
    {
        const SegmentResult seg2_hard = BuildSeg2CKD(k_par, c_par, /*index=*/0x80000000u);
        BOOST_CHECK(!seg2_hard.own_circuit_ok);
        BOOST_CHECK(!DispatchVerifySegment(SegmentKind::Seg2CKD, seg2_hard));
        BOOST_CHECK(!VerifyA4c2Link(seg1, seg2_hard).linked);
    }
}

BOOST_AUTO_TEST_SUITE_END()
