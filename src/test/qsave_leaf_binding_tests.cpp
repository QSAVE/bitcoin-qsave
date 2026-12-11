// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the LEAF-BINDING SEGMENT tests (native trace check, no STARK).
//
// Proves, for the fixture leaf m/0'/1 (leaf_priv = 3c6cb8d0..), the whole map
//   leaf_priv -> P_leaf -> serP -> HASH160=RIPEMD160(SHA256(serP)) -> P2WPKH
// AND journals C_k(leaf_priv) via the live-wire Poseidon gadget. Locks:
//   serP     == 03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c
//   C_k       == 290c492a6b368866b059b8e0b2586cb681ccc9d99882e21fa4e09c2f61271d10  (== the chain verifier's leaf_ck)
//   HASH160  == bef5a2f9a56a94aab12459f72ad9cf8cf19c7bbe   (libsecp/Core ground truth)
//   scriptPubKey == 0014bef5a2f9a56a94aab12459f72ad9cf8cf19c7bbe
//   bech32   == bc1qhm6697d9d2224vfyt8mj4kw03ncec7a7fdafvt
// Plus the live-wire binding negative (a C_k input other than the ladder's
// leaf_priv register REJECTS) and the segment negatives.

#include <test/util/qsave_leaf_binding.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/ripemd160_air.h>
#include <consensus/qsave/seedproof/secp_air.h>

#include <addresstype.h>
#include <hash.h>
#include <key_io.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <span>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::leafbinding;
using QSAVE::seedproof::eccomplete::AffinePoint;
using QSAVE::seedproof::eccomplete::ComputeCk;
using QSAVE::seedproof::eccomplete::GetKgAirShape;
using QSAVE::seedproof::eccomplete::KgCkRecompositionSlackRejected;
using QSAVE::seedproof::ripemd160air::Ripemd160AirTamperRejected;
using QSAVE::seedproof::secpspike::U256ToBytesBE;

BOOST_FIXTURE_TEST_SUITE(qsave_leaf_binding_tests, BasicTestingSetup)

namespace {

std::array<unsigned char, 32> Hex32(const std::string& h)
{
    BOOST_REQUIRE_EQUAL(h.size(), 64U);
    std::array<unsigned char, 32> k{};
    for (size_t i = 0; i < 32; ++i)
        k[i] = static_cast<unsigned char>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    return k;
}
std::vector<unsigned char> HexV(const std::string& h)
{
    std::vector<unsigned char> v(h.size() / 2);
    for (size_t i = 0; i < v.size(); ++i)
        v[i] = static_cast<unsigned char>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    return v;
}

std::array<unsigned char, 64> PointBytes(const AffinePoint& p)
{
    std::array<unsigned char, 64> out{};
    U256ToBytesBE(p.x, out.data());
    U256ToBytesBE(p.y, out.data() + 32);
    return out;
}

// ---- Fixture leaf m/0'/1 ---------------------------------------------------
constexpr const char* kLeafPriv     = "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368";
constexpr const char* kSerP         = "03501e454bf00751f24b1b489aa925215d66af2234e3891c3b21a52bedb3cd711c";
constexpr const char* kCk           = "290c492a6b368866b059b8e0b2586cb681ccc9d99882e21fa4e09c2f61271d10";
constexpr const char* kHash160      = "bef5a2f9a56a94aab12459f72ad9cf8cf19c7bbe";
constexpr const char* kScriptPubKey = "0014bef5a2f9a56a94aab12459f72ad9cf8cf19c7bbe";
constexpr const char* kAddress      = "bc1qhm6697d9d2224vfyt8mj4kw03ncec7a7fdafvt";
// A DIFFERENT valid < n scalar (BIP32 TV1 master I_L) — a foreign leaf key.
constexpr const char* kForeignPriv  = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";

} // namespace

// ---------------------------------------------------------------------------
// Happy path: the leaf-binding segment LOCKS the fixture m/0'/1 end to end.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(leaf_binding_locks_fixture)
{
    const auto leaf = Hex32(kLeafPriv);
    const LeafBindingResult seg = BuildLeafBinding(leaf, /*nbits=*/256);

    BOOST_REQUIRE(seg.built);
    // every composed gadget's own native check passed.
    BOOST_CHECK(seg.kg_point_locked);
    BOOST_CHECK(seg.ck_input_bound);    // LIVE-WIRE: C_k input == ladder leaf_priv register
    BOOST_CHECK(seg.ck_in_circuit);
    BOOST_CHECK(seg.serp_canonical);
    BOOST_CHECK(seg.ripemd_in_circuit);
    BOOST_REQUIRE(seg.own_check_ok);

    // shape identities: k*G width + RIPEMD-160 width.
    BOOST_CHECK_EQUAL(seg.kg_columns, GetKgAirShape().columns);
    BOOST_CHECK_EQUAL(seg.ripemd_columns, 296u);

    // serP locks; P serializes to it.
    BOOST_CHECK_EQUAL(HexStr(seg.serp), std::string(kSerP));
    {
        const auto pb = PointBytes(seg.P);
        // serP = 0x02|0x03 (y-parity) || Px(32 BE) — check the x half matches serP tail.
        BOOST_CHECK_EQUAL(HexStr(std::span<const unsigned char>(pb.data(), 32)),
                          std::string(kSerP).substr(2));
    }

    // C_k(leaf_priv) locks to 290c492a.. == ComputeCk == the chain verifier's leaf_ck.
    BOOST_CHECK_EQUAL(HexStr(seg.ck), std::string(kCk));
    BOOST_CHECK(seg.ck == ComputeCk(leaf));

    // HASH160 locks; equals Bitcoin Core's Hash160(serP) ground truth.
    BOOST_CHECK_EQUAL(HexStr(seg.hash160), std::string(kHash160));
    const uint160 core_h160 = Hash160(seg.serp);
    BOOST_CHECK(std::equal(seg.hash160.begin(), seg.hash160.end(), core_h160.begin()));

    // P2WPKH scriptPubKey = OP_0 <20-byte program>.
    BOOST_CHECK_EQUAL(HexStr(seg.script_pubkey), std::string(kScriptPubKey));

    // bech32 address via Core's encoder locks to the published ground truth.
    const std::string addr = EncodeDestination(WitnessV0KeyHash(core_h160));
    BOOST_CHECK_EQUAL(addr, std::string(kAddress));

    // program verifier accepts the ground-truth 20-byte program.
    const auto prog = HexV(kHash160);
    BOOST_CHECK(VerifyLeafBindingProgram(seg, prog));

    BOOST_TEST_MESSAGE("leaf-binding (m/0'/1): addr=" << addr << " C_k=" << HexStr(seg.ck)
                       << " own_check_ok=" << seg.own_check_ok);
}

// ---------------------------------------------------------------------------
// The C_k LIVE-WIRE binding: C_k is bound to the k*G ladder's leaf_priv register,
// not a free input. A C_k input other than the ladder scalar REJECTS.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(leaf_binding_ck_live_wire)
{
    const auto leaf = Hex32(kLeafPriv);
    const auto foreign = Hex32(kForeignPriv);

    const LeafBindingResult seg = BuildLeafBinding(leaf, 256);
    BOOST_REQUIRE(seg.built && seg.ck_input_bound);

    // The recomposition-slack negative: build the ladder for `leaf` (so SBL == leaf)
    // but pin the Poseidon C_k input to `foreign`. The #1 input-binding constraint
    // MUST reject the mismatch — this is exactly what makes C_k == 290c492a a real
    // binding to the LIVE leaf_priv wire (not a free/aux value).
    BOOST_CHECK(KgCkRecompositionSlackRejected(leaf, foreign, 256));

    // Sanity: a foreign scalar commits a DIFFERENT C_k (collision-resistance).
    BOOST_CHECK(ComputeCk(foreign) != seg.ck);
}

// ---------------------------------------------------------------------------
// Negatives — each REJECTING (the required result).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(leaf_binding_negatives)
{
    const auto leaf = Hex32(kLeafPriv);
    const auto foreign = Hex32(kForeignPriv);
    const auto prog = HexV(kHash160);

    const LeafBindingResult seg = BuildLeafBinding(leaf, 256);
    BOOST_REQUIRE(seg.own_check_ok && VerifyLeafBindingProgram(seg, prog));

    // (A) WRONG leaf_priv -> wrong P/serP/HASH160/address and wrong C_k. A foreign
    //     leaf is itself a valid segment, but its journal is different and it does
    //     NOT satisfy the fixture's P2WPKH program.
    {
        const LeafBindingResult segf = BuildLeafBinding(foreign, 256);
        BOOST_REQUIRE(segf.own_check_ok);                 // foreign leaf is itself valid...
        BOOST_CHECK(HexStr(segf.serp) != std::string(kSerP));
        BOOST_CHECK(HexStr(segf.hash160) != std::string(kHash160));
        BOOST_CHECK(HexStr(segf.ck) != std::string(kCk)); // ...but binds a different key
        BOOST_CHECK(!VerifyLeafBindingProgram(segf, prog)); // and REJECTS the fixture program
    }

    // (B) TAMPERED PROGRAM / ADDRESS: flip a byte of the journaled HASH160 -> the
    //     program verifier REJECTS (address/program no longer the proven pubkey's).
    {
        LeafBindingResult bad = seg;
        bad.hash160[0] ^= 0x01;
        BOOST_CHECK(!VerifyLeafBindingProgram(bad, prog));
        // flipping the expected program instead also REJECTS.
        auto badprog = prog; badprog[5] ^= 0x01;
        BOOST_CHECK(!VerifyLeafBindingProgram(seg, badprog));
    }

    // (C) CORRUPTED RIPEMD-160 ROUND -> HASH160 mismatch vs the oracle. Perturbing
    //     any cell of the in-circuit RIPEMD-160 trace over SHA256(serP) is rejected
    //     by CheckTrace, so a forged HASH160 cannot pass.
    {
        constexpr uint32_t LINE_STRIDE = 135, BITS_C = 37; // left-line C bit bank
        BOOST_CHECK(Ripemd160AirTamperRejected(seg.sha256, /*col=*/0 * LINE_STRIDE + BITS_C + 3, /*row=*/20));
    }

    // (D) own-check failure propagates: a segment that did not pass its own native
    //     check cannot verify a program. (Invalid leaf -> not built.)
    {
        std::array<unsigned char, 32> bad_leaf; bad_leaf.fill(0xFF); // >= n
        const LeafBindingResult segb = BuildLeafBinding(bad_leaf, 256);
        BOOST_CHECK(!segb.built);
        BOOST_CHECK(!VerifyLeafBindingProgram(segb, prog));
    }
}

BOOST_AUTO_TEST_CASE(leaf_stark_perfect_zk_and_tamper_negatives)
{
    using namespace QSAVE::seedproof::leafbinding;
    using namespace QSAVE::seedproof::eccomplete;

    // 7-bit scalar for fast full-pipeline STARK test (N = 256, W = 2127).
    std::array<unsigned char, 32> k{};
    k[31] = 0x5D; // 93 (< 2^7)
    const uint32_t nbits = 7;
    std::array<unsigned char, 32> bind{};
    bind[0] = 0x42; bind[31] = 0x99;

    // Ground truth: libsecp / CSHA256 / CRIPEMD160.
    AffinePoint P{};
    BOOST_REQUIRE(ScalarMulG(k, P));
    const auto serp = SerpCompressed(P);
    std::array<unsigned char, 32> sha256_serp{};
    CSHA256().Write(serp.data(), serp.size()).Finalize(sha256_serp.data());
    std::array<unsigned char, 20> expected_h160{};
    CRIPEMD160().Write(sha256_serp.data(), sha256_serp.size()).Finalize(expected_h160.data());
    const auto ck = ComputeCk(k);

    // 1. Honest blinded round-trip.
    std::vector<uint32_t> blind_set;
    const auto t0 = std::chrono::steady_clock::now();
    const LeafStarkResult bl = ProveLeafStark(k, nbits, bind, /*blind=*/true, &blind_set);
    const auto t1 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(bl.built);
    BOOST_CHECK_EQUAL(bl.rows, 256u);
    BOOST_CHECK_EQUAL(bl.columns, LEAF_STARK_COLUMNS); // 2127
    BOOST_CHECK(bl.pub.hash160 == expected_h160);
    BOOST_CHECK_EQUAL(bl.pub.script_pubkey[0], 0x00);
    BOOST_CHECK_EQUAL(bl.pub.script_pubkey[1], 0x14);
    BOOST_CHECK(std::equal(expected_h160.begin(), expected_h160.end(), bl.pub.script_pubkey.begin() + 2));

    // |blind_set| == 2127 with zero skips.
    BOOST_CHECK_EQUAL(blind_set.size(), static_cast<size_t>(LEAF_STARK_COLUMNS));
    std::sort(blind_set.begin(), blind_set.end());
    for (uint32_t c = 0; c < LEAF_STARK_COLUMNS; ++c) BOOST_REQUIRE_EQUAL(blind_set[c], c);

    const auto tv0 = std::chrono::steady_clock::now();
    BOOST_CHECK(VerifyLeafStark(bl.proof, expected_h160, bind));
    const auto tv1 = std::chrono::steady_clock::now();

    LeafStarkPublicOutput extracted{};
    BOOST_REQUIRE(ExtractLeafStarkPublic(bl.proof, extracted));
    BOOST_CHECK(extracted.hash160 == expected_h160);
    BOOST_CHECK(extracted.script_pubkey == bl.pub.script_pubkey);

    // 2. Journal privacy content test: NO secret bytes anywhere in the serialized proof.
    auto contains = [](const std::vector<unsigned char>& hay, std::span<const unsigned char> needle) {
        return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
    };
    std::array<unsigned char, 32> px_be{}, py_be{};
    QSAVE::seedproof::secpspike::U256ToBytesBE(P.x, px_be.data());
    QSAVE::seedproof::secpspike::U256ToBytesBE(P.y, py_be.data());
    BOOST_CHECK(!contains(bl.proof, k));
    BOOST_CHECK(!contains(bl.proof, px_be));
    BOOST_CHECK(!contains(bl.proof, py_be));
    BOOST_CHECK(!contains(bl.proof, serp));
    BOOST_CHECK(!contains(bl.proof, sha256_serp));
    BOOST_CHECK(!contains(bl.proof, ck));

    // 3. Soundness negatives: wrong HASH160, wrong binding, serP splice, SHA->RIPEMD splice, high-deg R(X).
    {
        auto wrong_h160 = expected_h160;
        wrong_h160[0] ^= 0x01;
        BOOST_CHECK(!VerifyLeafStark(bl.proof, wrong_h160, bind));
    }
    {
        auto wrong_bind = bind;
        wrong_bind[0] ^= 0x01;
        BOOST_CHECK(!VerifyLeafStark(bl.proof, expected_h160, wrong_bind));
    }
    {
        const LeafStarkResult bad_serp = ProveLeafStark(k, nbits, bind, true, nullptr, /*tamper_serp=*/true);
        BOOST_REQUIRE(bad_serp.built);
        BOOST_CHECK(!VerifyLeafStark(bad_serp.proof, expected_h160, bind));
    }
    {
        const LeafStarkResult bad_sha = ProveLeafStark(k, nbits, bind, true, nullptr, false, /*tamper_sha_to_ripe=*/true);
        BOOST_REQUIRE(bad_sha.built);
        BOOST_CHECK(!VerifyLeafStark(bad_sha.proof, expected_h160, bind));
    }
    {
        const LeafStarkResult bad_rand = ProveLeafStark(k, nbits, bind, true, nullptr, false, false, /*tamper_rand_degree=*/true);
        BOOST_REQUIRE(bad_rand.built);
        BOOST_CHECK(!VerifyLeafStark(bad_rand.proof, expected_h160, bind));
    }

    const double prove_s = std::chrono::duration<double>(t1 - t0).count();
    const double verify_ms = std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    BOOST_TEST_MESSAGE("Leaf STARK (nbits=7, N=256, W=" << bl.columns << "): proof_bytes=" << bl.proof_bytes
                       << " prove=" << prove_s << "s verify=" << verify_ms << "ms (all 5 negatives + journal privacy PASSED)");
}

BOOST_AUTO_TEST_CASE(leaf_stark_255bit_measured)
{
    if (!std::getenv("QSAVE_LEAF_STARK_FULL")) {
        BOOST_TEST_MESSAGE("QSAVE_LEAF_STARK_FULL not set; skipping 255-bit (N=8192) leaf STARK measurement");
        return;
    }
    using namespace QSAVE::seedproof::leafbinding;
    using namespace QSAVE::seedproof::eccomplete;

    std::array<unsigned char, 32> k{};
    for (size_t i = 0; i < 32; ++i) k[i] = static_cast<unsigned char>(0x3A ^ (i * 11));
    k[0] &= 0x7F;
    std::array<unsigned char, 32> bind{};
    bind[0] = 0x77;

    AffinePoint P{};
    BOOST_REQUIRE(ScalarMulG(k, P));
    const auto serp = SerpCompressed(P);
    std::array<unsigned char, 32> sha256_serp{};
    CSHA256().Write(serp.data(), serp.size()).Finalize(sha256_serp.data());
    std::array<unsigned char, 20> expected_h160{};
    CRIPEMD160().Write(sha256_serp.data(), sha256_serp.size()).Finalize(expected_h160.data());

    const auto t0 = std::chrono::steady_clock::now();
    const LeafStarkResult bl = ProveLeafStark(k, 255, bind, /*blind=*/true);
    const auto t1 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(bl.built);
    BOOST_CHECK(bl.pub.hash160 == expected_h160);

    const auto tv0 = std::chrono::steady_clock::now();
    BOOST_CHECK(VerifyLeafStark(bl.proof, expected_h160, bind));
    const auto tv1 = std::chrono::steady_clock::now();

    const double prove_s = std::chrono::duration<double>(t1 - t0).count();
    const double verify_ms = std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    BOOST_TEST_MESSAGE("Leaf STARK MEASURED (nbits=255, N=8192, W=" << bl.columns << "): proof_bytes=" << bl.proof_bytes
                       << " prove=" << prove_s << "s verify=" << verify_ms << "ms");
}

BOOST_AUTO_TEST_SUITE_END()
