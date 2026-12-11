// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/seedproof_adapter.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <consensus/qsave/seedproof/unified_stark_engine.h>
#include <test/qsave_seedproof_dishonest_prover.h>
#include <test/data/bip341_wallet_vectors.json.h>
#include <univalue.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <script/script.h>
#include <span.h>
#include <hash.h>
#include <pubkey.h>
#include <addresstype.h>
#include <key_io.h>
#include <key.h>
#include <random.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <span>
#include <string>
#include <type_traits>
#include <unordered_set>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(qsave_unified_seed_stark_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(unified_engine_smoke_logup_and_tamper)
{
    using namespace QSAVE::seedproof::ustark;

    // Small synthetic AIR testing ALL engine features simultaneously:
    //   - W = 8 main columns, K = 2 Fe aux columns (LogUp 8-bit range check), N = 1024, R = 64
    //   - Public control column selActive (1 on rows 0..N-R-2, 0 on tail)
    //   - Degree-4 transition: nxt[j] = cur[j]^3 + cur[(j+1)%W] + 1 (times selActive -> deg 4)
    //   - LogUp lookup checking col 0 (values in 0..255) against table 0..255
    EngineParams P{};
    P.W = 8;
    P.K = 2; // aux[0] = h_lookup (1/(beta+v) - m/(beta+t)), aux[1] = running sum S
    P.logN = 10; // N = 1024
    P.logB = 7;  // blowup 128
    P.q = 12;
    P.grind = 12; // fast unit smoke
    P.L = 3;      // RemLen = 1024 >> 6 = 16
    P.R = 64;
    const size_t N = P.N();
    const size_t active_rows = N - P.R - 1; // 959

    // Build honest main trace: col 0 cycles 0..255 (looked up in table), col 1 = table multiplicity m[0..255],
    // cols 2..7 = simple deg-3 recurrence.
    std::vector<std::vector<Fp>> trace(P.W, std::vector<Fp>(N, Fp::Zero()));
    std::array<uint32_t, 256> mult{};
    for (size_t r = 0; r < active_rows; ++r) {
        const uint32_t v = static_cast<uint32_t>((r * 37 + 13) & 255u);
        trace[0][r] = Fp(v);
        mult[v]++;
    }
    for (size_t v = 0; v < 256; ++v) trace[1][v] = Fp(mult[v]);
    for (size_t j = 2; j < P.W; ++j) trace[j][0] = Fp(j + 1);
    for (size_t r = 0; r < active_rows; ++r) {
        for (size_t j = 2; j < P.W; ++j) {
            const Fp x = trace[j][r];
            trace[j][r + 1] = x * x * x + trace[(j + 1 < P.W) ? j + 1 : 2][r] + Fp(1);
        }
    }

    AirCallbacks air{};
    air.num_ctrl = 3; // [0]=selActive (0..active_rows-1), [1]=selTable (0..255), [2]=tableIdx (0..255)
    air.preamble = {'T', 'E', 'S', 'T', '1'};
    air.build_controls = [&](std::vector<std::vector<Fp>>& ctrl) {
        ctrl.assign(3, std::vector<Fp>(N, Fp::Zero()));
        for (size_t r = 0; r < active_rows; ++r) ctrl[0][r] = Fp::One();
        for (size_t r = 0; r < 256; ++r) { ctrl[1][r] = Fp::One(); ctrl[2][r] = Fp(r); }
    };
    air.build_aux = [&](const std::vector<std::vector<Fp>>& mt, const Fe& beta,
                        std::vector<std::vector<Fe>>& aux) -> bool {
        aux.assign(2, std::vector<Fe>(N, Fe::Zero()));
        Fe acc = Fe::Zero();
        for (size_t r = 0; r < active_rows; ++r) {
            const Fe d1 = (beta + Fe(mt[0][r])).Inv();
            Fe term = d1;
            if (r < 256) {
                const Fe d2 = (beta + Fe(Fp(r))).Inv();
                term = term - Fe(mt[1][r]) * d2;
            }
            aux[0][r] = term;
            aux[1][r] = acc;
            acc = acc + term;
        }
        aux[1][active_rows] = acc; // must equal 0!
        return acc.IsZero();
    };
    const Fp wN = Fp::RootOfUnity(N);
    const Fp g_end = wN.Pow(active_rows);
    air.eval_composition = [&](const Fe* cur, const Fe* nxt, const Fe* acur, const Fe* anxt,
                               const Fe* ctrl, const Fe& beta, const Fe& alpha,
                               const Fe& x, const Fe& zh_inv) -> Fe {
        std::vector<Fe> al(16);
        al[0] = alpha;
        for (size_t i = 1; i < al.size(); ++i) al[i] = al[i - 1] * alpha;
        const Fe selA = ctrl[0], selT = ctrl[1], tIdx = ctrl[2];
        Fe acc = Fe::Zero();
        size_t ai = 0;
        // Recurrence on cols 2..7 (deg 4 = selA * cur^3).
        for (size_t j = 2; j < P.W; ++j) {
            const Fe v = cur[j];
            const Fe n_ref = cur[(j + 1 < P.W) ? j + 1 : 2];
            acc = acc + al[ai++] * selA * (nxt[j] - v * v * v - n_ref - Fe::One());
        }
        // LogUp helper equation:
        //   (beta + cur[0]) * (beta + tIdx) * acur[0] == selA*(beta + tIdx) - selT*cur[1]*(beta + cur[0])
        //   Wait: deg is 3 (or 4 with selA), let's multiply by selA (which covers 0..255 too):
        //   selA * [ acur[0]*(beta+cur[0])*(beta+tIdx) - (beta+tIdx) + selT*cur[1]*(beta+cur[0]) ] == 0 (deg 4!)
        const Fe b0 = beta + cur[0];
        const Fe bt = beta + tIdx;
        acc = acc + al[ai++] * selA * (acur[0] * b0 * bt - bt + selT * cur[1] * b0);
        // LogUp running sum: selA * (anxt[1] - acur[1] - acur[0]) == 0 (deg 2).
        acc = acc + al[ai++] * selA * (anxt[1] - acur[1] - acur[0]);

        Fe res = acc * zh_inv;
        // Boundary: row 0: aux[1] == 0 and cols 2..7 == j+1; row active_rows: aux[1] == 0.
        const Fe d0_inv = (x - Fe::One()).Inv();
        const Fe de_inv = (x - Fe(g_end)).Inv();
        res = res + al[ai++] * acur[1] * d0_inv;
        res = res + al[ai++] * acur[1] * de_inv;
        for (size_t j = 2; j < P.W; ++j)
            res = res + al[ai++] * (cur[j] - Fe(Fp(j + 1))) * d0_inv;
        return res;
    };

    std::array<uint8_t, 32> seed{};
    seed[0] = 0x5A; seed[31] = 0xA5;

    // 1. Honest prove + verify.
    const ProveResult pr = ProveUnified(P, air, trace, seed);
    BOOST_REQUIRE_MESSAGE(pr.ok, "ProveUnified failed: " << pr.error);
    std::string why;
    BOOST_CHECK_MESSAGE(VerifyUnified(P, air, pr.proof, why), "VerifyUnified failed: " << why);

    // 2. Negative: corrupt witness (out-of-range lookup value 256 -> build_aux fails!).
    {
        auto bad_tr = trace;
        bad_tr[0][5] = Fp(256);
        const ProveResult bad_pr = ProveUnified(P, air, bad_tr, seed);
        BOOST_CHECK(!bad_pr.ok);
    }
    // 3. Negative: corrupt recurrence cell -> composition degree check refuses!
    {
        auto bad_tr = trace;
        bad_tr[2][10] = bad_tr[2][10] + Fp::One();
        const ProveResult bad_pr = ProveUnified(P, air, bad_tr, seed);
        BOOST_CHECK(!bad_pr.ok);
    }
    // 4. Negative: byte-flip mutations across the proof -> all rejected!
    for (size_t off : {size_t{0}, size_t{10}, pr.proof.size() / 4, pr.proof.size() / 2, pr.proof.size() - 1}) {
        auto mutated = pr.proof;
        mutated[off] ^= 0x01;
        std::string w;
        BOOST_CHECK_MESSAGE(!VerifyUnified(P, air, mutated, w), "mutation at " << off << " should reject");
    }
    // 5. Negative: wrong preamble -> rejected!
    {
        AirCallbacks bad_air = air;
        bad_air.preamble[0] ^= 0x01;
        std::string w;
        BOOST_CHECK(!VerifyUnified(P, bad_air, pr.proof, w));
    }

    BOOST_TEST_MESSAGE("Unified STARK engine smoke (W=8, K=2, N=1024): proof_bytes=" << pr.proof.size()
                       << " prove=" << pr.prove_seconds << "s (all negatives rejected)");
}

namespace {

//! 32 bytes from the operating system for one proof.
std::array<uint8_t, 32> FreshEntropy()
{
    std::array<uint8_t, 32> e;
    GetStrongRandBytes(e);
    return e;
}

std::array<uint8_t, 64> MakeTestSeed(uint8_t tag)
{
    std::array<uint8_t, 64> s{};
    for (size_t i = 0; i < 64; ++i) s[i] = static_cast<uint8_t>((i * 17 + tag * 31 + 0x5A) & 0xFF);
    return s;
}

//! header_core of a QD4 record as the QD4 record format lays it out: "QD4", version 1,
//! format_id, network_id, authority_profile 2, source_profile_id 1, then the locator as a
//! big-endian 64-bit number with source_family in bits 63-56, account in 55-40, change in 39,
//! item_index in 38-8 and revision in 7-0.
std::array<uint8_t, 16> MakeSpecHeaderCore(uint8_t family, uint8_t network_id, uint8_t format_id, uint16_t account,
                                           uint8_t change, uint32_t item_index, uint8_t revision)
{
    std::array<uint8_t, 16> h{};
    h[0] = 'Q'; h[1] = 'D'; h[2] = '4';
    h[3] = 0x01;      // version
    h[4] = format_id; // 0x41 single, 0x42 batch
    h[5] = network_id;
    h[6] = 0x02;      // authority_profile QD4-POK-v2
    h[7] = 0x01;      // source_profile_id QD4-BIP322-FULL-v1
    const uint64_t loc = (uint64_t{family} << 56) | (uint64_t{account} << 40) | (uint64_t{change & 1u} << 39) |
                         (uint64_t{item_index & 0x7FFFFFFFu} << 8) | uint64_t{revision};
    for (int i = 0; i < 8; ++i) h[8 + i] = static_cast<uint8_t>(loc >> (8 * (7 - i)));
    return h;
}

//! Single-leaf P2WPKH record, revision 0.
std::array<uint8_t, 16> MakeP2wpkhHeaderCore(uint8_t network_id, uint16_t account, uint8_t change, uint32_t item_index)
{
    return MakeSpecHeaderCore(0x02, network_id, 0x41, account, change, item_index, 0);
}

//! The same header for another source family (0 P2PKH, 1 P2SH-P2WPKH, 2 P2WPKH, 3 P2TR).
std::array<uint8_t, 16> MakeFamilyHeaderCore(uint8_t family, uint8_t network_id, uint16_t account, uint8_t change, uint32_t item_index)
{
    return MakeSpecHeaderCore(family, network_id, 0x41, account, change, item_index, 0);
}

std::array<uint8_t, 32> MakeTestPpih(uint8_t tag)
{
    std::array<uint8_t, 32> p{};
    for (size_t i = 0; i < 32; ++i) p[i] = static_cast<uint8_t>((i * 13 + tag + 7) & 0xFF);
    return p;
}

} // namespace

// The production prover and verifier take the
// statement, the proof or the entropy, and nothing else. A test switch added back to
// either signature stops this file from compiling.
static_assert(std::is_same_v<decltype(&QSAVE::seedproof::unified::VerifyUnifiedSeedStark),
                             bool (*)(std::span<const uint8_t>, const QSAVE::seedproof::unified::UnifiedSeedPublicInputs&, std::string&)>,
              "the production verifier takes no switch");
static_assert(std::is_same_v<decltype(&QSAVE::seedproof::unified::ProveUnifiedSeedStark),
                             QSAVE::seedproof::unified::UnifiedSeedProofResult (*)(std::span<const uint8_t>,
                                 const QSAVE::seedproof::unified::UnifiedSeedPublicInputs&, std::span<const uint8_t>)>,
              "the production prover takes no switch");

BOOST_AUTO_TEST_CASE(m3_design_b_clause2_e2e_and_join_tamper)
{
    using namespace QSAVE::seedproof::unified;

    const auto seed = MakeTestSeed(1);
    const auto hdr = MakeP2wpkhHeaderCore(/*network=*/0, /*account=*/0, /*change=*/0, /*item_index=*/0);
    const auto ppih = MakeTestPpih(0x42);

    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdr, /*leaf_index=*/0, /*spent_amount=*/12345678ULL, ppih, pub));

    // 1. Honest Design B Clause 2 end-to-end prove + verify (all 3 k*G ladders + 5 CKD + SHA-256 + RIPEMD-160).
    //    The Clause-2-only circuit is reached through the test-only interface: the
    //    production prover and verifier have no such switch.
    testonly::ProveVariant c2{};
    c2.clause2_only = true;
    c2.entropy = FreshEntropy();
    std::vector<QSAVE::stark::Fp> tail0;
    const auto res = testonly::ProveVariantCapture(seed, pub, c2, tail0);
    BOOST_REQUIRE_MESSAGE(res.ok, "ProveVariantCapture (Clause 2 only) failed: " << res.error);
    BOOST_CHECK_LE(res.proof_bytes, UNIFIED_MAX_PROOF_BYTES);

    const auto t0 = std::chrono::steady_clock::now();
    std::string why;
    BOOST_CHECK_MESSAGE(testonly::VerifyVariant(res.proof, pub, c2, why), "VerifyVariant (Clause 2 only) failed: " << why);
    const double ver_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    BOOST_TEST_MESSAGE("M3 Design B Clause 2 E2E: proof_bytes=" << res.proof_bytes
                       << " prove=" << res.prove_seconds << "s verify=" << ver_ms << "ms");

    // 1b. The same proof under the production verifier, which always
    //     checks the full statement: refused.
    {
        std::string w;
        BOOST_CHECK_MESSAGE(!VerifyUnifiedSeedStark(res.proof, pub, w), "the production verifier accepted a Clause-2-only proof");
        BOOST_TEST_MESSAGE("clause2_only_proof production_verifier=" << (w.empty() ? "?" : "rejected") << " why=" << w);
    }
    // 1c. Why the switch must not be in the production verifier: with it, a proof for
    //     public inputs that carry ANOTHER seed's Cx is accepted, because Cx is not checked.
    {
        UnifiedSeedPublicInputs other{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(MakeTestSeed(2), hdr, 0, 12345678ULL, ppih, other));
        UnifiedSeedPublicInputs wrong_cx = pub;
        wrong_cx.cx = other.cx;
        BOOST_REQUIRE(wrong_cx.cx != pub.cx);
        testonly::ProveVariant c2b{};
        c2b.clause2_only = true;
        c2b.entropy = FreshEntropy();
        std::vector<QSAVE::stark::Fp> t2;
        const auto r2 = testonly::ProveVariantCapture(seed, wrong_cx, c2b, t2);
        BOOST_REQUIRE_MESSAGE(r2.ok, r2.error);
        std::string w1, w2;
        const bool with_switch = testonly::VerifyVariant(r2.proof, wrong_cx, c2b, w1);
        const bool production = VerifyUnifiedSeedStark(r2.proof, wrong_cx, w2);
        BOOST_TEST_MESSAGE("wrong_cx_proof test_only_verifier_with_switch=" << (with_switch ? "accepted" : "rejected")
                           << " production_verifier=" << (production ? "ACCEPTED" : "rejected") << " why=" << w2);
        BOOST_CHECK(with_switch);
        BOOST_CHECK(!production);
        // and the production prover refuses to make a proof for those inputs at all
        BOOST_CHECK(!ProveUnifiedSeedStark(seed, wrong_cx, FreshEntropy()).ok);
    }

    // 2. Negative: wrong spent_script_pub_key (HASH160 flip) -> verifier rejects.
    {
        auto bad_pub = pub;
        bad_pub.spent_script_pub_key[2] ^= 0x01;
        std::string w;
        BOOST_CHECK(!testonly::VerifyVariant(res.proof, bad_pub, c2, w));
    }

    // 3. Negative: every internal Clause 2 register join tamper is caught by the check
    //    the prover runs on its own witness. The witness is changed here, by the test
    //    (the production prover has no argument that corrupts it).
    const auto L = testonly::GetForgeLayout();
    testonly::Trace honest;
    std::string twhy;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, twhy), twhy);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());
    auto checkTamperRefused = [&](const char* name, uint32_t col, uint32_t row, bool set256) {
        testonly::Trace T = honest;
        T[col][row] = set256 ? QSAVE::stark::Fp(256) : T[col][row] + QSAVE::stark::Fp::One();
        const size_t n = testonly::ListViolations(pub, T, 64).size();
        BOOST_TEST_MESSAGE("M3 tamper " << name << " violations=" << n);
        BOOST_CHECK_MESSAGE(n > 0, "Tamper '" << name << "' was NOT refused!");
    };
    checkTamperRefused("tamper_chain_handoff", L.col_bus_k, L.stage_ladder[2], false);
    checkTamperRefused("tamper_serp_handoff", L.col_bus_serp_x, L.stage_sha256_load, false);
    checkTamperRefused("tamper_sha_to_ripe", L.col_bus_c, L.stage_swap, false);
    checkTamperRefused("tamper_logup_byte", L.col_bytes, L.stage_ladder[2], true);
}

BOOST_AUTO_TEST_CASE(m4_journal_privacy_and_cross_spend_unlinkability)
{
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;

    const auto seed = MakeTestSeed(7);
    const auto hdrA = MakeP2wpkhHeaderCore(/*network=*/0, /*account=*/0, /*change=*/0, /*item_index=*/0);
    const auto hdrB = MakeP2wpkhHeaderCore(/*network=*/0, /*account=*/0, /*change=*/0, /*item_index=*/1);
    const auto ppihA = MakeTestPpih(0xA1);
    const auto ppihB = MakeTestPpih(0xB2);

    UnifiedSeedPublicInputs pubA{}, pubB{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdrA, 0, 50000000ULL, ppihA, pubA));
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdrB, 0, 25000000ULL, ppihB, pubB));

    // Prove both spends from the SAME wallet_seed.
    const auto resA = ProveUnifiedSeedStark(seed, pubA, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(resA.ok, "Prove A failed: " << resA.error);
    const auto resB = ProveUnifiedSeedStark(seed, pubB, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(resB.ok, "Prove B failed: " << resB.error);

    std::string why;
    BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(resA.proof, pubA, why), "Verify A failed: " << why);
    BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(resB.proof, pubB, why), "Verify B failed: " << why);

    // 1. Journal-privacy negative: collect EVERY secret intermediate of Spend A and assert
    //    NONE appear verbatim (nor any 8-byte slice) anywhere inside resA.proof!
    std::vector<std::vector<uint8_t>> secrets;
    secrets.emplace_back(seed.begin(), seed.end());

    // qd4_root = HMAC-SHA512("QD4/v1/root", seed)
    {
        static constexpr char kSalt[] = "QD4/v1/root";
        std::array<uint8_t, 64> qd4_root{};
        CHMAC_SHA512{reinterpret_cast<const unsigned char*>(kSalt), 11}.Write(seed.data(), 64).Finalize(qd4_root.data());
        secrets.emplace_back(qd4_root.begin(), qd4_root.end());
    }
    // authority_secret
    {
        qd4recon::AssetDescriptor desc{};
        desc.chain = "bitcoin"; desc.network_id = 0; desc.source_family = 0x02;
        desc.account = 0; desc.change = 0; desc.address_index = 0;
        desc.script_pub_key = pubA.spent_script_pub_key; desc.scope = 0;
        const auto ah = qd4recon::ComputeAssetHash(desc);
        const auto lc = qd4recon::ComputeLeafContext(hdrA, 0, ah);
        std::array<uint8_t, 32> auth_sec{};
        DeriveAuthoritySecret(seed, lc, auth_sec.data());
        secrets.emplace_back(auth_sec.begin(), auth_sec.end());
    }
    // BIP32 master + all 5 child keys & chain codes + all 3 compressed pubkeys + SHA256(serP_5)
    {
        const std::vector<PathElement> full_path = {
            {84, true}, {0, true}, {0, true}, {0, false}, {0, false}
        };
        for (size_t depth = 0; depth <= 5; ++depth) {
            Bip32Node node{};
            BOOST_REQUIRE(DeriveBip32Path(seed, std::span<const PathElement>(full_path.data(), depth), node));
            secrets.emplace_back(node.private_key, node.private_key + 32);
            secrets.emplace_back(node.chain_code, node.chain_code + 32);
            if (depth >= 3) {
                std::array<uint8_t, 33> serP{};
                BOOST_REQUIRE(CompressedPubKey(node.private_key, serP.data()));
                secrets.emplace_back(serP.begin(), serP.end());
                secrets.emplace_back(serP.begin() + 1, serP.end()); // x-coord
                if (depth == 5) {
                    std::array<uint8_t, 32> h256{};
                    CSHA256().Write(serP.data(), 33).Finalize(h256.data());
                    secrets.emplace_back(h256.begin(), h256.end());
                }
            }
        }
    }

    auto containsSubstr = [](const std::vector<uint8_t>& hay, const uint8_t* needle, size_t nlen) {
        return std::search(hay.begin(), hay.end(), needle, needle + nlen) != hay.end();
    };
    size_t checked_slices = 0;
    for (const auto& sec : secrets) {
        BOOST_CHECK_MESSAGE(!containsSubstr(resA.proof, sec.data(), sec.size()),
                            "SECRET LEAKED verbatim in proof (len=" << sec.size() << ")");
        // Also check every 8-byte aligned chunk of every secret!
        for (size_t off = 0; off + 8 <= sec.size(); off += 8) {
            BOOST_CHECK_MESSAGE(!containsSubstr(resA.proof, sec.data() + off, 8),
                                "8-byte secret slice leaked in proof!");
            ++checked_slices;
        }
    }

    // 2. Cross-spend unlinkability: Spend A (m/84'/0'/0'/0/0) and Spend B (m/84'/0'/0'/0/1)
    //    from the SAME seed must share ZERO identifying values in public outputs or proof bytes.
    BOOST_CHECK(pubA.cx != pubB.cx);
    BOOST_CHECK(pubA.spent_script_pub_key != pubB.spent_script_pub_key);
    // Trace/aux/comp Merkle roots (at offsets 12..108) must be completely distinct.
    BOOST_CHECK(std::memcmp(resA.proof.data() + 12, resB.proof.data() + 12, 32) != 0);
    BOOST_CHECK(std::memcmp(resA.proof.data() + 44, resB.proof.data() + 44, 32) != 0);
    BOOST_CHECK(std::memcmp(resA.proof.data() + 76, resB.proof.data() + 76, 32) != 0);
    // No shared 16-byte window anywhere after the 4-byte magic header!
    std::unordered_set<std::string> windowsA;
    for (size_t i = 4; i + 16 <= resA.proof.size(); i += 8) {
        windowsA.emplace(reinterpret_cast<const char*>(resA.proof.data() + i), 16);
    }
    size_t collisions = 0;
    for (size_t i = 4; i + 16 <= resB.proof.size(); ++i) {
        if (windowsA.count(std::string(reinterpret_cast<const char*>(resB.proof.data() + i), 16))) {
            ++collisions;
        }
    }
    BOOST_CHECK_EQUAL(collisions, 0u);

    BOOST_TEST_MESSAGE("M4 Journal privacy (" << secrets.size() << " secrets, " << checked_slices
                       << " 8-byte slices: 0 leaks) + cross-spend unlinkability (0 shared 16B windows, "
                       << "proofA=" << resA.proof_bytes << "B, proofB=" << resB.proof_bytes << "B): PASS");
}

BOOST_AUTO_TEST_CASE(m5_full_3clause_and_bip_bindings_negatives)
{
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;

    const auto seed_honest = MakeTestSeed(0x11);
    const auto seed_foreign = MakeTestSeed(0x99);
    const auto hdr = MakeP2wpkhHeaderCore(/*network=*/0, /*account=*/0, /*change=*/0, /*item_index=*/3);
    const auto ppih = MakeTestPpih(0x55);

    UnifiedSeedPublicInputs pub{}, pub_foreign{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed_honest, hdr, 0, 99999999ULL, ppih, pub));
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed_foreign, hdr, 0, 99999999ULL, ppih, pub_foreign));

    // 1. Honest full 3-clause proof (Clause 1 HKDF+Poseidon Cx + Clause 2 + Clause 3 PPIH).
    const auto res = ProveUnifiedSeedStark(seed_honest, pub, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(res.ok, "M5 honest prove failed: " << res.error);
    BOOST_CHECK_LE(res.proof_bytes, UNIFIED_MAX_PROOF_BYTES);
    std::string why;
    BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(res.proof, pub, why), "M5 honest verify failed: " << why);

    // 2. Foreign-seed-with-victim-script: attacker's Cx + victim's scriptPubKey -> refused by prover & rejected by verifier.
    {
        UnifiedSeedPublicInputs hybrid = pub;
        hybrid.cx = pub_foreign.cx; // Clause 1 from attacker, Clause 2 from victim
        const auto bad_prover = ProveUnifiedSeedStark(seed_foreign, hybrid, FreshEntropy());
        BOOST_CHECK_MESSAGE(!bad_prover.ok, "Foreign-seed hybrid must be refused by prover");
        const auto bad_prover2 = ProveUnifiedSeedStark(seed_honest, hybrid, FreshEntropy());
        BOOST_CHECK_MESSAGE(!bad_prover2.ok, "Honest-seed with foreign Cx must be refused by prover");
        std::string w;
        BOOST_CHECK(!VerifyUnifiedSeedStark(res.proof, hybrid, w));
    }

    // 3. Internal Clause 1 & "one seed" register tamper tests. The witness is changed by
    //    the test; the production prover has no argument that corrupts it or that skips
    //    its own check.
    {
        const auto L = testonly::GetForgeLayout();
        testonly::Trace honest;
        std::string twhy;
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed_honest, pub, testonly::WitnessFaults{}, honest, twhy), twhy);
        BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());
        //    3a. tamper_cx_handoff (HMAC1 -> Poseidon): the prover's own check refuses it.
        {
            testonly::Trace T = honest;
            T[L.col_p_st][L.stage_poseidon] = T[L.col_p_st][L.stage_poseidon] + QSAVE::stark::Fp::One();
            BOOST_CHECK(!testonly::ListViolations(pub, T, 64).empty());
        }
        //    3b. tamper_seed_handoff (Clause 1 -> Clause 2 BUS_SEED): refused by the prover's
        //        own check, AND, with that check left out, no accepted proof comes of it.
        {
            testonly::Trace T = honest;
            T[L.col_bus_seed][L.stage_hmac2] = T[L.col_bus_seed][L.stage_hmac2] + QSAVE::stark::Fp::One();
            BOOST_CHECK(!testonly::ListViolations(pub, T, 64).empty());
            const auto stark_rej = testonly::ProveFromTrace(seed_honest, pub, std::move(T));
            std::string w;
            const bool accepted = stark_rej.ok && VerifyUnifiedSeedStark(stark_rej.proof, pub, w);
            BOOST_CHECK_MESSAGE(!accepted, "a proof from a witness with the seed hand-over changed was accepted!");
        }
    }

    // 4. All 5 BIP public-input bindings (every mutation must be rejected by VerifyUnifiedSeedStark):
    auto expectReject = [&](const char* name, auto mutator) {
        UnifiedSeedPublicInputs bad = pub;
        mutator(bad);
        std::string w;
        BOOST_CHECK_MESSAGE(!VerifyUnifiedSeedStark(res.proof, bad, w),
                            "Verifier failed to reject BIP binding violation: " << name);
    };
    expectReject("wrong_cx_bit", [](UnifiedSeedPublicInputs& p) { p.cx[0] ^= 0x01; });
    expectReject("non_canonical_cx", [](UnifiedSeedPublicInputs& p) { std::memset(p.cx.data(), 0xFF, 8); });
    expectReject("superseded_profile_0x01", [](UnifiedSeedPublicInputs& p) { p.qd4_header_core[6] = 0x01; });
    expectReject("wrong_qd4_magic", [](UnifiedSeedPublicInputs& p) { p.qd4_header_core[0] = 'X'; });
    expectReject("wrong_locator_item_index", [](UnifiedSeedPublicInputs& p) { p.qd4_header_core[12] ^= 0x01; });
    expectReject("wrong_leaf_index_single", [](UnifiedSeedPublicInputs& p) { p.leaf_index = 1; });
    expectReject("wrong_ppih_tx_substitution", [](UnifiedSeedPublicInputs& p) { p.ppih[0] ^= 0x80; });
    expectReject("zero_ppih", [](UnifiedSeedPublicInputs& p) { p.ppih.fill(0); });
    expectReject("wrong_spent_amount", [](UnifiedSeedPublicInputs& p) { p.spent_amount += 1; });
    expectReject("wrong_source_family", [](UnifiedSeedPublicInputs& p) { p.source_family = SourceFamily::P2PKH; });
    expectReject("wrong_spent_spk_hash160", [](UnifiedSeedPublicInputs& p) { p.spent_script_pub_key[2] ^= 0x01; });
    expectReject("non_canonical_spk_len", [](UnifiedSeedPublicInputs& p) { p.spent_script_pub_key.push_back(0x00); });

    BOOST_TEST_MESSAGE("M5 Full 3-clause proof (" << res.proof_bytes << " B, prove=" << res.prove_seconds
                       << "s) + foreign-seed + STARK-level tamper_seed_handoff + 12 BIP binding negatives: PASS");
}

BOOST_AUTO_TEST_CASE(m6_size_target_and_44_mutations)
{
    using namespace QSAVE::seedproof::unified;

    const auto seed = MakeTestSeed(0x66);
    // Exercise batch format 0x42 with leaf_index = 5 (item_index=1 -> addr_idx = 64 + 5 = 69).
    auto hdr = MakeP2wpkhHeaderCore(/*network=*/0, /*account=*/0, /*change=*/0, /*item_index=*/1);
    hdr[4] = 0x42; // batch format
    const auto ppih = MakeTestPpih(0x66);

    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdr, /*leaf_index=*/5, /*spent_amount=*/42000000ULL, ppih, pub));

    const auto res = ProveUnifiedSeedStark(seed, pub, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(res.ok, "M6 prove failed: " << res.error);
    BOOST_CHECK_LE(res.width + 3 * res.aux_width, 650u);
    BOOST_CHECK_LE(res.rows, 131072u);
    BOOST_CHECK_LE(res.proof_bytes, UNIFIED_MAX_PROOF_BYTES);

    const auto t0 = std::chrono::steady_clock::now();
    std::string why;
    BOOST_REQUIRE_MESSAGE(VerifyUnifiedSeedStark(res.proof, pub, why), "M6 verify failed: " << why);
    const double ver_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    // 44-mutation suite: 40 byte-flips across every proof section + 2 truncations + 2 extensions.
    size_t accepted = 0;
    const size_t sz = res.proof.size();
    // Section offsets of the serialized proof (unified_stark_engine.cpp, in order):
    // magic 4 | trace root 32 | aux root 32 | composition root 32 | out-of-domain values
    // (2W + 2K + 5) * 24 | 5 FRI roots | 64 * 24 remainder | 8 nonce | openings and paths.
    const size_t ood0 = 100, ood_len = (2 * res.width + 2 * res.aux_width + 5) * 24;
    const size_t fri0 = ood0 + ood_len, rem0 = fri0 + 5 * 32, nonce0 = rem0 + 64 * 24, open0 = nonce0 + 8;
    BOOST_REQUIRE_LT(open0 + 1024, sz);
    std::vector<size_t> offsets = {
        0, 3,                                       // magic
        4, 35,                                      // trace root
        36, 67,                                     // aux root
        68, 99,                                     // composition root
        ood0, ood0 + ood_len / 2, fri0 - 1,         // out-of-domain values
        fri0, fri0 + 32, fri0 + 64, fri0 + 96, fri0 + 159, // FRI roots
        rem0, nonce0 - 1,                           // FRI remainder
        nonce0, nonce0 + 7,                         // grinding nonce
    };
    BOOST_REQUIRE_EQUAL(offsets.size(), 20u);
    while (offsets.size() < 40) {                   // 20 more, spread over the openings and paths
        const size_t k = offsets.size() - 20;
        offsets.push_back(std::min(open0 + (k * (sz - open0)) / 20, sz - 1));
    }
    for (size_t off : offsets) {
        auto m = res.proof;
        m[off] ^= 0x01;
        std::string w;
        if (VerifyUnifiedSeedStark(m, pub, w)) ++accepted;
    }
    // 2 truncations
    for (size_t new_len : {sz - 1, sz / 2}) {
        std::vector<uint8_t> m(res.proof.begin(), res.proof.begin() + static_cast<ptrdiff_t>(new_len));
        std::string w;
        if (VerifyUnifiedSeedStark(m, pub, w)) ++accepted;
    }
    // 2 extensions
    for (size_t extra : {size_t{1}, size_t{32}}) {
        auto m = res.proof;
        m.insert(m.end(), extra, 0x00);
        std::string w;
        if (VerifyUnifiedSeedStark(m, pub, w)) ++accepted;
    }
    BOOST_CHECK_EQUAL(accepted, 0u);
    // The proof is carried as witness data, 1 weight unit per byte, with the 20-byte wire prefix.
    BOOST_CHECK_LE(res.proof_bytes + 20, 400000u);

    BOOST_TEST_MESSAGE("M6 Size & 44-Mutation Hardening (batch 0x42 leaf=5): "
                       << "W_total=" << (res.width + 3 * res.aux_width) << " (<=650), N=" << res.rows
                       << " (<=2^17), proof_bytes=" << res.proof_bytes << " B (cap " << UNIFIED_MAX_PROOF_BYTES
                       << " B), weight_as_witness=" << (res.proof_bytes + 20) << " WU (limit 400000), prove="
                       << res.prove_seconds << "s, verify=" << ver_ms << "ms, mutations_accepted="
                       << accepted << "/44: PASS");
}

// The positive path off mainnet. A record made for testnet, signet and
// regtest (QD4 network_id 1, 2, 3) is proved and is accepted by the verifier bound
// to that network, and refused by the verifier of every other network. The shape
// id is the hash of a name carrying the proof format byte.
BOOST_AUTO_TEST_CASE(m8_network_byte_positive_paths)
{
    using namespace QSAVE;
    using namespace QSAVE::seedproof::unified;

    {
        const std::string tag = "QSAVE/v1/seedproof-shape/qsp" +
                                std::to_string(static_cast<unsigned>(QSAVE::seedproof::ustark::USTARK_MAGIC[3])) + "-p2wpkh-n16";
        HashWriter hasher{TaggedHash(tag)};
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH() == hasher.GetSHA256());
        HashWriter old{TaggedHash("QSAVE/v1/seedproof-shape/qsp1-p2wpkh-n16")};
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH() != old.GetSHA256());
        BOOST_CHECK_EQUAL(static_cast<unsigned>(QSAVE::seedproof::ustark::USTARK_MAGIC[3]), 9u);
        // The verifier id carries the same format byte, so the id of the
        // constraint system under an earlier format byte is not the id of this one.
        const std::string vtag = "QSAVE/v1/stark-verifier-id/qsp" +
                                 std::to_string(static_cast<unsigned>(QSAVE::seedproof::ustark::USTARK_MAGIC[3])) + "-p2wpkh-seedproof-v1";
        HashWriter vh{TaggedHash(vtag)};
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId() == vh.GetSHA256());
        for (const char* stale : {"qsp1", "qsp4", "qsp5", "qsp6", "qsp7", "qsp8"}) {
            HashWriter oh{TaggedHash(std::string("QSAVE/v1/stark-verifier-id/") + stale + "-p2wpkh-seedproof-v1")};
            BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofVerifierId() != oh.GetSHA256());
        }
    }

    struct Net { ChainType chain; uint8_t id; const char* name; };
    const Net nets[] = {{ChainType::TESTNET, 0x01, "testnet"}, {ChainType::SIGNET, 0x02, "signet"}, {ChainType::REGTEST, 0x03, "regtest"}};
    for (const Net& n : nets) {
        BOOST_REQUIRE_EQUAL(Qd4NetworkIdForChain(n.chain), n.id);
        const auto seed = MakeTestSeed(static_cast<uint8_t>(0x80 + n.id));
        const auto hdr = MakeP2wpkhHeaderCore(n.id, /*account=*/0, /*change=*/0, /*item_index=*/2);
        uint256 raw_ppih;
        std::memset(raw_ppih.begin(), 0x60 + n.id, 32);
        const uint256 bound_ppih = SeedProofBindingDigest(raw_ppih);
        std::array<uint8_t, 32> ppih_arr{};
        std::memcpy(ppih_arr.data(), bound_ppih.begin(), 32);

        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE_MESSAGE(BuildUnifiedPublicInputs(seed, hdr, 0, 4242ULL, ppih_arr, pub), n.name);
        const auto res = ProveUnifiedSeedStark(seed, pub, FreshEntropy());
        BOOST_REQUIRE_MESSAGE(res.ok, n.name << " prove failed: " << res.error);

        const std::vector<unsigned char> wire = WrapUnifiedProofForConsensus(hdr, 0, res.proof);
        BOOST_REQUIRE_EQUAL(wire[5], n.id);
        uint256 cx_u256;
        std::memcpy(cx_u256.begin(), pub.cx.data(), 32);
        std::vector<unsigned char> spk(pub.spent_script_pub_key.begin(), pub.spent_script_pub_key.end());
        QSAVEProofVerifyInputs inputs;
        inputs.proof_bytes = &wire;
        inputs.proof_public_inputs_hash = raw_ppih;
        inputs.spent_scriptpubkeys = {spk};
        inputs.spent_amounts = {static_cast<CAmount>(pub.spent_amount)};
        inputs.expected_commitments = {cx_u256};
        inputs.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};

        unsigned accepted = 0, refused = 0;
        for (uint8_t v = 0; v <= 3; ++v) {
            const QSAVEUnifiedSeedProofVerifier verifier(v);
            const bool ok = verifier.Verify(inputs);
            if (v == n.id) BOOST_CHECK_MESSAGE(ok, n.name << " record refused by its own network's verifier");
            else BOOST_CHECK_MESSAGE(!ok, n.name << " record accepted by the verifier of network " << static_cast<unsigned>(v));
            if (ok) ++accepted; else ++refused;
        }
        if (n.chain == ChainType::TESTNET) {
            const QSAVEUnifiedSeedProofVerifier t4(Qd4NetworkIdForChain(ChainType::TESTNET4));
            BOOST_CHECK_MESSAGE(t4.Verify(inputs), "testnet record refused on testnet4 (same QD4 network id)");
        }
        BOOST_TEST_MESSAGE("M8 network " << n.name << " (id " << static_cast<unsigned>(n.id) << "): wire_bytes=" << wire.size()
                           << " accepted_by=" << accepted << " refused_by=" << refused << " prove_s=" << res.prove_seconds);
    }
}

BOOST_AUTO_TEST_CASE(m7_consensus_node_verifier_adapter)
{
    using namespace QSAVE;
    using namespace QSAVE::seedproof::unified;

    // The test record is a mainnet record (QD4 network_id 0x00).
    const QSAVEUnifiedSeedProofVerifier verifier(Qd4NetworkIdForChain(ChainType::MAIN));
    BOOST_CHECK_EQUAL(Qd4NetworkIdForChain(ChainType::MAIN), 0x00);
    BOOST_CHECK_EQUAL(Qd4NetworkIdForChain(ChainType::TESTNET), 0x01);
    BOOST_CHECK_EQUAL(Qd4NetworkIdForChain(ChainType::TESTNET4), 0x01);
    BOOST_CHECK_EQUAL(Qd4NetworkIdForChain(ChainType::SIGNET), 0x02);
    BOOST_CHECK_EQUAL(Qd4NetworkIdForChain(ChainType::REGTEST), 0x03);
    const auto modes = verifier.SupportedAuthModes();
    BOOST_REQUIRE_EQUAL(modes.size(), 1u);
    BOOST_CHECK(modes[0] == AuthMode::HD_WALLET_ROOT);

    const auto seed = MakeTestSeed(0x77);
    const auto hdr = MakeP2wpkhHeaderCore(/*network=*/0, /*account=*/0, /*change=*/0, /*item_index=*/0);
    uint256 raw_ppih;
    std::memset(raw_ppih.begin(), 0x7A, 32);
    const uint256 bound_ppih = SeedProofBindingDigest(raw_ppih);
    std::array<uint8_t, 32> ppih_arr{};
    std::memcpy(ppih_arr.data(), bound_ppih.begin(), 32);

    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdr, 0, 77777777ULL, ppih_arr, pub));
    const auto res = ProveUnifiedSeedStark(seed, pub, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(res.ok, "M7 prove failed: " << res.error);

    const std::vector<unsigned char> wire = WrapUnifiedProofForConsensus(hdr, 0, res.proof);
    uint256 cx_u256;
    std::memcpy(cx_u256.begin(), pub.cx.data(), 32);
    std::vector<unsigned char> spk(pub.spent_script_pub_key.begin(), pub.spent_script_pub_key.end());

    QSAVEProofVerifyInputs inputs;
    inputs.proof_bytes = &wire;
    inputs.proof_public_inputs_hash = raw_ppih;
    inputs.spent_scriptpubkeys = {spk};
    inputs.spent_amounts = {static_cast<CAmount>(pub.spent_amount)};
    inputs.expected_commitments = {cx_u256};
    inputs.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};

    const auto t0 = std::chrono::steady_clock::now();
    BOOST_CHECK(verifier.Verify(inputs));
    const double ver_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    // The same record, valid as a proof, is refused by a node on any other
    // chain, and a record whose network byte is changed is refused on its own chain.
    for (ChainType other : {ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST}) {
        const QSAVEUnifiedSeedProofVerifier other_chain(Qd4NetworkIdForChain(other));
        BOOST_CHECK_MESSAGE(!other_chain.Verify(inputs),
                            "mainnet record accepted by a verifier for " << ChainTypeToString(other));
    }
    {
        std::vector<unsigned char> wire_net = wire;
        wire_net[5] = 0x03; // claims regtest; the proof was made for the mainnet header
        auto bad = inputs; bad.proof_bytes = &wire_net;
        BOOST_CHECK(!verifier.Verify(bad));
        const QSAVEUnifiedSeedProofVerifier regtest(Qd4NetworkIdForChain(ChainType::REGTEST));
        BOOST_CHECK(!regtest.Verify(bad));
    }

    // Consensus adapter negatives (all fail-closed):
    {
        auto bad = inputs; bad.auth_modes = {static_cast<int>(AuthMode::SCRIPT_POLICY_ROOT)};
        BOOST_CHECK(!verifier.Verify(bad));
    }
    {
        auto bad = inputs; bad.auth_modes = {static_cast<int>(AuthMode::ACCOUNT_ROOT)};
        BOOST_CHECK(!verifier.Verify(bad));
    }
    {
        auto bad = inputs; bad.expected_commitments[0].begin()[0] ^= 0x01;
        BOOST_CHECK(!verifier.Verify(bad));
    }
    {
        auto bad = inputs; bad.proof_public_inputs_hash.begin()[0] ^= 0x01;
        BOOST_CHECK(!verifier.Verify(bad));
    }
    {
        auto bad = inputs; bad.spent_amounts[0] += 1;
        BOOST_CHECK(!verifier.Verify(bad));
    }
    {
        auto bad = inputs;
        std::vector<unsigned char> spk_bad(pub.spent_script_pub_key.begin(), pub.spent_script_pub_key.end());
        spk_bad[2] ^= 0x01;
        bad.spent_scriptpubkeys = {spk_bad};
        BOOST_CHECK(!verifier.Verify(bad));
    }
    {
        auto bad = inputs;
        std::vector<unsigned char> huge(QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES + UNIFIED_MAX_PROOF_BYTES + 1, 0);
        bad.proof_bytes = &huge;
        BOOST_CHECK(!verifier.Verify(bad));
    }
    {
        auto bad = inputs;
        bad.spent_scriptpubkeys.push_back(spk);
        bad.spent_amounts.push_back(inputs.spent_amounts[0]);
        bad.expected_commitments.push_back(cx_u256);
        bad.auth_modes.push_back(inputs.auth_modes[0]);
        BOOST_CHECK(!verifier.Verify(bad));
    }

    BOOST_TEST_MESSAGE("M7 Consensus Node Verifier (QSAVEUnifiedSeedProofVerifier): wire_bytes="
                       << wire.size() << " B, verify=" << ver_ms << "ms, 8/8 adapter negatives rejected: PASS");
}

// P2PKH (source family 0x00, BIP44 path m/44'/coin'/account'/change/index).
// The circuit is the one of P2WPKH; the family changes the purpose word of the first
// derivation step, the leaf context, the script shape at the boundary, the first bytes
// of the transcript and the shape id.
//   1. The script the builder reaches equals the one Bitcoin Core's own BIP32 and script
//      code reach for m/44'/0'/account'/change/index (an independent derivation).
//   2. An honest proof verifies, through the verifier and through the node adapter.
//   3. Cross-family negatives, as m8 does for networks: a proof for one family is refused
//      for the other, and for the same key hash under the other script shape; the node
//      adapter refuses it when the spent script has the other shape, and when the
//      descriptor names the other family's shape id.
BOOST_AUTO_TEST_CASE(f1_p2pkh_end_to_end_and_cross_family)
{
    using namespace QSAVE;
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;

    const auto seed = MakeTestSeed(0x44);
    const uint16_t account = 1;
    const uint8_t change = 1;
    const uint32_t index = 7;
    const auto hdr_pkh = MakeFamilyHeaderCore(0x00, /*network=*/0, account, change, index);
    const auto hdr_wpkh = MakeFamilyHeaderCore(0x02, /*network=*/0, account, change, index);
    uint256 raw_ppih;
    std::memset(raw_ppih.begin(), 0x4B, 32);
    const uint256 bound_ppih = SeedProofBindingDigest(raw_ppih);
    std::array<uint8_t, 32> ppih{};
    std::memcpy(ppih.data(), bound_ppih.begin(), 32);

    UnifiedSeedPublicInputs pub_pkh{}, pub_wpkh{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdr_pkh, 0, 123456ULL, ppih, pub_pkh));
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, hdr_wpkh, 0, 123456ULL, ppih, pub_wpkh));
    BOOST_CHECK(pub_pkh.source_family == SourceFamily::P2PKH);
    BOOST_CHECK(pub_wpkh.source_family == SourceFamily::P2WPKH);

    // 1. Independent derivation with Bitcoin Core's BIP32 and script code. The position is
    //    read back from the locator with the specification's bit layout (section 9), since
    //    that, and not the arguments of the header helper, is what the record says.
    qd4recon::HdLocator loc{};
    BOOST_REQUIRE(qd4recon::ParseHdLocator(hdr_pkh, loc));
    BOOST_REQUIRE_EQUAL(loc.source_family, 0u);
    BOOST_TEST_MESSAGE("F1 locator account=" << loc.account << " change=" << static_cast<unsigned>(loc.change) << " item_index=" << loc.item_index);
    auto core_key_hash = [&](uint32_t purpose) {
        CExtKey k;
        k.SetSeed(MakeByteSpan(seed));
        for (uint32_t step : {0x80000000u | purpose, 0x80000000u | 0u, 0x80000000u | uint32_t{loc.account}, uint32_t{loc.change}, uint32_t{loc.item_index}}) {
            CExtKey child;
            BOOST_REQUIRE(k.Derive(child, step));
            k = child;
        }
        return k.key.GetPubKey().GetID();
    };
    const CScript core_pkh = GetScriptForDestination(PKHash(core_key_hash(44)));
    const CScript core_wpkh = GetScriptForDestination(WitnessV0KeyHash(core_key_hash(84)));
    BOOST_CHECK(std::vector<uint8_t>(core_pkh.begin(), core_pkh.end()) == pub_pkh.spent_script_pub_key);
    BOOST_CHECK(std::vector<uint8_t>(core_wpkh.begin(), core_wpkh.end()) == pub_wpkh.spent_script_pub_key);
    BOOST_CHECK_EQUAL(pub_pkh.spent_script_pub_key.size(), 25u);

    // Shape ids: one per family, both carrying the format byte.
    {
        const std::string tag = "QSAVE/v1/seedproof-shape/qsp" +
                                std::to_string(static_cast<unsigned>(QSAVE::seedproof::ustark::USTARK_MAGIC[3])) + "-p2pkh-n16";
        HashWriter hasher{TaggedHash(tag)};
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH() == hasher.GetSHA256());
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH() != QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH());
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(SourceFamily::P2PKH) == &QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH());
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(SourceFamily::P2WPKH) == &QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH());
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(SourceFamily::P2SH_P2WPKH) == &QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2SH_P2WPKH());
        // PROVISIONAL: P2TR has a shape of its own (test t1 below).
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(SourceFamily::P2TR_KEY_PATH) == &QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2TR());
    }

    // 2. Honest proofs for both families.
    const auto t0 = std::chrono::steady_clock::now();
    const auto res_pkh = ProveUnifiedSeedStark(seed, pub_pkh, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(res_pkh.ok, "P2PKH prove failed: " << res_pkh.error);
    const auto res_wpkh = ProveUnifiedSeedStark(seed, pub_wpkh, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(res_wpkh.ok, "P2WPKH prove failed: " << res_wpkh.error);
    (void)t0;
    std::string why;
    const auto v0 = std::chrono::steady_clock::now();
    BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(res_pkh.proof, pub_pkh, why), "P2PKH verify failed: " << why);
    const double ver_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - v0).count();
    BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(res_wpkh.proof, pub_wpkh, why), "P2WPKH verify failed: " << why);
    BOOST_CHECK_LE(res_pkh.proof_bytes, UNIFIED_MAX_PROOF_BYTES);

    // 3a. Cross-family through the verifier.
    unsigned refused = 0, tried = 0;
    auto expect_refused = [&](const char* name, const std::vector<uint8_t>& proof, const UnifiedSeedPublicInputs& p) {
        std::string w;
        const bool ok = VerifyUnifiedSeedStark(proof, p, w);
        ++tried;
        if (!ok) ++refused;
        BOOST_CHECK_MESSAGE(!ok, name << ": ACCEPTED");
        BOOST_TEST_MESSAGE("F1 cross_family " << name << " verifier=" << (ok ? "ACCEPTED" : "rejected") << " why=" << w);
    };
    expect_refused("p2pkh_proof_under_p2wpkh_statement", res_pkh.proof, pub_wpkh);
    expect_refused("p2wpkh_proof_under_p2pkh_statement", res_wpkh.proof, pub_pkh);
    {
        // The same key hash under the other script shape, family field left as it was.
        UnifiedSeedPublicInputs p = pub_pkh;
        p.spent_script_pub_key.assign({0x00, 0x14});
        p.spent_script_pub_key.insert(p.spent_script_pub_key.end(), pub_pkh.spent_script_pub_key.begin() + 3, pub_pkh.spent_script_pub_key.begin() + 23);
        expect_refused("p2pkh_proof_same_hash_in_p2wpkh_script_family_field_unchanged", res_pkh.proof, p);
        // ... with the family field changed and the locator left: the two disagree.
        p.source_family = SourceFamily::P2WPKH;
        expect_refused("p2pkh_proof_same_hash_in_p2wpkh_script_locator_unchanged", res_pkh.proof, p);
        // ... with the locator changed too: a well-formed P2WPKH statement for that hash.
        p.qd4_header_core = hdr_wpkh;
        expect_refused("p2pkh_proof_same_hash_as_p2wpkh_statement", res_pkh.proof, p);
    }
    {
        UnifiedSeedPublicInputs p = pub_wpkh;
        p.spent_script_pub_key.assign({0x76, 0xa9, 0x14});
        p.spent_script_pub_key.insert(p.spent_script_pub_key.end(), pub_wpkh.spent_script_pub_key.begin() + 2, pub_wpkh.spent_script_pub_key.begin() + 22);
        p.spent_script_pub_key.push_back(0x88);
        p.spent_script_pub_key.push_back(0xac);
        expect_refused("p2wpkh_proof_same_hash_in_p2pkh_script_family_field_unchanged", res_wpkh.proof, p);
        p.source_family = SourceFamily::P2PKH;
        expect_refused("p2wpkh_proof_same_hash_in_p2pkh_script_locator_unchanged", res_wpkh.proof, p);
        p.qd4_header_core = hdr_pkh;
        expect_refused("p2wpkh_proof_same_hash_as_p2pkh_statement", res_wpkh.proof, p);
    }
    // Malformed P2PKH scripts.
    for (int which = 0; which < 5; ++which) {
        UnifiedSeedPublicInputs p = pub_pkh;
        const char* name = "";
        switch (which) {
        case 0: p.spent_script_pub_key[0] = 0x77; name = "p2pkh_script_wrong_op_dup"; break;
        case 1: p.spent_script_pub_key[23] = 0x87; name = "p2pkh_script_op_equal_for_equalverify"; break;
        case 2: p.spent_script_pub_key[24] = 0xad; name = "p2pkh_script_wrong_checksig"; break;
        case 3: p.spent_script_pub_key.push_back(0x61); name = "p2pkh_script_trailing_byte"; break;
        case 4: p.spent_script_pub_key[5] ^= 0x01; name = "p2pkh_script_wrong_hash_bit"; break;
        }
        expect_refused(name, res_pkh.proof, p);
    }
    // Families with no circuit (PROVISIONAL: 0x03 P2TR has one; see test t1).
    for (uint8_t fam : {uint8_t{0x04}, uint8_t{0xff}}) {
        UnifiedSeedPublicInputs built{};
        BOOST_CHECK_MESSAGE(!BuildUnifiedPublicInputs(seed, MakeFamilyHeaderCore(fam, 0, account, change, index), 0, 123456ULL, ppih, built),
                            "public inputs were built for family " << static_cast<unsigned>(fam));
    }

    // 3b. Through the node adapter.
    const QSAVEUnifiedSeedProofVerifier verifier(Qd4NetworkIdForChain(ChainType::MAIN));
    auto make_inputs = [&](const std::vector<unsigned char>& wire, const UnifiedSeedPublicInputs& p) {
        QSAVEProofVerifyInputs in;
        in.proof_bytes = &wire;
        in.proof_public_inputs_hash = raw_ppih;
        in.spent_scriptpubkeys = {std::vector<unsigned char>(p.spent_script_pub_key.begin(), p.spent_script_pub_key.end())};
        in.spent_amounts = {static_cast<CAmount>(p.spent_amount)};
        uint256 cx;
        std::memcpy(cx.begin(), p.cx.data(), 32);
        in.expected_commitments = {cx};
        in.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};
        return in;
    };
    const std::vector<unsigned char> wire_pkh = WrapUnifiedProofForConsensus(hdr_pkh, 0, res_pkh.proof);
    const std::vector<unsigned char> wire_wpkh = WrapUnifiedProofForConsensus(hdr_wpkh, 0, res_wpkh.proof);
    const QSAVEProofVerifyInputs in_pkh = make_inputs(wire_pkh, pub_pkh);
    const QSAVEProofVerifyInputs in_wpkh = make_inputs(wire_wpkh, pub_wpkh);
    BOOST_CHECK_MESSAGE(verifier.Verify(in_pkh), "adapter refused an honest P2PKH record");
    BOOST_CHECK_MESSAGE(verifier.Verify(in_wpkh), "adapter refused an honest P2WPKH record");
    unsigned adapter_refused = 0, adapter_tried = 0;
    auto adapter_refuses = [&](const char* name, const QSAVEProofVerifyInputs& in) {
        const bool ok = verifier.Verify(in);
        ++adapter_tried;
        if (!ok) ++adapter_refused;
        BOOST_CHECK_MESSAGE(!ok, "adapter " << name << ": ACCEPTED");
        BOOST_TEST_MESSAGE("F1 adapter " << name << " verifier=" << (ok ? "ACCEPTED" : "rejected"));
    };
    {
        // The P2PKH proof against a spent output that pays the same key hash as P2WPKH.
        auto bad = in_pkh;
        bad.spent_scriptpubkeys[0].assign({0x00, 0x14});
        bad.spent_scriptpubkeys[0].insert(bad.spent_scriptpubkeys[0].end(), pub_pkh.spent_script_pub_key.begin() + 3, pub_pkh.spent_script_pub_key.begin() + 23);
        adapter_refuses("p2pkh_proof_spent_output_is_p2wpkh_of_the_same_hash", bad);
        // ... and with the wire header rewritten to the P2WPKH locator.
        std::vector<unsigned char> wire2 = wire_pkh;
        wire2[8] = 0x02;
        bad.proof_bytes = &wire2;
        adapter_refuses("p2pkh_proof_spent_output_p2wpkh_and_locator_rewritten", bad);
    }
    {
        auto bad = in_wpkh;
        bad.spent_scriptpubkeys[0] = in_pkh.spent_scriptpubkeys[0];
        adapter_refuses("p2wpkh_proof_spent_output_is_the_p2pkh_script", bad);
        bad = in_pkh;
        bad.proof_bytes = &wire_wpkh;
        adapter_refuses("p2wpkh_wire_for_the_p2pkh_claim", bad);
    }
    {
        // The descriptor names a shape; it must be the shape of the spent script's family.
        QSAVEProofDescriptor d_pkh{}, d_wpkh{};
        d_pkh.proof_shape_id = QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH();
        d_wpkh.proof_shape_id = QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH();
        auto ok1 = in_pkh; ok1.descriptor = &d_pkh;
        BOOST_CHECK_MESSAGE(verifier.Verify(ok1), "adapter refused a P2PKH record whose descriptor names the P2PKH shape");
        auto ok2 = in_wpkh; ok2.descriptor = &d_wpkh;
        BOOST_CHECK_MESSAGE(verifier.Verify(ok2), "adapter refused a P2WPKH record whose descriptor names the P2WPKH shape");
        auto bad = in_pkh; bad.descriptor = &d_wpkh;
        adapter_refuses("p2pkh_record_descriptor_names_p2wpkh_shape", bad);
        bad = in_wpkh; bad.descriptor = &d_pkh;
        adapter_refuses("p2wpkh_record_descriptor_names_p2pkh_shape", bad);
    }
    {
        // A spent script of a family with no circuit.
        auto bad = in_pkh;
        bad.spent_scriptpubkeys[0].assign({0xa9, 0x14});
        bad.spent_scriptpubkeys[0].insert(bad.spent_scriptpubkeys[0].end(), pub_pkh.spent_script_pub_key.begin() + 3, pub_pkh.spent_script_pub_key.begin() + 23);
        bad.spent_scriptpubkeys[0].push_back(0x87);
        adapter_refuses("p2pkh_proof_spent_output_is_p2sh_of_the_same_hash", bad);
    }

    BOOST_TEST_MESSAGE("F1 P2PKH (BIP44 m/44'/0'/" << loc.account << "'/" << static_cast<unsigned>(loc.change) << "/" << loc.item_index << "): proof_bytes=" << res_pkh.proof_bytes
                       << " weight_as_witness=" << (res_pkh.proof_bytes + QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES)
                       << " prove=" << res_pkh.prove_seconds << "s verify=" << ver_ms << "ms"
                       << " cross_family_refused=" << refused << "/" << tried
                       << " adapter_refused=" << adapter_refused << "/" << adapter_tried);
}

// P2SH-P2WPKH (source family 0x01, BIP49 path m/49'/coin'/account'/change/index).
// The public 20 bytes are HASH160 of the redeem script 0x00 0x14 || HASH160(pubkey): the
// circuit runs one more SHA-256 and one more RIPEMD-160.
//   1. The script equals the one Bitcoin Core's BIP32 and script code reach for the BIP49 path.
//   2. An honest proof verifies through the verifier and the node adapter.
//   3. Cross-family, all three families pairwise, through the verifier and the adapter:
//      each family's proof under each other family's statement; the P2SH proof for a
//      P2WPKH or P2PKH output that pays the SAME public key hash; a P2WPKH or P2PKH proof
//      for a P2SH output whose script hash is set to that proof's key hash; descriptors
//      that name another family's shape.
BOOST_AUTO_TEST_CASE(f2_p2sh_p2wpkh_end_to_end_and_cross_family)
{
    using namespace QSAVE;
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;

    const auto seed = MakeTestSeed(0x49);
    const uint8_t fams[3] = {0x01, 0x02, 0x00};
    const char* names[3] = {"p2sh_p2wpkh", "p2wpkh", "p2pkh"};
    const uint32_t purposes[3] = {49, 84, 44};
    uint256 raw_ppih;
    std::memset(raw_ppih.begin(), 0x49, 32);
    const uint256 bound_ppih = SeedProofBindingDigest(raw_ppih);
    std::array<uint8_t, 32> ppih{};
    std::memcpy(ppih.data(), bound_ppih.begin(), 32);

    std::array<uint8_t, 16> hdr[3];
    UnifiedSeedPublicInputs pub[3];
    for (int i = 0; i < 3; ++i) {
        hdr[i] = MakeFamilyHeaderCore(fams[i], /*network=*/0, /*account=*/2, /*change=*/0, /*item_index=*/5);
        BOOST_REQUIRE_MESSAGE(BuildUnifiedPublicInputs(seed, hdr[i], 0, 654321ULL, ppih, pub[i]), names[i]);
        BOOST_CHECK(static_cast<uint8_t>(pub[i].source_family) == fams[i]);
    }
    BOOST_CHECK_EQUAL(pub[0].spent_script_pub_key.size(), 23u);

    // 1. Independent derivation with Bitcoin Core's BIP32 and script code.
    qd4recon::HdLocator loc{};
    BOOST_REQUIRE(qd4recon::ParseHdLocator(hdr[0], loc));
    BOOST_REQUIRE_EQUAL(loc.source_family, 1u);
    auto core_key_hash = [&](uint32_t purpose) {
        CExtKey k;
        k.SetSeed(MakeByteSpan(seed));
        for (uint32_t step : {0x80000000u | purpose, 0x80000000u | 0u, 0x80000000u | uint32_t{loc.account}, uint32_t{loc.change}, uint32_t{loc.item_index}}) {
            CExtKey child;
            BOOST_REQUIRE(k.Derive(child, step));
            k = child;
        }
        return k.key.GetPubKey().GetID();
    };
    const CKeyID inner = core_key_hash(49);
    const CScript redeem = GetScriptForDestination(WitnessV0KeyHash(inner));
    BOOST_REQUIRE_EQUAL(redeem.size(), 22u);
    const CScript core_p2sh = GetScriptForDestination(ScriptHash(redeem));
    BOOST_CHECK(std::vector<uint8_t>(core_p2sh.begin(), core_p2sh.end()) == pub[0].spent_script_pub_key);
    const CScript core_p2wpkh = GetScriptForDestination(WitnessV0KeyHash(core_key_hash(84)));
    BOOST_CHECK(std::vector<uint8_t>(core_p2wpkh.begin(), core_p2wpkh.end()) == pub[1].spent_script_pub_key);
    const CScript core_p2pkh = GetScriptForDestination(PKHash(core_key_hash(44)));
    BOOST_CHECK(std::vector<uint8_t>(core_p2pkh.begin(), core_p2pkh.end()) == pub[2].spent_script_pub_key);
    (void)purposes;

    // Shape ids: three, distinct, each the hash of a name with the format byte.
    {
        const std::string tag = "QSAVE/v1/seedproof-shape/qsp" +
                                std::to_string(static_cast<unsigned>(QSAVE::seedproof::ustark::USTARK_MAGIC[3])) + "-p2sh-p2wpkh-n16";
        HashWriter hasher{TaggedHash(tag)};
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2SH_P2WPKH() == hasher.GetSHA256());
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2SH_P2WPKH() != QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH());
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2SH_P2WPKH() != QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH());
    }

    // 2. One honest proof per family.
    UnifiedSeedProofResult res[3];
    double ver_ms = 0;
    for (int i = 0; i < 3; ++i) {
        res[i] = ProveUnifiedSeedStark(seed, pub[i], FreshEntropy());
        BOOST_REQUIRE_MESSAGE(res[i].ok, names[i] << " prove failed: " << res[i].error);
        std::string why;
        const auto v0 = std::chrono::steady_clock::now();
        BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(res[i].proof, pub[i], why), names[i] << " verify failed: " << why);
        if (i == 0) ver_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - v0).count();
        BOOST_CHECK_LE(res[i].proof_bytes, UNIFIED_MAX_PROOF_BYTES);
    }

    // 3a. Through the verifier.
    unsigned refused = 0, tried = 0;
    auto expect_refused = [&](const std::string& name, const std::vector<uint8_t>& proof, const UnifiedSeedPublicInputs& p) {
        std::string w;
        const bool ok = VerifyUnifiedSeedStark(proof, p, w);
        ++tried;
        if (!ok) ++refused;
        BOOST_CHECK_MESSAGE(!ok, name << ": ACCEPTED");
        BOOST_TEST_MESSAGE("F2 cross_family " << name << " verifier=" << (ok ? "ACCEPTED" : "rejected") << " why=" << w);
    };
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j)
            if (i != j) expect_refused(std::string(names[i]) + "_proof_under_" + names[j] + "_statement", res[i].proof, pub[j]);

    // The 20 bytes a statement of each family pins.
    auto hash_of = [](const UnifiedSeedPublicInputs& p) {
        const size_t off = p.source_family == SourceFamily::P2PKH ? 3 : 2;
        return std::vector<uint8_t>(p.spent_script_pub_key.begin() + off, p.spent_script_pub_key.begin() + off + 20);
    };
    auto script_for = [](uint8_t fam, const std::vector<uint8_t>& h) {
        std::vector<uint8_t> spk;
        if (fam == 0x02) { spk = {0x00, 0x14}; spk.insert(spk.end(), h.begin(), h.end()); }
        else if (fam == 0x00) { spk = {0x76, 0xa9, 0x14}; spk.insert(spk.end(), h.begin(), h.end()); spk.push_back(0x88); spk.push_back(0xac); }
        else { spk = {0xa9, 0x14}; spk.insert(spk.end(), h.begin(), h.end()); spk.push_back(0x87); }
        return spk;
    };
    // A statement of family `to` for 20 given bytes, built from the statement of family `from`
    // (its Cx, amount and transaction binding), with the locator of family `to`.
    auto restate = [&](int from, int to, const std::vector<uint8_t>& h) {
        UnifiedSeedPublicInputs p = pub[from];
        p.qd4_header_core = hdr[to];
        p.source_family = static_cast<SourceFamily>(fams[to]);
        p.spent_script_pub_key = script_for(fams[to], h);
        return p;
    };
    const std::vector<uint8_t> inner_hash(inner.begin(), inner.end());
    // The P2SH proof for an output that pays the same PUBLIC KEY hash natively or as P2PKH.
    expect_refused("p2sh_proof_for_p2wpkh_output_of_the_same_public_key", res[0].proof, restate(0, 1, inner_hash));
    expect_refused("p2sh_proof_for_p2pkh_output_of_the_same_public_key", res[0].proof, restate(0, 2, inner_hash));
    // The P2SH proof with its SCRIPT hash moved into the other shapes.
    expect_refused("p2sh_proof_script_hash_in_p2wpkh_script", res[0].proof, restate(0, 1, hash_of(pub[0])));
    expect_refused("p2sh_proof_script_hash_in_p2pkh_script", res[0].proof, restate(0, 2, hash_of(pub[0])));
    // A P2WPKH or P2PKH proof for a P2SH output whose script hash is that proof's key hash.
    expect_refused("p2wpkh_proof_key_hash_as_p2sh_script_hash", res[1].proof, restate(1, 0, hash_of(pub[1])));
    expect_refused("p2pkh_proof_key_hash_as_p2sh_script_hash", res[2].proof, restate(2, 0, hash_of(pub[2])));
    // The same with the family field or the locator left behind (refused before the proof is read).
    {
        UnifiedSeedPublicInputs p = pub[0];
        p.spent_script_pub_key = script_for(0x02, inner_hash);
        expect_refused("p2sh_proof_p2wpkh_script_family_field_unchanged", res[0].proof, p);
        p.source_family = SourceFamily::P2WPKH;
        expect_refused("p2sh_proof_p2wpkh_script_locator_unchanged", res[0].proof, p);
    }
    // Malformed P2SH scripts.
    for (int which = 0; which < 5; ++which) {
        UnifiedSeedPublicInputs p = pub[0];
        const char* name = "";
        switch (which) {
        case 0: p.spent_script_pub_key[0] = 0xa8; name = "p2sh_script_wrong_op_hash160"; break;
        case 1: p.spent_script_pub_key[1] = 0x20; name = "p2sh_script_wrong_push_length"; break;
        case 2: p.spent_script_pub_key[22] = 0x88; name = "p2sh_script_equalverify_for_equal"; break;
        case 3: p.spent_script_pub_key.push_back(0x51); name = "p2sh_script_trailing_byte"; break;
        case 4: p.spent_script_pub_key[9] ^= 0x01; name = "p2sh_script_wrong_hash_bit"; break;
        }
        expect_refused(name, res[0].proof, p);
    }
    // An unassigned and the reserved family have no circuit (PROVISIONAL: 0x03 P2TR has one).
    for (uint8_t fam : {uint8_t{0x04}, uint8_t{0xff}}) {
        UnifiedSeedPublicInputs built{};
        BOOST_CHECK_MESSAGE(!BuildUnifiedPublicInputs(seed, MakeFamilyHeaderCore(fam, 0, 2, 0, 5), 0, 654321ULL, ppih, built),
                            "public inputs were built for family " << static_cast<unsigned>(fam));
    }

    // 3b. Through the node adapter.
    const QSAVEUnifiedSeedProofVerifier verifier(Qd4NetworkIdForChain(ChainType::MAIN));
    std::vector<unsigned char> wire[3];
    QSAVEProofVerifyInputs in[3];
    QSAVEProofDescriptor desc[3];
    for (int i = 0; i < 3; ++i) {
        wire[i] = WrapUnifiedProofForConsensus(hdr[i], 0, res[i].proof);
        in[i].proof_bytes = &wire[i];
        in[i].proof_public_inputs_hash = raw_ppih;
        in[i].spent_scriptpubkeys = {std::vector<unsigned char>(pub[i].spent_script_pub_key.begin(), pub[i].spent_script_pub_key.end())};
        in[i].spent_amounts = {static_cast<CAmount>(pub[i].spent_amount)};
        uint256 cx;
        std::memcpy(cx.begin(), pub[i].cx.data(), 32);
        in[i].expected_commitments = {cx};
        in[i].auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};
        desc[i].proof_shape_id = *QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(static_cast<SourceFamily>(fams[i]));
        BOOST_CHECK_MESSAGE(verifier.Verify(in[i]), "adapter refused an honest " << names[i] << " record");
        auto with_desc = in[i]; with_desc.descriptor = &desc[i];
        BOOST_CHECK_MESSAGE(verifier.Verify(with_desc), "adapter refused an honest " << names[i] << " record with its own shape id");
    }
    unsigned adapter_refused = 0, adapter_tried = 0;
    auto adapter_refuses = [&](const std::string& name, const QSAVEProofVerifyInputs& bad) {
        const bool ok = verifier.Verify(bad);
        ++adapter_tried;
        if (!ok) ++adapter_refused;
        BOOST_CHECK_MESSAGE(!ok, "adapter " << name << ": ACCEPTED");
        BOOST_TEST_MESSAGE("F2 adapter " << name << " verifier=" << (ok ? "ACCEPTED" : "rejected"));
    };
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 3; ++j) {
            if (i == j) continue;
            auto bad = in[i]; bad.descriptor = &desc[j];
            adapter_refuses(std::string(names[i]) + "_record_descriptor_names_" + names[j] + "_shape", bad);
            bad = in[j]; bad.proof_bytes = &wire[i];
            adapter_refuses(std::string(names[i]) + "_wire_for_the_" + names[j] + "_claim", bad);
        }
    {
        // The P2SH proof against a spent output that pays the same public key natively,
        // with and without the wire's locator rewritten to that family.
        auto bad = in[0];
        const auto spk = script_for(0x02, inner_hash);
        bad.spent_scriptpubkeys[0].assign(spk.begin(), spk.end());
        adapter_refuses("p2sh_proof_spent_output_is_p2wpkh_of_the_same_public_key", bad);
        std::vector<unsigned char> wire2 = wire[0];
        wire2[8] = 0x02;
        bad.proof_bytes = &wire2;
        adapter_refuses("p2sh_proof_spent_output_p2wpkh_and_locator_rewritten", bad);
    }
    {
        // A P2WPKH proof against a P2SH output whose script hash is the proof's key hash.
        auto bad = in[1];
        const auto spk = script_for(0x01, hash_of(pub[1]));
        bad.spent_scriptpubkeys[0].assign(spk.begin(), spk.end());
        adapter_refuses("p2wpkh_proof_spent_output_is_p2sh_with_the_key_hash", bad);
        std::vector<unsigned char> wire2 = wire[1];
        wire2[8] = 0x01;
        bad.proof_bytes = &wire2;
        adapter_refuses("p2wpkh_proof_spent_output_p2sh_and_locator_rewritten", bad);
    }

    BOOST_TEST_MESSAGE("F2 P2SH-P2WPKH (BIP49 m/49'/0'/" << loc.account << "'/" << static_cast<unsigned>(loc.change) << "/" << loc.item_index
                       << "): proof_bytes=" << res[0].proof_bytes
                       << " weight_as_witness=" << (res[0].proof_bytes + QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES)
                       << " prove=" << res[0].prove_seconds << "s verify=" << ver_ms << "ms"
                       << " (p2wpkh proof_bytes=" << res[1].proof_bytes << " prove=" << res[1].prove_seconds << "s;"
                       << " p2pkh proof_bytes=" << res[2].proof_bytes << " prove=" << res[2].prove_seconds << "s)"
                       << " cross_family_refused=" << refused << "/" << tried
                       << " adapter_refused=" << adapter_refused << "/" << adapter_tried);
}


// The locator layout and the header of the QD4 record format.
// The rows of the table were printed by a script written from the specification text alone,
// which also checks the shared vectors of a second, independent implementation against
// the same layout. For every row: the test helper encodes the same 16 bytes, the production
// parser reads the same fields, the path is the table's, and the script the production
// public-input builder reaches is the one Bitcoin Core's own BIP32 code derives at that path.
// Then every undefined or out-of-range value of the header is refused, and two records at the
// extremes are proved and verified, through the verifier and through the node adapter.
namespace {
struct LocatorRow {
    const char* header_hex;
    uint8_t family, network, format;
    uint16_t account;
    uint8_t change;
    uint32_t item_index;
    uint8_t revision;
    uint32_t leaf_index;
    uint32_t path[5];
};
const LocatorRow LOCATOR_ROWS[] = {
    {"51443401410002010000000000000000", 0, 0, 0x41, 0, 0, 0u, 0, 0, {0x8000002cu, 0x80000000u, 0x80000000u, 0u, 0u}},
    {"51443401410002010000010000000000", 0, 0, 0x41, 1, 0, 0u, 0, 0, {0x8000002cu, 0x80000000u, 0x80000001u, 0u, 0u}},
    {"51443401410002010000008000000000", 0, 0, 0x41, 0, 1, 0u, 0, 0, {0x8000002cu, 0x80000000u, 0x80000000u, 1u, 0u}},
    {"51443401410002010000000000000100", 0, 0, 0x41, 0, 0, 1u, 0, 0, {0x8000002cu, 0x80000000u, 0x80000000u, 0u, 1u}},
    {"51443401410002010000000000000001", 0, 0, 0x41, 0, 0, 0u, 1, 0, {0x8000002cu, 0x80000000u, 0x80000000u, 0u, 0u}},
    {"5144340141000201001234abcdef015a", 0, 0, 0x41, 4660, 1, 734916353u, 90, 0, {0x8000002cu, 0x80000000u, 0x80001234u, 1u, 734916353u}},
    {"514434014100020100ffff4000000000", 0, 0, 0x41, 65535, 0, 1073741824u, 0, 0, {0x8000002cu, 0x80000000u, 0x8000ffffu, 0u, 1073741824u}},
    {"514434014100020100ffffffffffffff", 0, 0, 0x41, 65535, 1, 2147483647u, 255, 0, {0x8000002cu, 0x80000000u, 0x8000ffffu, 1u, 2147483647u}},
    {"5144340141010201000007ffffffff00", 0, 1, 0x41, 7, 1, 2147483647u, 0, 0, {0x8000002cu, 0x80000001u, 0x80000007u, 1u, 2147483647u}},
    {"51443401420002010000030000000000", 0, 0, 0x42, 3, 0, 0u, 0, 0, {0x8000002cu, 0x80000000u, 0x80000003u, 0u, 0u}},
    {"51443401420002010000038000000502", 0, 0, 0x42, 3, 1, 5u, 2, 63, {0x8000002cu, 0x80000000u, 0x80000003u, 1u, 383u}},
    {"514434014200020100000001ffffff00", 0, 0, 0x42, 0, 0, 33554431u, 0, 63, {0x8000002cu, 0x80000000u, 0x80000000u, 0u, 2147483647u}},
    {"51443401410002010100000000000000", 1, 0, 0x41, 0, 0, 0u, 0, 0, {0x80000031u, 0x80000000u, 0x80000000u, 0u, 0u}},
    {"51443401410002010100010000000000", 1, 0, 0x41, 1, 0, 0u, 0, 0, {0x80000031u, 0x80000000u, 0x80000001u, 0u, 0u}},
    {"51443401410002010100008000000000", 1, 0, 0x41, 0, 1, 0u, 0, 0, {0x80000031u, 0x80000000u, 0x80000000u, 1u, 0u}},
    {"51443401410002010100000000000100", 1, 0, 0x41, 0, 0, 1u, 0, 0, {0x80000031u, 0x80000000u, 0x80000000u, 0u, 1u}},
    {"51443401410002010100000000000001", 1, 0, 0x41, 0, 0, 0u, 1, 0, {0x80000031u, 0x80000000u, 0x80000000u, 0u, 0u}},
    {"5144340141000201011234abcdef015a", 1, 0, 0x41, 4660, 1, 734916353u, 90, 0, {0x80000031u, 0x80000000u, 0x80001234u, 1u, 734916353u}},
    {"514434014100020101ffff4000000000", 1, 0, 0x41, 65535, 0, 1073741824u, 0, 0, {0x80000031u, 0x80000000u, 0x8000ffffu, 0u, 1073741824u}},
    {"514434014100020101ffffffffffffff", 1, 0, 0x41, 65535, 1, 2147483647u, 255, 0, {0x80000031u, 0x80000000u, 0x8000ffffu, 1u, 2147483647u}},
    {"5144340141010201010007ffffffff00", 1, 1, 0x41, 7, 1, 2147483647u, 0, 0, {0x80000031u, 0x80000001u, 0x80000007u, 1u, 2147483647u}},
    {"51443401420002010100030000000000", 1, 0, 0x42, 3, 0, 0u, 0, 0, {0x80000031u, 0x80000000u, 0x80000003u, 0u, 0u}},
    {"51443401420002010100038000000502", 1, 0, 0x42, 3, 1, 5u, 2, 63, {0x80000031u, 0x80000000u, 0x80000003u, 1u, 383u}},
    {"514434014200020101000001ffffff00", 1, 0, 0x42, 0, 0, 33554431u, 0, 63, {0x80000031u, 0x80000000u, 0x80000000u, 0u, 2147483647u}},
    {"51443401410002010200000000000000", 2, 0, 0x41, 0, 0, 0u, 0, 0, {0x80000054u, 0x80000000u, 0x80000000u, 0u, 0u}},
    {"51443401410002010200010000000000", 2, 0, 0x41, 1, 0, 0u, 0, 0, {0x80000054u, 0x80000000u, 0x80000001u, 0u, 0u}},
    {"51443401410002010200008000000000", 2, 0, 0x41, 0, 1, 0u, 0, 0, {0x80000054u, 0x80000000u, 0x80000000u, 1u, 0u}},
    {"51443401410002010200000000000100", 2, 0, 0x41, 0, 0, 1u, 0, 0, {0x80000054u, 0x80000000u, 0x80000000u, 0u, 1u}},
    {"51443401410002010200000000000001", 2, 0, 0x41, 0, 0, 0u, 1, 0, {0x80000054u, 0x80000000u, 0x80000000u, 0u, 0u}},
    {"5144340141000201021234abcdef015a", 2, 0, 0x41, 4660, 1, 734916353u, 90, 0, {0x80000054u, 0x80000000u, 0x80001234u, 1u, 734916353u}},
    {"514434014100020102ffff4000000000", 2, 0, 0x41, 65535, 0, 1073741824u, 0, 0, {0x80000054u, 0x80000000u, 0x8000ffffu, 0u, 1073741824u}},
    {"514434014100020102ffffffffffffff", 2, 0, 0x41, 65535, 1, 2147483647u, 255, 0, {0x80000054u, 0x80000000u, 0x8000ffffu, 1u, 2147483647u}},
    {"5144340141010201020007ffffffff00", 2, 1, 0x41, 7, 1, 2147483647u, 0, 0, {0x80000054u, 0x80000001u, 0x80000007u, 1u, 2147483647u}},
    {"51443401420002010200030000000000", 2, 0, 0x42, 3, 0, 0u, 0, 0, {0x80000054u, 0x80000000u, 0x80000003u, 0u, 0u}},
    {"51443401420002010200038000000502", 2, 0, 0x42, 3, 1, 5u, 2, 63, {0x80000054u, 0x80000000u, 0x80000003u, 1u, 383u}},
    {"514434014200020102000001ffffff00", 2, 0, 0x42, 0, 0, 33554431u, 0, 63, {0x80000054u, 0x80000000u, 0x80000000u, 0u, 2147483647u}},
};
} // namespace

BOOST_AUTO_TEST_CASE(l1_locator_layout_follows_the_specification)
{
    using namespace QSAVE;
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;
    const auto seed = MakeTestSeed(0x51);
    const auto ppih = MakeTestPpih(0x51);

    auto core_script = [&](const LocatorRow& r) {
        CExtKey k;
        k.SetSeed(MakeByteSpan(seed));
        for (uint32_t step : r.path) {
            CExtKey child;
            BOOST_REQUIRE(k.Derive(child, step));
            k = child;
        }
        const CKeyID id = k.key.GetPubKey().GetID();
        CScript spk;
        if (r.family == 0x00) spk = GetScriptForDestination(PKHash(id));
        else if (r.family == 0x02) spk = GetScriptForDestination(WitnessV0KeyHash(id));
        else spk = GetScriptForDestination(ScriptHash(GetScriptForDestination(WitnessV0KeyHash(id))));
        return std::vector<uint8_t>(spk.begin(), spk.end());
    };

    // 1. The table.
    unsigned rows_ok = 0, rows = 0;
    std::set<std::vector<uint8_t>> scripts;
    for (const LocatorRow& r : LOCATOR_ROWS) {
        ++rows;
        const auto want = ParseHex(r.header_hex);
        BOOST_REQUIRE_EQUAL(want.size(), 16u);
        const auto hdr = MakeSpecHeaderCore(r.family, r.network, r.format, r.account, r.change, r.item_index, r.revision);
        bool ok = std::equal(hdr.begin(), hdr.end(), want.begin());
        BOOST_CHECK_MESSAGE(ok, r.header_hex << ": the test helper does not encode the specification's bytes");

        qd4recon::HdLocator loc{};
        const bool parsed = qd4recon::ParseHdLocator(hdr, loc);
        const bool fields = parsed && loc.source_family == r.family && loc.account == r.account && loc.change == r.change &&
                            loc.item_index == r.item_index && loc.revision == r.revision;
        BOOST_CHECK_MESSAGE(fields, r.header_hex << ": the production parser reads other fields than the specification");
        ok = ok && fields;

        std::vector<uint32_t> path;
        const bool have_path = qd4recon::HeaderCoreToBip32Path(hdr, path) && path.size() == 5;
        // The record-level path carries item_index; for a batch the address index is item_index * 64 + leaf_index.
        const bool path_ok = have_path && path[0] == r.path[0] && path[1] == r.path[1] && path[2] == r.path[2] && path[3] == r.path[3] &&
                             (r.format == 0x42 ? path[4] * 64 + r.leaf_index == r.path[4] : path[4] == r.path[4]);
        BOOST_CHECK_MESSAGE(path_ok, r.header_hex << ": path differs from the specification's");
        ok = ok && path_ok;

        UnifiedSeedPublicInputs pub{};
        const bool built = BuildUnifiedPublicInputs(seed, hdr, r.leaf_index, 77777ULL, ppih, pub);
        BOOST_CHECK_MESSAGE(built, r.header_hex << ": public inputs not built");
        const bool script_ok = built && pub.spent_script_pub_key == core_script(r) && static_cast<uint8_t>(pub.source_family) == r.family;
        BOOST_CHECK_MESSAGE(script_ok, r.header_hex << ": the script is not the one Bitcoin Core derives at the specified path");
        ok = ok && script_ok;
        if (built) scripts.insert(pub.spent_script_pub_key);
        if (ok) ++rows_ok;
        BOOST_TEST_MESSAGE("L1 row " << r.header_hex << " family=" << unsigned{r.family} << " account=" << r.account << " change=" << unsigned{r.change}
                           << " item_index=" << r.item_index << " revision=" << unsigned{r.revision} << " leaf=" << r.leaf_index
                           << " address_index=" << r.path[4] << " " << (ok ? "AGREE" : "DISAGREE"));
    }
    BOOST_CHECK_EQUAL(rows_ok, rows);

    // 2. Each field alone moves the statement: change 1 is not index 2^30, account 1 is not
    //    index 2^32-ish, revision moves Cx and not the script.
    {
        UnifiedSeedPublicInputs base{}, rev{}, chg{}, hi{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, MakeSpecHeaderCore(2, 0, 0x41, 0, 0, 0, 0), 0, 77777ULL, ppih, base));
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, MakeSpecHeaderCore(2, 0, 0x41, 0, 0, 0, 1), 0, 77777ULL, ppih, rev));
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, MakeSpecHeaderCore(2, 0, 0x41, 0, 1, 0, 0), 0, 77777ULL, ppih, chg));
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, MakeSpecHeaderCore(2, 0, 0x41, 0, 0, 0x40000000u, 0), 0, 77777ULL, ppih, hi));
        BOOST_CHECK(rev.spent_script_pub_key == base.spent_script_pub_key);
        BOOST_CHECK(rev.cx != base.cx);
        BOOST_CHECK(chg.spent_script_pub_key != base.spent_script_pub_key);
        BOOST_CHECK(hi.spent_script_pub_key != base.spent_script_pub_key);
        BOOST_CHECK(chg.spent_script_pub_key != hi.spent_script_pub_key);
    }

    // 3. Undefined and out-of-range values. No public inputs are built for any of them.
    struct Bad { const char* name; std::array<uint8_t, 16> hdr; uint32_t leaf; };
    std::vector<Bad> bad;
    const auto good = MakeSpecHeaderCore(2, 0, 0x41, 3, 1, 9, 0);
    auto with_byte = [&](size_t pos, uint8_t v) { auto h = good; h[pos] = v; return h; };
    bad.push_back({"source_profile_0x00", with_byte(7, 0x00), 0});
    bad.push_back({"source_profile_0x02", with_byte(7, 0x02), 0});
    bad.push_back({"source_profile_0x81", with_byte(7, 0x81), 0});
    bad.push_back({"source_profile_0xff", with_byte(7, 0xff), 0});
    bad.push_back({"authority_profile_0x00", with_byte(6, 0x00), 0});
    bad.push_back({"authority_profile_0x01_superseded", with_byte(6, 0x01), 0});
    bad.push_back({"authority_profile_0x03", with_byte(6, 0x03), 0});
    bad.push_back({"network_0x04", with_byte(5, 0x04), 0});
    bad.push_back({"network_0x80", with_byte(5, 0x80), 0});
    bad.push_back({"format_0x40", with_byte(4, 0x40), 0});
    bad.push_back({"format_0x44", with_byte(4, 0x44), 0});
    bad.push_back({"format_0xc1", with_byte(4, 0xc1), 0});
    bad.push_back({"version_0x00", with_byte(3, 0x00), 0});
    bad.push_back({"version_0x02", with_byte(3, 0x02), 0});
    bad.push_back({"magic_QD3", with_byte(2, '3'), 0});
    // PROVISIONAL: family 0x03 (P2TR) has a circuit and is no longer in this list; test t1 covers it.
    bad.push_back({"family_0x04_undefined", with_byte(8, 0x04), 0});
    bad.push_back({"family_0x82_undefined", with_byte(8, 0x82), 0});
    bad.push_back({"family_0xfe_undefined", with_byte(8, 0xfe), 0});
    bad.push_back({"family_0xff_reserved", with_byte(8, 0xff), 0});
    bad.push_back({"single_record_leaf_index_1", good, 1});
    bad.push_back({"batch_leaf_index_64", MakeSpecHeaderCore(2, 0, 0x42, 3, 1, 9, 0), 64});
    bad.push_back({"batch_item_index_2^25", MakeSpecHeaderCore(2, 0, 0x42, 0, 0, 1u << 25, 0), 0});
    bad.push_back({"batch_item_index_2^31-1", MakeSpecHeaderCore(2, 0, 0x42, 0, 0, 0x7FFFFFFFu, 0), 0});
    unsigned bad_refused = 0;
    for (const Bad& b : bad) {
        UnifiedSeedPublicInputs pub{};
        const bool built = BuildUnifiedPublicInputs(seed, b.hdr, b.leaf, 77777ULL, ppih, pub);
        if (!built) ++bad_refused;
        BOOST_CHECK_MESSAGE(!built, "public inputs were built for " << b.name);
        BOOST_TEST_MESSAGE("L1 builder " << b.name << " " << (built ? "BUILT" : "refused"));
    }
    BOOST_CHECK_EQUAL(bad_refused, bad.size());

    // QSAVE_L1_TABLE_ONLY=1 stops here (seconds): the table and the refusals, no proof.
    if (std::getenv("QSAVE_L1_TABLE_ONLY") != nullptr) {
        BOOST_TEST_MESSAGE("L1 rows_agree=" << rows_ok << "/" << rows << " builder_refused=" << bad_refused << "/" << bad.size() << " TABLE ONLY: no proof was made");
        return;
    }

    // 4. Proofs at the extremes: P2PKH with every locator bit below the family set, and the
    //    last leaf of the last allowed P2SH-P2WPKH batch (address index 2^31 - 1).
    const QSAVEUnifiedSeedProofVerifier verifier(Qd4NetworkIdForChain(ChainType::MAIN));
    uint256 raw_ppih;
    std::memset(raw_ppih.begin(), 0x51, 32);
    const uint256 bound_ppih = SeedProofBindingDigest(raw_ppih);
    std::array<uint8_t, 32> ppih_b{};
    std::memcpy(ppih_b.data(), bound_ppih.begin(), 32);
    struct Extreme { const char* name; std::array<uint8_t, 16> hdr; uint32_t leaf; };
    const Extreme extremes[] = {
        {"p2pkh_account_65535_change_1_index_2^31-1_revision_255", MakeSpecHeaderCore(0, 0, 0x41, 0xFFFF, 1, 0x7FFFFFFFu, 0xFF), 0},
        {"p2sh_p2wpkh_batch_item_2^25-1_leaf_63", MakeSpecHeaderCore(1, 0, 0x42, 0, 0, (1u << 25) - 1, 0), 63},
    };
    unsigned verifier_refused = 0, verifier_tried = 0, adapter_refused = 0, adapter_tried = 0;
    for (const Extreme& e : extremes) {
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE_MESSAGE(BuildUnifiedPublicInputs(seed, e.hdr, e.leaf, 77777ULL, ppih_b, pub), e.name);
        const auto res = ProveUnifiedSeedStark(seed, pub, FreshEntropy());
        BOOST_REQUIRE_MESSAGE(res.ok, e.name << " prove failed: " << res.error);
        std::string why;
        BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(res.proof, pub, why), e.name << " verify failed: " << why);

        std::vector<unsigned char> wire = WrapUnifiedProofForConsensus(e.hdr, e.leaf, res.proof);
        QSAVEProofVerifyInputs in;
        in.proof_bytes = &wire;
        in.proof_public_inputs_hash = raw_ppih;
        in.spent_scriptpubkeys = {std::vector<unsigned char>(pub.spent_script_pub_key.begin(), pub.spent_script_pub_key.end())};
        in.spent_amounts = {static_cast<CAmount>(pub.spent_amount)};
        uint256 cx;
        std::memcpy(cx.begin(), pub.cx.data(), 32);
        in.expected_commitments = {cx};
        in.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};
        BOOST_CHECK_MESSAGE(verifier.Verify(in), "adapter refused the honest record " << e.name);

        // The same proof under a header that differs in one field of the locator or the
        // header, and under each undefined source profile.
        struct Mut { const char* name; size_t pos; uint8_t x; };
        const Mut muts[] = {
            {"source_profile_0x00", 7, 0x01}, {"source_profile_0x03", 7, 0x02}, {"source_profile_0x81", 7, 0x80},
            {"revision_bit0", 15, 0x01}, {"item_index_bit0", 14, 0x01}, {"item_index_bit30", 11, 0x40},
            {"change_bit", 11, 0x80}, {"account_bit0", 10, 0x01}, {"account_bit15", 9, 0x80}, {"family_bit1", 8, 0x02},
        };
        for (const Mut& m : muts) {
            UnifiedSeedPublicInputs p = pub;
            p.qd4_header_core[m.pos] ^= m.x;
            std::string w;
            const bool acc = VerifyUnifiedSeedStark(res.proof, p, w);
            ++verifier_tried;
            if (!acc) ++verifier_refused;
            BOOST_CHECK_MESSAGE(!acc, e.name << " " << m.name << ": ACCEPTED");
            if (m.pos == 7) BOOST_CHECK_MESSAGE(w.find("source_profile") != std::string::npos, e.name << " " << m.name << ": refused for another reason: " << w);
            BOOST_TEST_MESSAGE("L1 " << e.name << " " << m.name << " verifier=" << (acc ? "ACCEPTED" : "rejected") << " why=" << w);

            std::vector<unsigned char> wire2 = wire;
            wire2[m.pos] ^= m.x;
            auto bad_in = in;
            bad_in.proof_bytes = &wire2;
            const bool acc2 = verifier.Verify(bad_in);
            ++adapter_tried;
            if (!acc2) ++adapter_refused;
            BOOST_CHECK_MESSAGE(!acc2, e.name << " " << m.name << ": ACCEPTED by the adapter");
        }
        BOOST_TEST_MESSAGE("L1 proof " << e.name << " proof_bytes=" << res.proof_bytes << " prove=" << res.prove_seconds << "s verifier=accepted adapter=accepted");
    }
    BOOST_TEST_MESSAGE("L1 rows_agree=" << rows_ok << "/" << rows << " distinct_scripts=" << scripts.size()
                       << " builder_refused=" << bad_refused << "/" << bad.size()
                       << " verifier_refused=" << verifier_refused << "/" << verifier_tried
                       << " adapter_refused=" << adapter_refused << "/" << adapter_tried);
}

// P2TR key path (source family 0x03,
// BIP86 path m/86'/coin'/account'/change/index) as a shape of its own with 2^17 rows.
//   1. The script the builder reaches equals Bitcoin Core's (CExtKey, XOnlyPubKey::CreateTapTweak)
//      and the three BIP86 test vectors; the native reference agrees with the key-path entries
//      of Core's BIP341 wallet vectors that have no script tree.
//   2. Honest proofs for a key with odd y and a key with even y, through the verifier and the adapter.
//   3. Cross-family against all three other shapes, malformed scripts, header mutations, descriptors.
//   4. Size caps per family.
BOOST_AUTO_TEST_CASE(t1_p2tr_provisional_end_to_end)
{
    using namespace QSAVE;
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;

    // The BIP86 test seed: BIP39 seed of "abandon ... about" with an empty passphrase.
    const std::vector<uint8_t> bip86_seed = ParseHex(
        "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
        "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4");
    struct Bip86 { uint8_t change; uint32_t index; const char* internal; const char* output; };
    // BIP86 "Test vectors": internal_key, output_key (scriptPubKey = 5120 || output_key).
    const Bip86 vec[3] = {
        {0, 0, "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115", "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"},
        {0, 1, "83dfe85a3151d2517290da461fe2815591ef69f2b18a2ce63f01697a8b313145", "a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb"},
        {1, 0, "399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef", "882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc"},
    };
    uint256 raw_ppih;
    std::memset(raw_ppih.begin(), 0x86, 32);
    const uint256 bound_ppih = SeedProofBindingDigest(raw_ppih);
    std::array<uint8_t, 32> ppih{};
    std::memcpy(ppih.data(), bound_ppih.begin(), 32);

    auto core_p2tr = [&](std::span<const uint8_t> seed, uint32_t coin, uint32_t account, uint32_t change, uint32_t index,
                         std::vector<uint8_t>& internal_x, bool& y_odd) {
        CExtKey k;
        k.SetSeed(MakeByteSpan(seed));
        for (uint32_t step : {0x80000000u | 86u, 0x80000000u | coin, 0x80000000u | account, change, index}) {
            CExtKey child;
            BOOST_REQUIRE(k.Derive(child, step));
            k = child;
        }
        const CPubKey full = k.key.GetPubKey();
        y_odd = (full[0] == 0x03);
        const XOnlyPubKey internal{full};
        internal_x.assign(internal.begin(), internal.end());
        const auto tweaked = internal.CreateTapTweak(nullptr);
        BOOST_REQUIRE(tweaked.has_value());
        const CScript spk = GetScriptForDestination(WitnessV1Taproot{tweaked->first});
        return std::vector<uint8_t>(spk.begin(), spk.end());
    };

    // 1a. BIP86 vectors and Core, natively and on the trace.
    const auto L = testonly::GetForgeLayout();
    UnifiedSeedPublicInputs pub[3];
    std::array<uint8_t, 16> hdr[3];
    bool odd[3] = {false, false, false};
    for (int i = 0; i < 3; ++i) {
        hdr[i] = MakeFamilyHeaderCore(0x03, /*network=*/0, /*account=*/0, vec[i].change, vec[i].index);
        BOOST_REQUIRE_MESSAGE(BuildUnifiedPublicInputs(bip86_seed, hdr[i], 0, 100000ULL, ppih, pub[i]), "BIP86 vector " << i);
        BOOST_CHECK(pub[i].source_family == SourceFamily::P2TR_KEY_PATH);
        BOOST_REQUIRE_EQUAL(pub[i].spent_script_pub_key.size(), 34u);
        const std::string want = std::string("5120") + vec[i].output;
        BOOST_CHECK_EQUAL(HexStr(pub[i].spent_script_pub_key), want);
        std::vector<uint8_t> internal_x;
        const auto core_spk = core_p2tr(bip86_seed, 0, 0, vec[i].change, vec[i].index, internal_x, odd[i]);
        BOOST_CHECK(core_spk == pub[i].spent_script_pub_key);
        BOOST_CHECK_EQUAL(HexStr(internal_x), vec[i].internal);
        // The trace: x(P) on the load row, t on the chain-code bus, x(Q) on the pin row.
        testonly::Trace T;
        std::string why;
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(bip86_seed, pub[i], testonly::WitnessFaults{}, T, why), why);
        BOOST_CHECK_EQUAL(T.at(0).size(), size_t{L.n_p2tr});
        std::vector<uint8_t> xp(32), tt(32);
        for (int l = 0; l < 16; ++l) {
            const uint64_t v = T[L.col_bus_serp_x + l][L.stage_t_load].m_val;
            xp[30 - 2 * l] = static_cast<uint8_t>(v >> 8); xp[31 - 2 * l] = static_cast<uint8_t>(v);
        }
        for (int w = 0; w < 8; ++w) {
            const uint64_t v = T[L.col_bus_c + w][L.stage_t_neg].m_val;
            for (int j = 0; j < 4; ++j) tt[4 * w + j] = static_cast<uint8_t>(v >> (24 - 8 * j));
        }
        BOOST_CHECK_EQUAL(HexStr(xp), vec[i].internal);
        const uint256 core_t = XOnlyPubKey{std::span<const unsigned char>{xp}}.ComputeTapTweakHash(nullptr);
        BOOST_CHECK(std::equal(tt.begin(), tt.end(), core_t.begin()));
        BOOST_CHECK_EQUAL(T[L.col_bus_serp_par][L.stage_t_neg].m_val, odd[i] ? 1u : 0u);
        std::array<uint8_t, 32> xq{};
        testonly::ReadTraceOutputKey(T, xq);
        BOOST_CHECK_EQUAL(HexStr(xq), vec[i].output);
        BOOST_CHECK(testonly::ListViolations(pub[i], T, 4).empty());
        BOOST_TEST_MESSAGE("T1 bip86 m/86'/0'/0'/" << unsigned(vec[i].change) << "/" << vec[i].index << " y_odd=" << odd[i]
                           << " internal=" << HexStr(xp) << " t=" << HexStr(tt) << " output=" << HexStr(xq) << " AGREE with BIP86 and Core");
    }
    BOOST_CHECK_MESSAGE(odd[0] && !odd[1], "the BIP86 vectors were expected to cover both parities");

    // 1b. Other seeds, accounts, a test network and a batch record against Core.
    unsigned agree = 0, n_odd = 0;
    for (uint8_t tag = 0; tag < 12; ++tag) {
        const auto seed = MakeTestSeed(static_cast<uint8_t>(0x60 + tag));
        const uint8_t net = tag % 4 == 3 ? 1 : 0;
        const uint16_t account = static_cast<uint16_t>(tag * 977u);
        const uint8_t change = tag & 1;
        const uint32_t index = tag == 11 ? 0x7FFFFFFFu : tag * 1000003u;
        UnifiedSeedPublicInputs p{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, MakeFamilyHeaderCore(0x03, net, account, change, index), 0, 1ULL, ppih, p));
        std::vector<uint8_t> ix;
        bool o = false;
        if (core_p2tr(seed, net == 0 ? 0 : 1, account, change, index, ix, o) == p.spent_script_pub_key) ++agree;
        n_odd += o ? 1 : 0;
    }
    {
        const auto seed = MakeTestSeed(0x6E);
        UnifiedSeedPublicInputs p{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, MakeSpecHeaderCore(0x03, 0, 0x42, 7, 1, 1000, 3), 63, 1ULL, ppih, p));
        std::vector<uint8_t> ix;
        bool o = false;
        BOOST_CHECK(core_p2tr(seed, 0, 7, 1, 1000 * 64 + 63, ix, o) == p.spent_script_pub_key);
    }
    BOOST_CHECK_EQUAL(agree, 12u);
    BOOST_TEST_MESSAGE("T1 core_agreement=" << agree << "/12 keys_with_odd_y=" << n_odd);

    // 1c. Core's BIP341 wallet vectors, key-path entries with no script tree: the native
    //     reference from the internal private key reaches the vector's tweaked key.
    {
        UniValue tests;
        tests.read(json_tests::bip341_wallet_vectors);
        unsigned used = 0, ok = 0;
        for (const auto& v : tests["keyPathSpending"].getValues()) {
            for (const auto& in : v["inputSpending"].getValues()) {
                if (!in["given"]["merkleRoot"].isNull()) continue;
                const auto priv = ParseHex(in["given"]["internalPrivkey"].get_str());
                const auto tweaked_priv = ParseHex(in["intermediary"]["tweakedPrivkey"].get_str());
                CKey tk;
                tk.Set(tweaked_priv.begin(), tweaked_priv.end(), true);
                BOOST_REQUIRE(tk.IsValid());
                const XOnlyPubKey want{tk.GetPubKey()};
                const auto spk = ScriptPubKeyForPrivate(SourceFamily::P2TR_KEY_PATH, priv.data());
                BOOST_REQUIRE(spk.has_value());
                ++used;
                if (spk->size() == 34 && (*spk)[0] == 0x51 && (*spk)[1] == 0x20 && std::equal(want.begin(), want.end(), spk->begin() + 2)) ++ok;
                // The scalar route of the circuit: (d_even + t) mod n, here with Core's own key code.
                CKey ik;
                ik.Set(priv.begin(), priv.end(), true);
                const auto t_hex = in["intermediary"]["tweak"].get_str();
                const uint256 t_core = XOnlyPubKey{ik.GetPubKey()}.ComputeTapTweakHash(nullptr);
                BOOST_CHECK_EQUAL(HexStr(t_core), t_hex);
            }
        }
        BOOST_CHECK_GE(used, 1u);
        BOOST_CHECK_EQUAL(ok, used);
        BOOST_TEST_MESSAGE("T1 bip341_wallet_vectors key_path_no_script_tree used=" << used << " agree=" << ok);
    }

    // Shape id and caps.
    {
        const std::string tag = "QSAVE/v1/seedproof-shape/qsp" +
                                std::to_string(static_cast<unsigned>(QSAVE::seedproof::ustark::USTARK_MAGIC[3])) + "-p2tr-n17";
        HashWriter hasher{TaggedHash(tag)};
        BOOST_CHECK(QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2TR() == hasher.GetSHA256());
        std::set<uint256> ids = {QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2TR(), QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2WPKH(),
                                 QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2PKH(), QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2SH_P2WPKH()};
        BOOST_CHECK_EQUAL(ids.size(), 4u);
        BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(SourceFamily::P2WPKH), UNIFIED_MAX_PROOF_BYTES);
        BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(SourceFamily::P2PKH), UNIFIED_MAX_PROOF_BYTES);
        BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(SourceFamily::P2SH_P2WPKH), UNIFIED_MAX_PROOF_BYTES);
        BOOST_CHECK_EQUAL(UnifiedMaxProofBytes(SourceFamily::P2TR_KEY_PATH), UNIFIED_MAX_PROOF_BYTES_P2TR);
    }
    if (std::getenv("QSAVE_T1_NATIVE_ONLY") != nullptr) {
        BOOST_TEST_MESSAGE("T1 native-only run: NO PROOF MADE");
        return;
    }

    // 2. Honest proofs: vector 0 (odd y) and vector 1 (even y).
    UnifiedSeedProofResult res[2];
    double ver_ms[2] = {0, 0};
    for (int i = 0; i < 2; ++i) {
        res[i] = ProveUnifiedSeedStark(bip86_seed, pub[i], FreshEntropy());
        BOOST_REQUIRE_MESSAGE(res[i].ok, "P2TR prove failed: " << res[i].error);
        std::string why;
        const auto v0 = std::chrono::steady_clock::now();
        BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(res[i].proof, pub[i], why), "P2TR verify failed: " << why);
        ver_ms[i] = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - v0).count();
        BOOST_CHECK_LE(res[i].proof_bytes, UNIFIED_MAX_PROOF_BYTES_P2TR);
        BOOST_CHECK_LE(res[i].proof_bytes + QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES, 400000u);
        BOOST_CHECK_EQUAL(res[i].rows, 1u << 17);
        BOOST_TEST_MESSAGE("T1 P2TR proof " << i << " y_odd=" << odd[i] << " rows=" << res[i].rows << " proof_bytes=" << res[i].proof_bytes
                           << " weight_as_witness=" << (res[i].proof_bytes + QSAVEUnifiedSeedProofVerifier::WIRE_HEADER_BYTES)
                           << " prove=" << res[i].prove_seconds << "s verify=" << ver_ms[i] << "ms");
    }

    // 3a. Cross-family and malformed statements through the verifier.
    unsigned refused = 0, tried = 0;
    auto expect_refused = [&](const std::string& name, const std::vector<uint8_t>& proof, const UnifiedSeedPublicInputs& p) {
        std::string w;
        const bool ok = VerifyUnifiedSeedStark(proof, p, w);
        ++tried;
        if (!ok) ++refused;
        BOOST_CHECK_MESSAGE(!ok, name << ": ACCEPTED");
        BOOST_TEST_MESSAGE("T1 negative " << name << " verifier=" << (ok ? "ACCEPTED" : "rejected") << " why=" << w);
    };
    expect_refused("p2tr_proof_odd_under_the_even_statement", res[0].proof, pub[1]);
    expect_refused("p2tr_proof_even_under_the_odd_statement", res[1].proof, pub[0]);
    const uint8_t ofam[3] = {0x02, 0x00, 0x01};
    const char* oname[3] = {"p2wpkh", "p2pkh", "p2sh_p2wpkh"};
    UnifiedSeedPublicInputs opub[3];
    std::array<uint8_t, 16> ohdr[3];
    UnifiedSeedProofResult ores[3];
    for (int f = 0; f < 3; ++f) {
        ohdr[f] = MakeFamilyHeaderCore(ofam[f], 0, 0, 0, 0);
        BOOST_REQUIRE(BuildUnifiedPublicInputs(bip86_seed, ohdr[f], 0, 100000ULL, ppih, opub[f]));
        ores[f] = ProveUnifiedSeedStark(bip86_seed, opub[f], FreshEntropy());
        BOOST_REQUIRE_MESSAGE(ores[f].ok, oname[f] << " prove failed: " << ores[f].error);
        std::string why;
        BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(ores[f].proof, opub[f], why), oname[f] << " verify failed: " << why);
        BOOST_CHECK_LE(ores[f].proof_bytes, UNIFIED_MAX_PROOF_BYTES);
        BOOST_CHECK_EQUAL(ores[f].rows, 1u << 16);
        expect_refused(std::string("p2tr_proof_under_") + oname[f] + "_statement", res[0].proof, opub[f]);
        expect_refused(std::string(oname[f]) + "_proof_under_p2tr_statement", ores[f].proof, pub[0]);
        // The first 20 bytes of the output key in the script shape of the other family.
        UnifiedSeedPublicInputs p = pub[0];
        p.spent_script_pub_key = opub[f].spent_script_pub_key;
        std::copy(pub[0].spent_script_pub_key.begin() + 2, pub[0].spent_script_pub_key.begin() + 22,
                  p.spent_script_pub_key.begin() + (ofam[f] == 0x00 ? 3 : 2));
        expect_refused(std::string("p2tr_proof_key_bytes_in_") + oname[f] + "_script_family_field_unchanged", res[0].proof, p);
        p.source_family = opub[f].source_family;
        expect_refused(std::string("p2tr_proof_key_bytes_in_") + oname[f] + "_script_locator_unchanged", res[0].proof, p);
        p.qd4_header_core = ohdr[f];
        expect_refused(std::string("p2tr_proof_key_bytes_as_") + oname[f] + "_statement", res[0].proof, p);
        // The other family's 20 bytes at the head of a P2TR script.
        UnifiedSeedPublicInputs q = pub[0];
        std::copy(opub[f].spent_script_pub_key.begin() + (ofam[f] == 0x00 ? 3 : 2), opub[f].spent_script_pub_key.begin() + (ofam[f] == 0x00 ? 23 : 22),
                  q.spent_script_pub_key.begin() + 2);
        expect_refused(std::string(oname[f]) + "_proof_hash_in_a_p2tr_script", ores[f].proof, q);
    }
    for (int k = 0; k < 8; ++k) {
        UnifiedSeedPublicInputs p = pub[0];
        const char* name = "";
        switch (k) {
        case 0: p.spent_script_pub_key[0] = 0x52; name = "p2tr_script_witness_version_2"; break;
        case 1: p.spent_script_pub_key[0] = 0x00; name = "p2tr_script_witness_version_0"; break;
        case 2: p.spent_script_pub_key[1] = 0x21; name = "p2tr_script_push_33"; break;
        case 3: p.spent_script_pub_key.push_back(0x00); name = "p2tr_script_trailing_byte"; break;
        case 4: p.spent_script_pub_key.pop_back(); name = "p2tr_script_33_bytes"; break;
        case 5: p.spent_script_pub_key[2] ^= 0x80; name = "p2tr_output_key_top_bit"; break;
        case 6: p.spent_script_pub_key[33] ^= 0x01; name = "p2tr_output_key_low_bit"; break;
        case 7: {
            const std::vector<uint8_t> ix = ParseHex(vec[0].internal);
            std::copy(ix.begin(), ix.end(), p.spent_script_pub_key.begin() + 2);
            name = "p2tr_script_holds_the_untweaked_internal_key";
            break;
        }
        }
        expect_refused(name, res[0].proof, p);
    }
    {
        struct Mut { const char* name; int byte; uint8_t x; };
        const Mut muts[] = {{"source_profile_0x00", 7, 0x01}, {"revision_bit", 15, 0x01}, {"index_bit0", 14, 0x01}, {"index_bit30", 11, 0x40},
                            {"change_bit", 11, 0x80}, {"account_bit0", 10, 0x01}, {"account_bit15", 9, 0x80}, {"network", 5, 0x01},
                            {"format_batch", 4, 0x03}};
        for (const Mut& m : muts) {
            UnifiedSeedPublicInputs p = pub[0];
            p.qd4_header_core[m.byte] ^= m.x;
            expect_refused(std::string("p2tr_header_") + m.name, res[0].proof, p);
        }
        UnifiedSeedPublicInputs p = pub[0];
        p.spent_amount += 1; expect_refused("p2tr_amount_plus_one", res[0].proof, p);
        p = pub[0]; p.ppih[0] ^= 1; expect_refused("p2tr_ppih_bit", res[0].proof, p);
        p = pub[0]; p.cx[0] ^= 1; expect_refused("p2tr_cx_bit", res[0].proof, p);
        p = pub[0]; p.leaf_index = 1; expect_refused("p2tr_leaf_index_1_on_single_record", res[0].proof, p);
    }
    // Proof bytes: one bit flipped at about forty positions spread over the proof, and a truncated proof.
    {
        unsigned flips = 0, flips_refused = 0;
        for (size_t pos = 5; pos < res[0].proof.size(); pos += res[0].proof.size() / 40) {
            std::vector<uint8_t> bad = res[0].proof;
            bad[pos] ^= 0x01;
            std::string w;
            ++flips;
            if (!VerifyUnifiedSeedStark(bad, pub[0], w)) ++flips_refused;
        }
        BOOST_CHECK_EQUAL(flips, flips_refused);
        std::vector<uint8_t> cut(res[0].proof.begin(), res[0].proof.end() - 1);
        expect_refused("p2tr_proof_truncated_by_one_byte", cut, pub[0]);
        BOOST_TEST_MESSAGE("T1 proof_byte_flips=" << flips << " refused=" << flips_refused);
    }

    // 4. Size caps: a blob one byte over the 2^16 cap is refused for the size under a 2^16
    //    family and read (and refused for its content) under P2TR; one byte over the P2TR cap
    //    is refused for the size.
    {
        std::vector<uint8_t> blob(UNIFIED_MAX_PROOF_BYTES + 1, 0);
        std::copy(res[0].proof.begin(), res[0].proof.begin() + 4, blob.begin());
        std::string w16, w17, wbig;
        BOOST_CHECK(!VerifyUnifiedSeedStark(blob, opub[0], w16));
        BOOST_CHECK(!VerifyUnifiedSeedStark(blob, pub[0], w17));
        BOOST_CHECK(w16.find("size cap") != std::string::npos);
        BOOST_CHECK(w17.find("size cap") == std::string::npos);
        blob.resize(UNIFIED_MAX_PROOF_BYTES_P2TR + 1, 0);
        BOOST_CHECK(!VerifyUnifiedSeedStark(blob, pub[0], wbig));
        BOOST_CHECK(wbig.find("size cap") != std::string::npos);
        BOOST_TEST_MESSAGE("T1 caps: over_2^16_cap_under_p2wpkh=\"" << w16 << "\" under_p2tr=\"" << w17 << "\" over_p2tr_cap=\"" << wbig << "\"");
    }

    // 3b. Through the node adapter.
    const QSAVEUnifiedSeedProofVerifier verifier(Qd4NetworkIdForChain(ChainType::MAIN));
    auto make_inputs = [&](const std::vector<unsigned char>& wire, const UnifiedSeedPublicInputs& p) {
        QSAVEProofVerifyInputs in;
        in.proof_bytes = &wire;
        in.proof_public_inputs_hash = raw_ppih;
        in.spent_scriptpubkeys = {std::vector<unsigned char>(p.spent_script_pub_key.begin(), p.spent_script_pub_key.end())};
        in.spent_amounts = {static_cast<CAmount>(p.spent_amount)};
        uint256 cx;
        std::memcpy(cx.begin(), p.cx.data(), 32);
        in.expected_commitments = {cx};
        in.auth_modes = {static_cast<int>(AuthMode::HD_WALLET_ROOT)};
        return in;
    };
    const std::vector<unsigned char> wire_tr = WrapUnifiedProofForConsensus(hdr[0], 0, res[0].proof);
    const QSAVEProofVerifyInputs in_tr = make_inputs(wire_tr, pub[0]);
    BOOST_CHECK_MESSAGE(verifier.Verify(in_tr), "adapter refused an honest P2TR record");
    unsigned adapter_refused = 0, adapter_tried = 0;
    auto adapter_refuses = [&](const std::string& name, const QSAVEProofVerifyInputs& in) {
        const bool ok = verifier.Verify(in);
        ++adapter_tried;
        if (!ok) ++adapter_refused;
        BOOST_CHECK_MESSAGE(!ok, "adapter " << name << ": ACCEPTED");
        BOOST_TEST_MESSAGE("T1 adapter " << name << " verifier=" << (ok ? "ACCEPTED" : "rejected"));
    };
    QSAVEProofDescriptor d_tr{};
    d_tr.proof_shape_id = QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeP2TR();
    {
        auto ok1 = in_tr; ok1.descriptor = &d_tr;
        BOOST_CHECK_MESSAGE(verifier.Verify(ok1), "adapter refused a P2TR record whose descriptor names the P2TR shape");
    }
    std::vector<unsigned char> owire[3];
    QSAVEProofDescriptor od[3];
    for (int f = 0; f < 3; ++f) {
        owire[f] = WrapUnifiedProofForConsensus(ohdr[f], 0, ores[f].proof);
        const QSAVEProofVerifyInputs in_o = make_inputs(owire[f], opub[f]);
        BOOST_CHECK_MESSAGE(verifier.Verify(in_o), "adapter refused an honest " << oname[f] << " record");
        od[f].proof_shape_id = *QSAVEUnifiedSeedProofVerifier::UnifiedSeedProofShapeFor(static_cast<SourceFamily>(ofam[f]));
        auto bad = in_tr; bad.descriptor = &od[f];
        adapter_refuses(std::string("p2tr_record_descriptor_names_") + oname[f] + "_shape", bad);
        bad = in_o; bad.descriptor = &d_tr;
        adapter_refuses(std::string(oname[f]) + "_record_descriptor_names_p2tr_shape", bad);
        bad = in_tr; bad.spent_scriptpubkeys[0] = in_o.spent_scriptpubkeys[0];
        adapter_refuses(std::string("p2tr_proof_spent_output_is_the_") + oname[f] + "_script", bad);
        bad = in_o; bad.spent_scriptpubkeys[0] = in_tr.spent_scriptpubkeys[0];
        adapter_refuses(std::string(oname[f]) + "_proof_spent_output_is_the_p2tr_script", bad);
        bad = in_tr; bad.proof_bytes = &owire[f];
        adapter_refuses(std::string(oname[f]) + "_wire_for_the_p2tr_claim", bad);
        bad = in_o; bad.proof_bytes = &wire_tr;
        adapter_refuses(std::string("p2tr_wire_for_the_") + oname[f] + "_claim", bad);
    }
    {
        auto bad = in_tr;
        bad.spent_scriptpubkeys[0][0] = 0x52; // witness version 2: no family
        adapter_refuses("p2tr_proof_spent_output_witness_v2", bad);
        const QSAVEUnifiedSeedProofVerifier testnet_verifier(Qd4NetworkIdForChain(ChainType::TESTNET));
        BOOST_CHECK_MESSAGE(!testnet_verifier.Verify(in_tr), "a mainnet P2TR record was accepted by a testnet verifier");
    }
    BOOST_TEST_MESSAGE("T1 P2TR PROVISIONAL: negatives_refused=" << refused << "/" << tried
                       << " adapter_refused=" << adapter_refused << "/" << adapter_tried
                       << " other_shapes_bytes p2wpkh=" << ores[0].proof_bytes << " p2pkh=" << ores[1].proof_bytes << " p2sh=" << ores[2].proof_bytes);
}

// Independent verification of 100 random test seeds & BIP86 paths.
// Checks BuildUnifiedPublicInputs against Bitcoin Core's CExtKey + XOnlyPubKey::CreateTapTweak
// for all 100 test seeds/paths, and when QSAVE_ASTRA_VECTORS_JSON is set, also checks exact
// byte-for-byte agreement with the independent pure-Python reference script's output_x,
// internal_x, tweak, yP_odd, and scriptPubKey.
BOOST_AUTO_TEST_CASE(t2_p2tr_astra_100_vectors)
{
    using namespace QSAVE;
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;

    uint256 raw_ppih;
    std::memset(raw_ppih.begin(), 0x87, 32);
    const uint256 bound_ppih = SeedProofBindingDigest(raw_ppih);
    std::array<uint8_t, 32> ppih{};
    std::memcpy(ppih.data(), bound_ppih.begin(), 32);

    auto core_p2tr = [&](std::span<const uint8_t> seed, uint32_t coin, uint32_t account, uint32_t change, uint32_t index,
                         std::vector<uint8_t>& internal_x, bool& y_odd) {
        CExtKey k;
        k.SetSeed(MakeByteSpan(seed));
        for (uint32_t step : {0x80000000u | 86u, 0x80000000u | coin, 0x80000000u | account, change, index}) {
            CExtKey child;
            BOOST_REQUIRE(k.Derive(child, step));
            k = child;
        }
        const CPubKey full = k.key.GetPubKey();
        y_odd = (full[0] == 0x03);
        const XOnlyPubKey internal{full};
        internal_x.assign(internal.begin(), internal.end());
        const auto tweaked = internal.CreateTapTweak(nullptr);
        BOOST_REQUIRE(tweaked.has_value());
        const CScript spk = GetScriptForDestination(WitnessV1Taproot{tweaked->first});
        return std::vector<uint8_t>(spk.begin(), spk.end());
    };

    const char* json_path = std::getenv("QSAVE_ASTRA_VECTORS_JSON");
    unsigned checked = 0, odd_y = 0;
    if (json_path != nullptr && json_path[0] != '\0') {
        std::ifstream ifs(json_path);
        BOOST_REQUIRE_MESSAGE(ifs.good(), "failed to open QSAVE_ASTRA_VECTORS_JSON=" << json_path);
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        UniValue arr;
        BOOST_REQUIRE(arr.read(content) && arr.isArray());
        BOOST_REQUIRE_EQUAL(arr.size(), 100U);
        for (size_t i = 0; i < arr.size(); ++i) {
            const UniValue& e = arr[i];
            const auto seed = ParseHex(e["seed"].get_str());
            BOOST_REQUIRE_EQUAL(seed.size(), 64U);
            const uint8_t net = static_cast<uint8_t>(e["network_id"].getInt<int>());
            const uint16_t acct = static_cast<uint16_t>(e["account"].getInt<int>());
            const uint8_t chg = static_cast<uint8_t>(e["change"].getInt<int>());
            const uint32_t idx = static_cast<uint32_t>(e["index"].getInt<int64_t>());
            const std::string exp_spk = e["script_pubkey"].get_str();
            const std::string exp_int = e["internal_x"].get_str();
            const bool exp_odd = e["yP_odd"].getInt<int>() != 0;

            UnifiedSeedPublicInputs pub{};
            const auto hdr = MakeFamilyHeaderCore(0x03, net, acct, chg, idx);
            BOOST_REQUIRE_MESSAGE(BuildUnifiedPublicInputs(seed, hdr, 0, 10000ULL, ppih, pub), "vector " << i);
            BOOST_CHECK_EQUAL(HexStr(pub.spent_script_pub_key), exp_spk);

            std::vector<uint8_t> ix;
            bool y_odd = false;
            const auto c_spk = core_p2tr(seed, net == 0 ? 0u : 1u, acct, chg, idx, ix, y_odd);
            BOOST_CHECK_EQUAL(HexStr(c_spk), exp_spk);
            BOOST_CHECK_EQUAL(HexStr(ix), exp_int);
            BOOST_CHECK_EQUAL(y_odd, exp_odd);
            if (y_odd) ++odd_y;
            ++checked;
        }
        BOOST_TEST_MESSAGE("T2_ASTRA_100_VECTORS source=python_json+core checked=" << checked << "/100 odd_y=" << odd_y);
    } else {
        for (uint32_t i = 0; i < 100; ++i) {
            std::array<uint8_t, 64> seed{};
            for (size_t j = 0; j < 64; ++j) seed[j] = static_cast<uint8_t>((i * 37u + j * 13u + 0x5Au) & 0xFFu);
            const uint8_t net = static_cast<uint8_t>(i % 4);
            const uint16_t acct = static_cast<uint16_t>((i * 653u) & 0xFFFFu);
            const uint8_t chg = static_cast<uint8_t>(i & 1u);
            const uint32_t idx = (i * 1000003u) & 0x7FFFFFFFu;
            UnifiedSeedPublicInputs pub{};
            const auto hdr = MakeFamilyHeaderCore(0x03, net, acct, chg, idx);
            BOOST_REQUIRE_MESSAGE(BuildUnifiedPublicInputs(seed, hdr, 0, 10000ULL, ppih, pub), "vector " << i);
            std::vector<uint8_t> ix;
            bool y_odd = false;
            const auto c_spk = core_p2tr(seed, net == 0 ? 0u : 1u, acct, chg, idx, ix, y_odd);
            BOOST_CHECK(c_spk == pub.spent_script_pub_key);
            if (y_odd) ++odd_y;
            ++checked;
        }
        BOOST_TEST_MESSAGE("T2_ASTRA_100_VECTORS source=core checked=" << checked << "/100 odd_y=" << odd_y);
    }
    BOOST_CHECK_EQUAL(checked, 100U);
}

BOOST_AUTO_TEST_SUITE_END()
