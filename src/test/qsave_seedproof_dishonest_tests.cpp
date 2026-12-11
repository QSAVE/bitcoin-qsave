// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Soundness regression tests for the unified seed proof. Each case writes a
// witness that breaks the statement, pushes it through the test-only prover
// (native check and composition degree check both bypassed), and requires the
// PRODUCTION verifier to reject the result.

#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <consensus/qsave/stark/ntt.h>
#include <test/qsave_seedproof_dishonest_prover.h>
#include <crypto/sha256.h>
#include <random.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

//! 32 bytes from the operating system for one proof.
std::array<uint8_t, 32> FreshEntropy()
{
    std::array<uint8_t, 32> e;
    GetStrongRandBytes(e);
    return e;
}

using QSAVE::stark::Fp;
using QSAVE::stark::Fp3;
using namespace QSAVE::seedproof::unified;
using testonly::Trace;

std::array<uint8_t, 64> DSeed(uint8_t tag)
{
    std::array<uint8_t, 64> s{};
    for (size_t i = 0; i < 64; ++i) s[i] = static_cast<uint8_t>((i * 29 + tag * 53 + 0x3C) & 0xFF);
    return s;
}

//! Header for one source family (0 P2PKH, 1 P2SH-P2WPKH, 2 P2WPKH).
std::array<uint8_t, 16> DHeaderFamily(uint8_t family, uint32_t item_index)
{
    std::array<uint8_t, 16> h{};
    h[0] = 'Q'; h[1] = 'D'; h[2] = '4';
    h[3] = 0x01; h[4] = 0x41; h[5] = 0x00; h[6] = 0x02; h[7] = 0x01; // source_profile_id 1
    // Locator, big-endian: family in bits 63-56, account 0, change 0,
    // item_index in bits 38-8, revision 0.
    const uint64_t loc = (uint64_t{family} << 56) | (uint64_t{item_index & 0x7FFFFFFFu} << 8);
    for (int i = 0; i < 8; ++i) h[8 + i] = static_cast<uint8_t>(loc >> (8 * (7 - i)));
    return h;
}

//! The source family every case of this suite runs on: P2WPKH unless
//! QSAVE_TEST_FAMILY names another (0 = P2PKH, 1 = P2SH-P2WPKH). The whole suite, the rank test and
//! the audits can so be run on each shape the proof covers.
uint8_t DFamily()
{
    const char* e = std::getenv("QSAVE_TEST_FAMILY");
    return e != nullptr ? static_cast<uint8_t>(std::atoi(e)) : uint8_t{0x02};
}

//! Where the 20 public bytes sit in the script of a family.
size_t DHashOffsetOf(uint8_t family) { return family == 0x00 ? 3 : 2; }

std::array<uint8_t, 16> DHeader(uint32_t item_index) { return DHeaderFamily(DFamily(), item_index); }

std::array<uint8_t, 32> DPpih(uint8_t tag)
{
    std::array<uint8_t, 32> p{};
    for (size_t i = 0; i < 32; ++i) p[i] = static_cast<uint8_t>((i * 11 + tag + 3) & 0xFF);
    return p;
}

struct Outcome {
    bool proved{false};
    bool accepted{false};
    std::string why;
    std::vector<testonly::Violation> viol;
};

//! Prove `T` with the dishonest prover and run the production verifier on the result.
Outcome ProveAndVerify(const char* name, std::span<const uint8_t> seed, const UnifiedSeedPublicInputs& pub, const Trace& T,
                       const testonly::AuxMutator& mutate = {}, int fri_mode = 0)
{
    Outcome o;
    o.viol = testonly::ListViolationsAux(pub, T, mutate, 64);
    std::set<uint32_t> rows;
    for (const auto& v : o.viol) rows.insert(v.row);
    std::string rows_s;
    for (uint32_t r : rows) rows_s += std::to_string(r) + " ";
    // QSAVE_DISHONEST_NATIVE_ONLY=1 lists the native violations of every case without
    // proving (seconds instead of minutes); used to check the cases themselves. A run
    // in that mode proves nothing about the verifier and says so in its log line.
    if (std::getenv("QSAVE_DISHONEST_NATIVE_ONLY") != nullptr) {
        o.proved = true;
        o.why = "NOT PROVED: native-only run";
    } else {
        const auto res = testonly::ProveFromTraceTampered(seed, pub, T, mutate, fri_mode);
        o.proved = res.ok;
        if (res.ok) o.accepted = VerifyUnifiedSeedStark(res.proof, pub, o.why);
        else o.why = "prover: " + res.error;
    }
    BOOST_TEST_MESSAGE("DISHONEST[" << name << "] native_violations=" << o.viol.size()
                       << " first_constraint=" << (o.viol.empty() ? -1 : static_cast<int>(o.viol[0].constraint))
                       << " rows={ " << rows_s << "} proved=" << o.proved
                       << " verifier=" << (o.accepted ? "ACCEPTED" : "rejected") << " reason=\"" << o.why << "\"");
    return o;
}

//! Rank over Fp by Gaussian elimination.
size_t RankFp(std::vector<std::vector<Fp>> m)
{
    size_t rank = 0;
    const size_t rows = m.size(), cols = rows ? m[0].size() : 0;
    for (size_t c = 0; c < cols && rank < rows; ++c) {
        size_t piv = rank;
        while (piv < rows && m[piv][c].IsZero()) ++piv;
        if (piv == rows) continue;
        std::swap(m[piv], m[rank]);
        const Fp inv = m[rank][c].Inv();
        for (size_t r = rank + 1; r < rows; ++r) {
            if (m[r][c].IsZero()) continue;
            const Fp f = m[r][c] * inv;
            for (size_t k = c; k < cols; ++k) m[r][k] = m[r][k] - f * m[rank][k];
        }
        ++rank;
    }
    return rank;
}

//! Build a faulted trace and the public inputs it actually computes (Cx and
//! HASH160 are read off the trace), so that the boundary constraints hold and
//! the only violated constraints are those of the injected fault.
bool BuildFaultedStatement(std::span<const uint8_t> seed, uint32_t item_index, uint8_t ppih_tag,
                           const testonly::WitnessFaults& faults,
                           UnifiedSeedPublicInputs& pub, Trace& T, uint8_t family = DFamily())
{
    if (!BuildUnifiedPublicInputs(seed, DHeaderFamily(family, item_index), 0, 5000ULL, DPpih(ppih_tag), pub)) return false;
    std::string why;
    std::array<uint8_t, 32> cx{};
    std::array<uint8_t, 20> h160{};
    // Pass 1: the address the faulted derivation reaches. Pass 2: rebuild under that
    // address (the leaf context, and so clause 1, depends on it), then read Cx.
    for (int pass = 0; pass < 2; ++pass) {
        if (!testonly::BuildTrace(seed, pub, faults, T, why)) return false;
        testonly::ReadTraceOutputs(pub, T, cx, h160);
        if (family == 0x03) {
            // P2TR: the public value is x of the output key, read off the pin row.
            std::array<uint8_t, 32> xq{};
            testonly::ReadTraceOutputKey(T, xq);
            std::copy(xq.begin(), xq.end(), pub.spent_script_pub_key.begin() + 2);
        } else {
            std::copy(h160.begin(), h160.end(), pub.spent_script_pub_key.begin() + DHashOffsetOf(family));
        }
    }
    pub.cx = cx;
    return true;
}

struct Case {
    const char* name;
    testonly::WitnessFaults faults;
    uint32_t row_lo, row_hi; //!< every native violation must fall in [row_lo, row_hi]
};

//! Run one fault case. Returns true when the verifier ACCEPTED (a soundness failure).
bool RunFaultCase(const Case& c, uint8_t tag, uint8_t family = DFamily())
{
    const auto seed = DSeed(tag);
    UnifiedSeedPublicInputs pub{};
    Trace T;
    BOOST_REQUIRE_MESSAGE(BuildFaultedStatement(seed, 0, tag, c.faults, pub, T, family), c.name);
    const Outcome o = ProveAndVerify(c.name, seed, pub, T);
    BOOST_CHECK_MESSAGE(!o.viol.empty(), c.name << ": the fault violates NO native constraint (unconstrained join)");
    for (const auto& v : o.viol)
        BOOST_CHECK_MESSAGE(v.row >= c.row_lo && v.row <= c.row_hi,
                            c.name << ": unexpected violation at row " << v.row << " constraint " << v.constraint);
    BOOST_CHECK_MESSAGE(o.proved, c.name << ": dishonest prover produced no proof: " << o.why);
    BOOST_CHECK_MESSAGE(!o.accepted, c.name << ": FALSE WITNESS ACCEPTED BY THE VERIFIER");
    return o.accepted;
}

//! Run a hand-mutated honest trace. `rows` are the only rows allowed to carry violations.
bool RunMutationCase(const char* name, std::span<const uint8_t> seed, const UnifiedSeedPublicInputs& pub,
                     const Trace& T, uint32_t row_lo, uint32_t row_hi, const testonly::AuxMutator& mutate = {})
{
    const Outcome o = ProveAndVerify(name, seed, pub, T, mutate);
    BOOST_CHECK_MESSAGE(!o.viol.empty(), name << ": the mutation violates NO native constraint");
    for (const auto& v : o.viol)
        BOOST_CHECK_MESSAGE(v.row >= row_lo && v.row <= row_hi,
                            name << ": unexpected violation at row " << v.row << " constraint " << v.constraint);
    BOOST_CHECK_MESSAGE(o.proved, name << ": dishonest prover produced no proof: " << o.why);
    BOOST_CHECK_MESSAGE(!o.accepted, name << ": FALSE WITNESS ACCEPTED BY THE VERIFIER");
    return o.accepted;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_seedproof_dishonest_tests, BasicTestingSetup)

// Two hold constraints on the same row are violated by +1 and -1.
// With every constraint weighted 1 the two cancel and the composition is
// unchanged, so the proof verifies. With a random weight they cannot cancel.
BOOST_AUTO_TEST_CASE(spn002_two_violations_cancel_under_weight_one)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 1000ULL, DPpih(1), pub));

    Trace T;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, T, why), why);
    BOOST_REQUIRE(testonly::ListViolations(pub, T, 4).empty());

    // BUS_SEED is read for the last time inside the BIP32 master HMAC. From the
    // first ladder row on, change limb 0 by +1 and limb 1 by -1.
    const uint32_t r0 = L.stage_ladder[0];
    for (uint32_t r = r0; r < L.row_active_end; ++r) {
        T[L.col_bus_seed + 0][r] = T[L.col_bus_seed + 0][r] + Fp::One();
        T[L.col_bus_seed + 1][r] = T[L.col_bus_seed + 1][r] - Fp::One();
    }
    const Outcome o = ProveAndVerify("spn002_cancel_pair", seed, pub, T);
    BOOST_REQUIRE_EQUAL(o.viol.size(), 2u);
    BOOST_CHECK_EQUAL(o.viol[0].row, r0 - 1);
    BOOST_CHECK_EQUAL(o.viol[1].row, r0 - 1);
    BOOST_REQUIRE(o.proved);
    BOOST_CHECK_MESSAGE(!o.accepted, "a witness with two violated hold constraints was ACCEPTED");
}

// ---------------------------------------------------------------------------
// False witnesses for each clause, each join, each bus hold, the
// lookup argument and each boundary constraint.
// ---------------------------------------------------------------------------

// Clause 1 and clause 2 on two different seeds: the statement's soundness core.
BOOST_AUTO_TEST_CASE(spn006_clause_two_seeds)
{
    const auto L = testonly::GetForgeLayout();
    testonly::WitnessFaults f{};
    f.two_seed = true;
    f.seed2 = DSeed(0xEE);
    RunFaultCase({"clause1_vs_clause2_two_seeds", f, L.stage_hmac2 - 1, L.stage_hmac2 - 1}, 0x21);
}

BOOST_AUTO_TEST_CASE(spn006_joins_clause1_and_master)
{
    const auto L = testonly::GetForgeLayout();
    const uint32_t end0 = L.stage_hmac0 + L.hmac_rows - 1;
    const uint32_t end1 = L.stage_hmac1 + L.hmac_rows - 1;
    const uint32_t end2 = L.stage_hmac2 + L.hmac_rows - 1;
    {
        testonly::WitnessFaults f{}; f.qd4_root = true;
        RunFaultCase({"join_hkdf_extract_to_expand_key", f, end0, end0}, 0x22);
    }
    {
        testonly::WitnessFaults f{}; f.auth_secret = true;
        RunFaultCase({"join_hkdf_expand_to_poseidon", f, end1, end1}, 0x23);
    }
    {
        testonly::WitnessFaults f{}; f.master_k_bank = true;
        RunFaultCase({"join_master_hmac_to_master_check", f, end2, end2}, 0x24);
    }
    {
        testonly::WitnessFaults f{}; f.master_k_bus = true;
        RunFaultCase({"join_master_check_to_bus_k", f, L.stage_master_chk + 1, L.stage_master_chk + 1}, 0x25);
    }
    {
        testonly::WitnessFaults f{}; f.master_c = true;
        RunFaultCase({"join_master_hmac_to_bus_c", f, end2, end2}, 0x26);
    }
}

BOOST_AUTO_TEST_CASE(spn006_joins_ckd)
{
    const auto L = testonly::GetForgeLayout();
    const uint32_t blk = L.hmac_rows / 4;
    auto hm = [&](int s) { return L.stage_hmac[s]; };
    {
        testonly::WitnessFaults f{}; f.ckd_step = 0; f.ckd_kmsg = true; // hardened: key from BUS_K
        RunFaultCase({"join_bus_k_to_hardened_ckd_message", f, hm(0) + blk, hm(0) + 2 * blk - 1}, 0x31);
    }
    {
        testonly::WitnessFaults f{}; f.ckd_step = 3; f.ckd_kmsg = true; // normal: x from BUS_SERP_X
        RunFaultCase({"join_bus_serp_x_to_normal_ckd_message", f, hm(3) + blk, hm(3) + 2 * blk - 1}, 0x32);
    }
    {
        testonly::WitnessFaults f{}; f.ckd_step = 4; f.ckd_prefix = true; // normal: prefix from BUS_SERP_PAR
        RunFaultCase({"join_bus_serp_par_to_normal_ckd_message", f, hm(4) + blk, hm(4) + 2 * blk - 1}, 0x33);
    }
    {
        testonly::WitnessFaults f{}; f.ckd_step = 1; f.ckd_ckey = true;
        RunFaultCase({"join_bus_c_to_ckd_hmac_key", f, hm(1), hm(1) + 3 * blk - 1}, 0x34);
    }
    {
        testonly::WitnessFaults f{}; f.ckd_step = 2; f.ckd_il = true;
        RunFaultCase({"join_ckd_hmac_to_modn_il", f, hm(2) + L.hmac_rows - 1, hm(2) + L.hmac_rows - 1}, 0x35);
    }
    {
        testonly::WitnessFaults f{}; f.ckd_step = 3; f.ckd_cout = true;
        RunFaultCase({"join_ckd_hmac_to_bus_c", f, hm(3) + L.hmac_rows - 1, hm(3) + L.hmac_rows - 1}, 0x36);
    }
    {
        testonly::WitnessFaults f{}; f.ckd_step = 4; f.modn_kout = true;
        RunFaultCase({"join_modn_to_bus_k", f, L.stage_modn[4] + 3, L.stage_modn[4] + 3}, 0x37);
    }
}

BOOST_AUTO_TEST_CASE(spn006_joins_ladder_and_leaf)
{
    const auto L = testonly::GetForgeLayout();
    const uint32_t ro = 256 * 72; // read-out rows follow the 256 bit blocks
    {
        testonly::WitnessFaults f{}; f.ladder = 2; f.ladder_k = true;
        RunFaultCase({"join_bus_k_to_leaf_ladder_scalar", f, L.stage_ladder[2] + ro, L.stage_ladder[2] + ro}, 0x41);
    }
    {
        testonly::WitnessFaults f{}; f.ladder = 0; f.ladder_k = true;
        RunFaultCase({"join_bus_k_to_parent_ladder_scalar", f, L.stage_ladder[0] + ro, L.stage_ladder[0] + ro}, 0x42);
    }
    {
        testonly::WitnessFaults f{}; f.ladder = 2; f.ladder_x = true;
        RunFaultCase({"join_leaf_ladder_x_to_bus_serp", f, L.stage_ladder[2] + ro + 13, L.stage_ladder[2] + ro + 13}, 0x43);
    }
    {
        testonly::WitnessFaults f{}; f.ladder = 1; f.ladder_par = true;
        RunFaultCase({"join_ladder_parity_to_bus_serp", f, L.stage_ladder[1] + ro + 13, L.stage_ladder[1] + ro + 13}, 0x44);
    }
    {
        testonly::WitnessFaults f{}; f.sha_in = true;
        RunFaultCase({"join_bus_serp_x_to_sha256", f, L.stage_sha256_load, L.stage_sha256_load}, 0x45);
    }
    {
        testonly::WitnessFaults f{}; f.sha_in_prefix = true;
        RunFaultCase({"join_bus_serp_par_to_sha256", f, L.stage_sha256_load, L.stage_sha256_load}, 0x46);
    }
    {
        testonly::WitnessFaults f{}; f.sha_out = true;
        RunFaultCase({"join_sha256_to_bus_c", f, L.stage_sha256 + 63, L.stage_sha256 + 63}, 0x47);
    }
    {
        testonly::WitnessFaults f{}; f.ripe_in = true;
        RunFaultCase({"join_bus_c_to_ripemd160", f, L.stage_swap, L.stage_swap}, 0x48);
    }
}

BOOST_AUTO_TEST_CASE(spn006_bus_holds)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0x51);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x51), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());

    // Change one limb of a bus from a row after its last reader to the end of the
    // active region. The only constraint that can notice is the hold at from - 1.
    auto shift = [&](const char* name, uint32_t col, uint32_t from) {
        Trace T = honest;
        for (uint32_t r = from; r < L.row_active_end; ++r) T[col][r] = T[col][r] + Fp::One();
        RunMutationCase(name, seed, pub, T, from - 1, from - 1);
    };
    shift("hold_bus_seed", L.col_bus_seed + 5, L.stage_ladder[0]);
    shift("hold_bus_k", L.col_bus_k + 3, L.stage_sha256);
    // The chain-code bus after its last reader. For P2SH-P2WPKH the second SHA-256 writes
    // the bus again and the second byte swap reads it.
    const bool p2sh = DFamily() == 0x01;
    shift("hold_bus_c", L.col_bus_c + 2, (p2sh ? L.stage_ripemd2 : L.stage_ripemd) + 10);
    if (p2sh) {
        // Between the first byte swap and the row that writes the bus again: only the hold
        // before the changed rows can notice (the last changed row is the writer's, whose
        // own hold is off and whose next row is the honest new value).
        Trace T = honest;
        const uint32_t from = L.stage_ripemd + 10;
        for (uint32_t r = from; r <= L.stage_sha256b + 63; ++r) T[L.col_bus_c + 2][r] = T[L.col_bus_c + 2][r] + Fp::One();
        RunMutationCase("hold_bus_c_between_the_two_hash_passes", seed, pub, T, from - 1, from - 1);
    }
    shift("hold_bus_serp_x", L.col_bus_serp_x + 7, L.stage_sha256 + 5);
    shift("hold_bus_serp_par", L.col_bus_serp_par, L.stage_sha256 + 5);
}

// A fingerprint of the proof of each shape. The test-only prover
// takes no entropy, so the same seed, record and build give the same commitments: the three
// Merkle roots, the out-of-domain values, the FRI roots and the remainder, which are the
// bytes before the grinding nonce. (The nonce is found by a parallel search that returns
// whichever valid nonce a thread finds first, so the nonce, the query positions and the
// openings after it differ from run to run of one binary.) Two builds
// whose proofs for a shape have the same "commitments_sha256" committed to the same trace,
// the same lookup columns and the same quotient under the same challenges: the same
// constraint list in the same order. QSAVE_FP_FAMILIES="2,0,1" names the families.
// QSAVE_FP_WRITE_DIR writes each proof to <dir>/proof_fam<f>.bin; QSAVE_FP_READ_DIR reads
// the proofs another build wrote and runs this build's production verifier on them.
// The mask stream is keyed by the caller's
// secret, the statement and the witness, on the ground that two runs which
// agree on all of these "produce the same proof byte for byte, which shows nothing new". The
// grinding search, if it returned whichever valid nonce a thread found first, would let two
// such runs give two nonces, two sets of query positions and two sets of openings of the same
// masked polynomials: up to twice the openings the tail rows are counted for. The prover
// returns the smallest valid nonce. This test makes the same proof four times with the
// production prover and the same entropy (the case the mask key is meant to make harmless)
// and requires the same bytes each time; a fifth proof with other entropy must share no
// commitment with them.
BOOST_AUTO_TEST_CASE(r5_same_inputs_same_proof)
{
    const auto seed = DSeed(0xE2);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(3), 0, 5000ULL, DPpih(0xE2), pub));
    std::array<uint8_t, 32> entropy{};
    for (size_t i = 0; i < 32; ++i) entropy[i] = static_cast<uint8_t>(0xA5 ^ (i * 7));
    std::vector<std::vector<uint8_t>> proofs;
    std::set<std::string> nonces, whole;
    const int runs = 4;
    for (int i = 0; i < runs; ++i) {
        const auto res = ProveUnifiedSeedStark(seed, pub, entropy);
        BOOST_REQUIRE_MESSAGE(res.ok, res.error);
        std::string why;
        BOOST_CHECK_MESSAGE(VerifyUnifiedSeedStark(res.proof, pub, why), why);
        const size_t pre = 4 + 3 * 32 + 957 * 24 + 5 * 32 + size_t{res.rows >> 10} * 24;
        BOOST_REQUIRE_GT(res.proof.size(), pre + 8);
        uint8_t h[32];
        CSHA256().Write(res.proof.data(), res.proof.size()).Finalize(h);
        const std::string nonce = HexStr(std::span<const uint8_t>(res.proof.data() + pre, 8));
        nonces.insert(nonce);
        whole.insert(HexStr(h));
        BOOST_TEST_MESSAGE("SAME_INPUTS run=" << i << " bytes=" << res.proof.size() << " nonce=" << nonce << " sha256=" << HexStr(h)
                           << " commitments_equal_to_run_0=" << (proofs.empty() || std::equal(res.proof.begin(), res.proof.begin() + pre, proofs[0].begin())));
        if (!proofs.empty()) BOOST_CHECK(std::equal(res.proof.begin(), res.proof.begin() + pre, proofs[0].begin()));
        proofs.push_back(res.proof);
    }
    BOOST_TEST_MESSAGE("SAME_INPUTS runs=" << runs << " distinct_nonces=" << nonces.size() << " distinct_proofs=" << whole.size());
    BOOST_CHECK_MESSAGE(whole.size() == 1, "the same inputs and entropy gave " << whole.size() << " different proofs");
    // No nonce just below the one returned passes the grinding check (through the production
    // verifier: the proof with that nonce in place must be refused with the reason "grinding").
    {
        const size_t pre = 4 + 3 * 32 + 957 * 24 + 5 * 32 + 64 * 24;
        uint64_t nonce = 0;
        for (int i = 7; i >= 0; --i) nonce = (nonce << 8) | proofs[0][pre + i];
        unsigned smaller_passing = 0;
        // Each try is a whole verification up to the grinding check, so only the sixteen
        // nonces just below are tried here; that every smaller one fails is by construction
        // of the search (see the engine).
        const uint64_t lim = std::min<uint64_t>(nonce, 16);
        for (uint64_t n = nonce - lim; n < nonce; ++n) {
            std::vector<uint8_t> bad = proofs[0];
            for (int i = 0; i < 8; ++i) bad[pre + i] = static_cast<uint8_t>(n >> (8 * i));
            std::string why;
            const bool ok = VerifyUnifiedSeedStark(bad, pub, why);
            BOOST_CHECK(!ok);
            if (why != "grinding") ++smaller_passing;
        }
        BOOST_TEST_MESSAGE("SAME_INPUTS nonce=" << nonce << " smaller_nonces_tried=" << lim << " of_those_passing_the_grinding_check=" << smaller_passing);
        BOOST_CHECK_EQUAL(smaller_passing, 0U);
    }
    std::array<uint8_t, 32> other = entropy;
    other[0] ^= 1;
    const auto res2 = ProveUnifiedSeedStark(seed, pub, other);
    BOOST_REQUIRE(res2.ok);
    BOOST_CHECK(!std::equal(res2.proof.begin() + 4, res2.proof.begin() + 4 + 32, proofs[0].begin() + 4));
}

// The verifier does its most expensive step (the public control columns at the
// out-of-domain point) last, after the checks that cost a hash or a Merkle path. Each malformed proof below must be
// refused with a reason that belongs to a cheap check, and the time of each refusal is printed
// beside the time of an honest verification. (No bound on the times is asserted: they depend
// on the load of the machine.)
namespace {
//! One shape through the cheap-refusal cases. `shape` only labels the output.
void RefusesCheaplyFirst(const char* shape, const std::array<uint8_t, 64>& seed, const UnifiedSeedPublicInputs& pub)
{
    const auto res = ProveUnifiedSeedStark(seed, pub, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(res.ok, res.error);
    const size_t pre = 4 + 3 * 32 + 957 * 24 + 5 * 32 + size_t{res.rows >> 10} * 24; // bytes before the nonce
    auto timed = [&](const char* name, const std::vector<uint8_t>& proof, const UnifiedSeedPublicInputs& p, bool expect, const char* reason_has) {
        std::string why;
        const auto t0 = std::chrono::steady_clock::now();
        const bool ok = VerifyUnifiedSeedStark(proof, p, why);
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        BOOST_TEST_MESSAGE("FAIL_FAST shape=" << shape << " rows=" << res.rows << " case=" << name << " bytes=" << proof.size() << " verifier=" << (ok ? "ACCEPTED" : "rejected")
                           << " reason=\"" << why << "\" ms=" << ms);
        BOOST_CHECK_MESSAGE(ok == expect, name << ": wrong verdict");
        if (reason_has != nullptr) BOOST_CHECK_MESSAGE(why.find(reason_has) != std::string::npos, name << ": reason was \"" << why << "\"");
        return ms;
    };
    timed("honest", res.proof, pub, true, nullptr);
    timed("honest_again", res.proof, pub, true, nullptr);
    {
        std::vector<uint8_t> cut(res.proof.begin(), res.proof.begin() + pre + 8); // header and nonce only
        timed("cut_to_the_fixed_header", cut, pub, false, "openings");
        std::vector<uint8_t> cut2(res.proof.begin(), res.proof.begin() + 2000);
        timed("cut_inside_the_out_of_domain_values", cut2, pub, false, "truncated");
    }
    {
        std::vector<uint8_t> bad = res.proof;
        bad[4 + 3 * 32 + 957 * 24 + 5] ^= 0x01; // a bit of the first FRI root
        timed("bit_in_an_fri_root", bad, pub, false, "grinding");
        bad = res.proof; bad[10] ^= 0x01;        // a bit of the trace root
        timed("bit_in_the_trace_root", bad, pub, false, "grinding");
        bad = res.proof; bad[4 + 3 * 32 + 7] ^= 0x01; // a bit of an out-of-domain value
        timed("bit_in_an_out_of_domain_value", bad, pub, false, "grinding");
        bad = res.proof; bad[pre] ^= 0x01;       // the nonce
        timed("bit_in_the_nonce", bad, pub, false, "grinding");
        bad = res.proof; bad[bad.size() - 5] ^= 0x01; // the last Merkle path
        timed("bit_in_the_last_merkle_path", bad, pub, false, nullptr);
        bad = res.proof; bad[pre + 8 + 3] ^= 0x01;    // the first opened trace value
        timed("bit_in_the_first_opened_value", bad, pub, false, "openings");
    }
    {
        // The honest proof under another statement: the preamble differs, so the grinding check fails.
        UnifiedSeedPublicInputs p = pub;
        p.spent_amount += 1;
        timed("honest_proof_other_amount", res.proof, p, false, "grinding");
    }
}
} // namespace

// The 2^16-row shape (P2WPKH) and the 2^17-row P2TR key-path shape: the
// same engine verifies both, so the order of its checks (grinding and openings before the
// out-of-domain composition check) must hold for both.
BOOST_AUTO_TEST_CASE(r5_verifier_refuses_cheaply_first)
{
    const auto seed = DSeed(0xE3);
    {
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(4), 0, 5000ULL, DPpih(0xE3), pub));
        RefusesCheaplyFirst("p2wpkh", seed, pub);
    }
    {
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(0x03, 4), 0, 5000ULL, DPpih(0xE3), pub));
        RefusesCheaplyFirst("p2tr", seed, pub);
    }
}

namespace {
//! Bytes of a proof before the grinding nonce: magic, three roots, 957 out-of-domain values,
//! five FRI roots, and the remainder (rows / 1024 coefficients), 24 bytes per value.
size_t CommitmentBytes(uint32_t rows) { return 4 + 3 * 32 + 957 * 24 + 5 * 32 + size_t{rows >> 10} * 24; }
std::string CommitmentsHash(const std::vector<uint8_t>& proof, uint32_t rows)
{
    const size_t n = std::min(proof.size(), CommitmentBytes(rows));
    uint8_t h[32];
    CSHA256().Write(proof.data(), n).Finalize(h);
    std::string nonce = proof.size() >= n + 8 ? HexStr(std::span<const uint8_t>(proof.data() + n, 8)) : std::string("?");
    return HexStr(h) + " nonce=" + nonce;
}
} // namespace

BOOST_AUTO_TEST_CASE(r5_proof_fingerprint)
{
    std::vector<uint8_t> fams = {0x02, 0x00, 0x01};
    if (const char* e = std::getenv("QSAVE_FP_FAMILIES")) {
        fams.clear();
        for (const char* q = e; *q; ++q) if (*q >= '0' && *q <= '9') fams.push_back(static_cast<uint8_t>(*q - '0'));
    }
    const char* wdir = std::getenv("QSAVE_FP_WRITE_DIR");
    const char* rdir = std::getenv("QSAVE_FP_READ_DIR");
    const auto seed = DSeed(0xE1);
    for (uint8_t fam : fams) {
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE_MESSAGE(BuildUnifiedPublicInputs(seed, DHeaderFamily(fam, 7), 0, 5000ULL, DPpih(0xE1), pub), "family " << unsigned(fam));
        if (rdir != nullptr) {
            const std::string path = std::string(rdir) + "/proof_fam" + std::to_string(fam) + ".bin";
            std::vector<uint8_t> proof;
            if (FILE* f = std::fopen(path.c_str(), "rb")) {
                uint8_t buf[65536];
                size_t n;
                while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) proof.insert(proof.end(), buf, buf + n);
                std::fclose(f);
            }
            BOOST_REQUIRE_MESSAGE(!proof.empty(), "cannot read " << path);
            uint8_t h[32];
            CSHA256().Write(proof.data(), proof.size()).Finalize(h);
            std::string why;
            const bool ok = VerifyUnifiedSeedStark(proof, pub, why);
            BOOST_CHECK_MESSAGE(ok, "family " << unsigned(fam) << ": proof of the other build refused: " << why);
            BOOST_TEST_MESSAGE("FINGERPRINT_READ family=" << unsigned(fam) << " bytes=" << proof.size()
                               << " commitments_sha256=" << CommitmentsHash(proof, fam == 0x03 ? (1u << 17) : (1u << 16)) << " whole_sha256=" << HexStr(h)
                               << " this_build_verifier=" << (ok ? "ACCEPTED" : "rejected") << " format_byte=" << unsigned(proof[3]));
            continue;
        }
        Trace T;
        std::string why;
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, T, why), why);
        const uint32_t ncon = testonly::CountConstraints(pub);
        const auto res = testonly::ProveFromTrace(seed, pub, std::move(T));
        BOOST_REQUIRE_MESSAGE(res.ok, res.error);
        uint8_t h[32];
        CSHA256().Write(res.proof.data(), res.proof.size()).Finalize(h);
        const bool ok = VerifyUnifiedSeedStark(res.proof, pub, why);
        BOOST_CHECK_MESSAGE(ok, why);
        BOOST_TEST_MESSAGE("FINGERPRINT family=" << unsigned(fam) << " rows=" << res.rows << " constraints=" << ncon << " bytes=" << res.proof.size()
                           << " format_byte=" << unsigned(res.proof[3]) << " commitments_sha256=" << CommitmentsHash(res.proof, res.rows)
                           << " whole_sha256=" << HexStr(h) << " verifier=" << (ok ? "ACCEPTED" : "rejected"));
        if (wdir != nullptr) {
            const std::string path = std::string(wdir) + "/proof_fam" + std::to_string(fam) + ".bin";
            FILE* f = std::fopen(path.c_str(), "wb");
            BOOST_REQUIRE_MESSAGE(f != nullptr, "cannot write " << path);
            std::fwrite(res.proof.data(), 1, res.proof.size(), f);
            std::fclose(f);
        }
    }
}

BOOST_AUTO_TEST_CASE(spn006_lookup_argument)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0x61);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x61), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);

    // (a) A byte out of range. On the second row of a mod-n addition each 16-bit limb
    // of the child key is split as lo + 256 * hi. Write lo + 256 and hi - 1: the limb
    // is unchanged, so the arithmetic constraints still hold, and the multiplicities are
    // corrected for the two bytes that left and the one in-range byte that arrived. Only
    // the value lo + 256, which the table does not hold, is left unbalanced.
    {
        Trace T = honest;
        const uint32_t row = L.stage_modn[2] + 1;
        int limb = -1;
        for (int l = 0; l < 16 && limb < 0; ++l)
            if (T[L.col_bytes + 2 * l + 1][row].m_val >= 1) limb = l;
        BOOST_REQUIRE(limb >= 0);
        const uint64_t lo = T[L.col_bytes + 2 * limb][row].m_val;
        const uint64_t hi = T[L.col_bytes + 2 * limb + 1][row].m_val;
        BOOST_REQUIRE(lo < 256 && hi < 256);
        T[L.col_bytes + 2 * limb][row] = Fp(lo + 256); // 256..511: not a byte
        T[L.col_bytes + 2 * limb + 1][row] = Fp(hi - 1);
        T[L.col_lu_mult][lo] = T[L.col_lu_mult][lo] - Fp::One();
        T[L.col_lu_mult][hi] = T[L.col_lu_mult][hi] - Fp::One();
        T[L.col_lu_mult][hi - 1] = T[L.col_lu_mult][hi - 1] + Fp::One();
        RunMutationCase("lookup_byte_out_of_range", seed, pub, T, 0, L.N - 1);
    }
    // (b) A wrong multiplicity.
    {
        Trace T = honest;
        T[L.col_lu_mult][7] = T[L.col_lu_mult][7] + Fp::One();
        RunMutationCase("lookup_wrong_multiplicity", seed, pub, T, 0, L.N - 1);
    }
}

BOOST_AUTO_TEST_CASE(spn006_boundary_constraints)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0x71);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x71), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);

    // (a) Cx output: the trace computes the honest Cx, the public input claims another.
    {
        UnifiedSeedPublicInputs bad = pub;
        bad.cx[8] ^= 0x01; // low byte of the second limb: stays canonical
        RunMutationCase("boundary_cx_output", seed, bad, honest, L.stage_poseidon + 30, L.stage_poseidon + 30);
    }
    // (b) HASH160: move the first output word by 2^32 and absorb it in the carry cell,
    // so the combine equation still holds and only the boundary sees the difference.
    {
        Trace T = honest;
        const uint32_t row = L.stage_ripemd + 80;
        const uint32_t out = L.col_r_base + 286, cc = L.col_r_base + 291;
        const Fp two32(uint64_t{1} << 32);
        if (T[cc][row].m_val >= 1) {
            T[cc][row] = T[cc][row] - Fp::One();
            T[out][row] = T[out][row] + two32;
        } else {
            T[cc][row] = T[cc][row] + Fp::One();
            T[out][row] = T[out][row] - two32;
        }
        RunMutationCase("boundary_hash160", seed, pub, T, row, row);
    }
}

// ---------------------------------------------------------------------------
// Further checks: the selector columns, the shared columns, the HMAC pads, the ladder
// readout and the mod-n carries.
// ---------------------------------------------------------------------------

BOOST_AUTO_TEST_CASE(spn006_selector_audit_and_constraint_count)
{
    const auto seed = DSeed(0x81);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x81), pub));
    const auto problems = testonly::SelectorAudit(pub);
    for (const auto& s : problems) BOOST_ERROR("selector audit: " << s);
    BOOST_TEST_MESSAGE("SELECTOR_AUDIT problems=" << problems.size()
                       << " constraints_per_row=" << testonly::CountConstraints(pub));
}

// Shared working area: E_BYTES (the 48 lookup slots) lies over Band H's bit banks.
// On a SHA-512 row the lookup is inactive, so nothing range-checks those cells as
// bytes; Band H's own booleanity must catch a value that is not a bit.
BOOST_AUTO_TEST_CASE(spn006_shared_columns_lookup_inactive)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0x82);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x82), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    const uint32_t col = L.col_h_bits + 2 * 64 + 45;
    BOOST_REQUIRE(col >= L.col_bytes && col < L.col_bytes + 48);
    Trace T = honest;
    const uint32_t row = L.stage_hmac[0] + 2;
    T[col][row] = T[col][row] + Fp(2);
    RunMutationCase("shared_columns_non_bit_on_lookup_inactive_row", seed, pub, T, row, row);
}

// Band H bank 3 on even rows t < 16: key XOR ipad / opad.
BOOST_AUTO_TEST_CASE(spn006_hmac_ipad_opad)
{
    const auto L = testonly::GetForgeLayout();
    const uint32_t blk = L.hmac_rows / 4;
    {
        testonly::WitnessFaults f{}; f.hmac_base = L.stage_hmac[1]; f.hmac_ipad = true;
        RunFaultCase({"hmac_wrong_ipad_xor", f, L.stage_hmac[1], L.stage_hmac[1] + blk - 1}, 0x83);
    }
    {
        testonly::WitnessFaults f{}; f.hmac_base = L.stage_hmac[1]; f.hmac_opad = true;
        RunFaultCase({"hmac_wrong_opad_xor", f, L.stage_hmac[1] + 2 * blk, L.stage_hmac[1] + 3 * blk - 1}, 0x84);
    }
}

// Band E: the last read-out row (ro2, sub-row 3) carries Rx (bank 7) and Ry (bank 8)
// into the canonical-form rows.
BOOST_AUTO_TEST_CASE(spn006_ladder_readout_hold)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0x85);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x85), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    const uint32_t ro = L.stage_ladder[2] + 256 * 72;
    const uint32_t hc = ro + 12; // E_CANON_X row; ro + 11 is ro2 sub-row 3
    for (int bank : {7, 8}) {
        Trace T = honest;
        const uint32_t col = L.col_bank + bank * 16 + 1;
        const Fp d = (T[col][hc].m_val < 0xFFFF) ? Fp::One() : (Fp::Zero() - Fp::One());
        T[col][hc] = T[col][hc] + d;
        T[col][hc + 1] = T[col][hc + 1] + d;
        RunMutationCase(bank == 7 ? "ladder_rx_changed_after_readout" : "ladder_ry_changed_after_readout",
                        seed, pub, T, ro + 11, hc + 1);
    }
}

// Band M: the carries of I_L + k_par - k_child - q n are stored offset by 2 in lookup
// slots, so the lookup allows 0..255 where the honest range is 0..4. Take a carry
// out of its honest range (still a byte, multiplicities corrected) and see whether
// the addition can still be made to hold.
BOOST_AUTO_TEST_CASE(spn006_modn_carry_out_of_range)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0x86);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x86), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    const uint32_t row = L.stage_modn[2];
    {
        // (a) carry 3 moved to 200; nothing else changed.
        Trace T = honest;
        const uint32_t col = L.col_bytes + 32 + 3;
        const uint64_t was = T[col][row].m_val;
        BOOST_REQUIRE(was <= 4);
        T[col][row] = Fp(200);
        T[L.col_lu_mult][was] = T[L.col_lu_mult][was] - Fp::One();
        T[L.col_lu_mult][200] = T[L.col_lu_mult][200] + Fp::One();
        RunMutationCase("modn_carry_out_of_range", seed, pub, T, row, row);
    }
    {
        // (b) the same carry raised by one and the next limb of k_child raised by one on
        // this row, which repairs limb 4 of the addition and leaves limb 3 short by 2^16.
        Trace T = honest;
        const uint32_t col = L.col_bytes + 32 + 3;
        const uint64_t was = T[col][row].m_val;
        const uint32_t kc = L.col_bank + 16 + 4;
        if (was <= 4 && T[kc][row].m_val < 0xFFFF) {
            T[col][row] = Fp(was + 1);
            T[L.col_lu_mult][was] = T[L.col_lu_mult][was] - Fp::One();
            T[L.col_lu_mult][was + 1] = T[L.col_lu_mult][was + 1] + Fp::One();
            for (uint32_t r = row; r < row + 4; ++r) T[kc][r] = T[kc][r] + Fp::One();
            RunMutationCase("modn_carry_shifted_into_next_limb", seed, pub, T, row, row + 4);
        }
    }
}

// ---------------------------------------------------------------------------
// The hypotheses of the hiding argument, checked on a real proof made
// by the production prover and accepted by the production verifier.
//
// The argument says the opened field elements are
// distributed independently of the witness when
//   (1) the query positions are distinct, z is outside the base field and off the
//       trace domain, g z is not a conjugate of z, and gamma is non-zero;
//   (2) for a trace or aux column, the linear map from its R random tail rows to its
//       values at every point the proof depends on (z, g z, each x_i and each g x_i)
//       has full row rank: the "masking matrix", entries L_r(y) for tail rows r;
//   (3) for a blinding polynomial of degree < d, the map from its d coefficients to
//       its values at z and at each x_i has full row rank.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(spn004_hiding_hypotheses_on_real_proof)
{
    const auto seed = DSeed(0x91);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0x91), pub));
    const auto res = ProveUnifiedSeedStark(seed, pub, FreshEntropy()); // production prover
    BOOST_REQUIRE_MESSAGE(res.ok, res.error);
    std::string why;
    BOOST_REQUIRE_MESSAGE(VerifyUnifiedSeedStark(res.proof, pub, why), why); // production verifier
    testonly::ProofChallenges ch{};
    BOOST_REQUIRE(testonly::ReplayProofChallenges(pub, res.proof, ch));

    const size_t N = size_t{1} << ch.logN, M = N << ch.logB, q = ch.q, R = ch.R, d = ch.chunk_blind;
    const Fp shift(Fp::GENERATOR), wM = Fp::RootOfUnity(M), g = Fp::RootOfUnity(N);
    const Fp n_inv = Fp(static_cast<uint64_t>(N)).Inv();
    const Fp3 z = ch.z, gz = z.MulBase(g);

    // (1) the challenges.
    BOOST_REQUIRE_EQUAL(ch.positions.size(), q);
    for (size_t i = 1; i < q; ++i) BOOST_CHECK_MESSAGE(ch.positions[i - 1] < ch.positions[i], "query positions not distinct");
    BOOST_CHECK_MESSAGE(!(z.c1.IsZero() && z.c2.IsZero()), "z lies in the base field");
    BOOST_CHECK_MESSAGE(!(z.Pow(N) == Fp3::One()), "z lies on the trace domain");
    BOOST_CHECK_MESSAGE(!(gz == z) && !(gz == z.Frobenius()) && !(gz == z.Frobenius().Frobenius()),
                        "g z is a conjugate of z");
    BOOST_CHECK_MESSAGE(!ch.gamma.IsZero(), "gamma is zero");

    // Base-field points a column is evaluated at: every x_i and every g x_i. Two of them
    // can coincide (x_j = g x_i); a repeated point is the same equation, counted once.
    std::vector<Fp> xs;
    for (size_t pos : ch.positions) xs.push_back(shift * wM.Pow(pos));
    std::set<uint64_t> seen;
    std::vector<Fp> pts;
    for (const Fp& x : xs) {
        for (const Fp& y : {x, x * g}) {
            if (seen.insert(y.m_val).second) pts.push_back(y);
        }
    }
    for (const Fp& y : pts) BOOST_CHECK_MESSAGE(!(y.Pow(N) == Fp::One()), "an opened point lies on the trace domain");

    // (2) masking matrix. A column is T(y) = sum_r L_r(y) T_r over the N rows, with
    // L_r(y) = w^r (y^N - 1) / (N (y - w^r)). Take the columns r of the R tail rows.
    std::vector<Fp> wr(R);
    for (size_t j = 0; j < R; ++j) wr[j] = g.Pow(N - R + j);
    std::vector<std::vector<Fp>> mask;
    for (const Fp& y : pts) {
        const Fp c = (y.Pow(N) - Fp::One()) * n_inv;
        std::vector<Fp> row(R);
        for (size_t j = 0; j < R; ++j) row[j] = c * wr[j] * (y - wr[j]).Inv();
        mask.push_back(row);
    }
    for (const Fp3& y : {z, gz}) {
        const Fp3 c = (y.Pow(N) - Fp3::One()).MulBase(n_inv);
        std::vector<Fp> r0(R), r1(R), r2(R);
        for (size_t j = 0; j < R; ++j) {
            const Fp3 v = c.MulBase(wr[j]) * (y - Fp3(wr[j])).Inv();
            r0[j] = v.c0; r1[j] = v.c1; r2[j] = v.c2;
        }
        mask.push_back(r0); mask.push_back(r1); mask.push_back(r2);
    }
    const size_t n_eq = mask.size();
    BOOST_CHECK_LE(n_eq, 2 * q + 6);
    BOOST_CHECK_MESSAGE(n_eq <= R, "more opened equations (" << n_eq << ") than random tail rows (" << R << ")");
    const size_t mask_rank = RankFp(mask);
    BOOST_CHECK_EQUAL(mask_rank, n_eq);
    {
        // The Lagrange formula used above is the right one: the L_r(y) sum to one over all rows.
        const Fp y = xs[0];
        const Fp c = (y.Pow(N) - Fp::One()) * n_inv;
        Fp sum = Fp::Zero(), w = Fp::One();
        for (size_t r = 0; r < N; ++r, w = w * g) sum = sum + c * w * (y - w).Inv();
        BOOST_CHECK(sum == Fp::One());
    }

    // (3) chunk blinding: b(X) of degree < d at each x_i (one equation) and at z (three).
    std::vector<std::vector<Fp>> blind;
    for (const Fp& x : xs) {
        std::vector<Fp> row(d);
        Fp pw = Fp::One();
        for (size_t k = 0; k < d; ++k, pw = pw * x) row[k] = pw;
        blind.push_back(row);
    }
    {
        std::vector<Fp> r0(d), r1(d), r2(d);
        Fp3 pw = Fp3::One();
        for (size_t k = 0; k < d; ++k, pw = pw * z) { r0[k] = pw.c0; r1[k] = pw.c1; r2[k] = pw.c2; }
        blind.push_back(r0); blind.push_back(r1); blind.push_back(r2);
    }
    BOOST_CHECK_LE(blind.size(), d);
    const size_t blind_rank = RankFp(blind);
    BOOST_CHECK_EQUAL(blind_rank, q + 3);

    BOOST_TEST_MESSAGE("HIDING_HYPOTHESES q=" << q << " R=" << R << " d=" << d << " distinct_base_points=" << pts.size()
                       << " column_equations=" << n_eq << " mask_rank=" << mask_rank
                       << " blind_equations=" << blind.size() << " blind_rank=" << blind_rank
                       << " proof_bytes=" << res.proof_bytes << " prove_s=" << res.prove_seconds);
}

// ---------------------------------------------------------------------------
// One mask key must never serve two different sets of opening points.
//
// The same seed and the same spend are proved under two parameter sets (q - 3 and q
// queries). For main column 0 the test takes the random tail rows each prover used
// and the equations each proof opens on them (z, g z, every x_i and g x_i). If the two
// provers used the same tail rows, the equations of both proofs fall on the same R
// unknowns: more equations than unknowns, so the surplus equations are linear
// equations on the secret rows. The test fails in that case. If the tail rows differ,
// each proof's equations fall on its own R unknowns and each block has full row rank.
// Entropy is held fixed (all zero) so that the separation is shown to come from the
// derivation and not from fresh randomness.
namespace {
std::vector<std::vector<Fp>> MaskEquations(const testonly::ProofChallenges& ch)
{
    const size_t N = size_t{1} << ch.logN, M = N << ch.logB, R = ch.R;
    const Fp shift(Fp::GENERATOR), wM = Fp::RootOfUnity(M), g = Fp::RootOfUnity(N);
    const Fp n_inv = Fp(static_cast<uint64_t>(N)).Inv();
    std::set<uint64_t> seen;
    std::vector<Fp> pts;
    for (size_t pos : ch.positions) {
        const Fp x = shift * wM.Pow(pos);
        for (const Fp& y : {x, x * g}) if (seen.insert(y.m_val).second) pts.push_back(y);
    }
    std::vector<Fp> wr(R);
    for (size_t j = 0; j < R; ++j) wr[j] = g.Pow(N - R + j);
    std::vector<std::vector<Fp>> rows;
    for (const Fp& y : pts) {
        const Fp c = (y.Pow(N) - Fp::One()) * n_inv;
        std::vector<Fp> row(R);
        for (size_t j = 0; j < R; ++j) row[j] = c * wr[j] * (y - wr[j]).Inv();
        rows.push_back(row);
    }
    const Fp3 z = ch.z;
    for (const Fp3& y : {z, z.MulBase(g)}) {
        const Fp3 c = (y.Pow(N) - Fp3::One()).MulBase(n_inv);
        std::vector<Fp> r0(R), r1(R), r2(R);
        for (size_t j = 0; j < R; ++j) {
            const Fp3 v = c.MulBase(wr[j]) * (y - Fp3(wr[j])).Inv();
            r0[j] = v.c0; r1[j] = v.c1; r2[j] = v.c2;
        }
        rows.push_back(r0); rows.push_back(r1); rows.push_back(r2);
    }
    return rows;
}
bool SameTail(const std::vector<Fp>& a, const std::vector<Fp>& b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) if (!(a[i] == b[i])) return false;
    return true;
}
size_t SharedValues(const std::vector<Fp>& a, const std::vector<Fp>& b)
{
    std::set<uint64_t> s;
    for (const Fp& x : a) s.insert(x.m_val);
    size_t n = 0;
    for (const Fp& x : b) n += s.count(x.m_val);
    return n;
}
} // namespace

BOOST_AUTO_TEST_CASE(spn008_masks_not_shared_between_parameter_sets)
{
    const auto seed = DSeed(0xA1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xA1), pub));
    testonly::ProofChallenges ch0{};
    {
        // production parameters, read from a capture-only run
        testonly::ProveVariant v; v.capture_only = true;
        std::vector<Fp> t;
        (void)testonly::ProveVariantCapture(seed, pub, v, t);
        BOOST_REQUIRE(!t.empty());
        ch0.R = static_cast<uint32_t>(t.size());
    }
    testonly::ProveVariant vb;                       // production q
    std::vector<Fp> tailB;
    const auto B = testonly::ProveVariantCapture(seed, pub, vb, tailB);
    BOOST_REQUIRE_MESSAGE(B.ok, B.error);
    testonly::ProofChallenges chB{};
    BOOST_REQUIRE(testonly::ReplayVariantChallenges(pub, B.proof, vb, chB));
    testonly::ProveVariant va; va.q = chB.q - 3;     // a second parameter set
    std::vector<Fp> tailA;
    const auto A = testonly::ProveVariantCapture(seed, pub, va, tailA);
    BOOST_REQUIRE_MESSAGE(A.ok, A.error);
    testonly::ProofChallenges chA{};
    BOOST_REQUIRE(testonly::ReplayVariantChallenges(pub, A.proof, va, chA));

    const auto eqA = MaskEquations(chA), eqB = MaskEquations(chB);
    const size_t R = chB.R, nA = eqA.size(), nB = eqB.size();
    const bool shared = SameTail(tailA, tailB);
    size_t unknowns, rank;
    if (shared) {
        // one set of R unknowns under the equations of both proofs
        std::vector<std::vector<Fp>> all = eqA;
        all.insert(all.end(), eqB.begin(), eqB.end());
        unknowns = R;
        rank = RankFp(all);
    } else {
        // two sets of R unknowns; the matrix is block diagonal
        unknowns = 2 * R;
        rank = RankFp(eqA) + RankFp(eqB);
    }
    BOOST_TEST_MESSAGE("SPN008 q_A=" << chA.q << " q_B=" << chB.q << " R=" << R << " equations_A=" << nA
                       << " equations_B=" << nB << " tails_identical=" << shared
                       << " tail_values_in_common=" << SharedValues(tailA, tailB) << " unknowns=" << unknowns
                       << " rank=" << rank << " surplus_equations=" << (nA + nB - rank));
    BOOST_CHECK_MESSAGE(!shared, "the two parameter sets used the same random tail rows");
    BOOST_CHECK_MESSAGE(SharedValues(tailA, tailB) == 0, "tail rows of the two proofs share values");
    BOOST_CHECK_MESSAGE(rank == nA + nB, "equations (" << (nA + nB) << ") exceed rank (" << rank
                        << "): " << (nA + nB - rank) << " linear equations on the secret rows of the column");

    // Other ways one key could meet a second set of opening points: the Clause-2-only
    // circuit, and a different draw of prover entropy. Tail rows only; no proof needed.
    auto tail_of = [&](bool c2, uint8_t ent) {
        testonly::ProveVariant v; v.clause2_only = c2; v.entropy.fill(ent); v.capture_only = true;
        std::vector<Fp> t;
        (void)testonly::ProveVariantCapture(seed, pub, v, t);
        return t;
    };
    const auto tC = tail_of(true, 0), tD = tail_of(false, 1), tB2 = tail_of(false, 0);
    BOOST_CHECK_MESSAGE(SameTail(tB2, tailB), "same inputs and entropy must give the same masks");
    BOOST_CHECK_MESSAGE(SharedValues(tC, tailB) == 0, "Clause-2-only circuit shares masks with the full circuit");
    BOOST_CHECK_MESSAGE(SharedValues(tD, tailB) == 0, "different entropy gives the same masks");
}

// A false witness INSIDE each band: one intermediate value is
// wrong where it is computed, every later value (and the public Cx and HASH160) is
// computed from it, so the only false statement is the band's own step relation.
BOOST_AUTO_TEST_CASE(r2_inband_sha512)
{
    const auto L = testonly::GetForgeLayout();
    const uint32_t blk = L.hmac_rows / 4;
    auto mk = [](int kind, uint32_t base, uint32_t step) {
        testonly::WitnessFaults f; f.inband = kind; f.inband_base = base; f.inband_step = step; return f;
    };
    const uint32_t b1 = L.stage_hmac[1] + blk;     // CKD step 1, inner message block
    const uint32_t b2 = L.stage_hmac2 + 3 * blk;   // BIP32 master, last outer block
    const uint32_t b3 = L.stage_hmac0;             // HKDF-Extract, key block
    const Case cases[] = {
        {"inband_sha512_round_a_ckd1_blk1_t40", mk(testonly::IB_SHA512_ROUND, b1, 40), b1 + 80, b1 + 81},
        {"inband_sha512_round_a_master_blk3_t79", mk(testonly::IB_SHA512_ROUND, b2, 79), b2 + 158, b2 + 159},
        {"inband_sha512_round_a_extract_blk0_t0", mk(testonly::IB_SHA512_ROUND, b3, 0), b3, b3 + 1},
        {"inband_sha512_schedule_ckd1_blk1_w30", mk(testonly::IB_SHA512_SCHED, b1, 30), b1 + 59, b1 + 61},
        {"inband_sha512_feed_forward_ckd1_blk1_w3", mk(testonly::IB_SHA512_FF, b1, 3), b1 + 160, b1 + 160},
    };
    uint8_t tag = 0x80;
    for (const auto& c : cases) RunFaultCase(c, tag++);
}

BOOST_AUTO_TEST_CASE(r2_inband_poseidon_modn_ladder)
{
    const auto L = testonly::GetForgeLayout();
    auto mk = [](int kind, uint32_t base, uint32_t step) {
        testonly::WitnessFaults f; f.inband = kind; f.inband_base = base; f.inband_step = step; return f;
    };
    const uint32_t p = L.stage_poseidon, m = L.stage_modn[1], l1 = L.stage_ladder[1], l2 = L.stage_ladder[2];
    const Case cases[] = {
        {"inband_poseidon_full_round_2", mk(testonly::IB_POSEIDON_ROUND, p, 2), p + 2, p + 2},
        {"inband_poseidon_partial_round_15", mk(testonly::IB_POSEIDON_ROUND, p, 15), p + 15, p + 15},
        {"inband_poseidon_last_round_29", mk(testonly::IB_POSEIDON_ROUND, p, 29), p + 29, p + 29},
        {"inband_modn_sum_step1", mk(testonly::IB_MODN_SUM, m, 0), m, m},
        {"inband_ladder1_point_bit100_chain5", mk(testonly::IB_LADDER_POINT, l1, 100 * 18 + 5), l1 + 100 * 72 + 20, l1 + 100 * 72 + 23},
        {"inband_ladder2_point_bit255_chain17", mk(testonly::IB_LADDER_POINT, l2, 255 * 18 + 17), l2 + 255 * 72 + 68, l2 + 255 * 72 + 71},
        {"inband_ladder2_wrong_bit_77", mk(testonly::IB_LADDER_BIT, l2, 77), l2 + 77 * 72, l2 + 78 * 72},
        {"inband_ladder0_wrong_bit_0", mk(testonly::IB_LADDER_BIT, L.stage_ladder[0], 0), L.stage_ladder[0], L.stage_ladder[0] + 72},
    };
    uint8_t tag = 0x90;
    for (const auto& c : cases) RunFaultCase(c, tag++);
}

BOOST_AUTO_TEST_CASE(r2_inband_sha256_ripemd)
{
    const auto L = testonly::GetForgeLayout();
    auto mk = [](int kind, uint32_t base, uint32_t step) {
        testonly::WitnessFaults f; f.inband = kind; f.inband_base = base; f.inband_step = step; return f;
    };
    const uint32_t s = L.stage_sha256, r = L.stage_ripemd;
    const Case cases[] = {
        {"inband_sha256_round_a_t20", mk(testonly::IB_SHA256_ROUND, s, 20), s + 20, s + 20},
        {"inband_sha256_schedule_w33", mk(testonly::IB_SHA256_SCHED, s, 33), s + 32, s + 33},
        {"inband_sha256_feed_forward_w2", mk(testonly::IB_SHA256_FF, s, 2), s + 63, s + 63},
        {"inband_ripemd_round37_left", mk(testonly::IB_RIPEMD_ROUND, r, 74), r + 37, r + 37},
        {"inband_ripemd_round61_right", mk(testonly::IB_RIPEMD_ROUND, r, 123), r + 61, r + 61},
        {"inband_ripemd_combine_w1", mk(testonly::IB_RIPEMD_FF, r, 1), r + 80, r + 80},
    };
    uint8_t tag = 0xA0;
    for (const auto& c : cases) RunFaultCase(c, tag++);
}

// Faults written straight into the lookup's auxiliary columns
// (after the honest ones are built from the committed main trace) and into the
// multiplicity column.
BOOST_AUTO_TEST_CASE(r2_lookup_aux_columns)
{
    using QSAVE::seedproof::ustark::Fe;
    using QSAVE::stark::Fp;
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xB1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xB1), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());
    const Fe d(Fp(3), Fp(5), Fp(7));
    const uint32_t a1 = L.stage_modn[2] + 1, a2 = L.stage_modn[3] + 1; // two rows with the lookup active
    const uint32_t i1 = L.stage_hmac0 + 300, i2 = L.stage_hmac0 + 400; // two rows with it inactive

    // The running sum is wrong on rows 1000..1999 and right everywhere else, both ends included.
    RunMutationCase("aux_running_sum_wrong_mid_trace", seed, pub, honest, 999, 1999,
                    [&](std::vector<std::vector<Fe>>& aux, const Fe&) {
                        for (uint32_t r = 1000; r < 2000; ++r) aux[25][r] = aux[25][r] + d;
                    });
    // One pair term too large on one active row and too small by the same amount on another;
    // the running sum follows the wrong terms, so it is right before the first and after the second.
    RunMutationCase("aux_pair_term_wrong_on_two_active_rows", seed, pub, honest, a1, a2,
                    [&](std::vector<std::vector<Fe>>& aux, const Fe&) {
                        aux[3][a1] = aux[3][a1] + d;
                        aux[3][a2] = aux[3][a2] - d;
                        for (uint32_t r = a1 + 1; r <= a2; ++r) aux[25][r] = aux[25][r] + d;
                    });
    // The same on two rows where the lookup is inactive (the pair term must be zero there).
    RunMutationCase("aux_pair_term_nonzero_on_inactive_rows", seed, pub, honest, i1, i2,
                    [&](std::vector<std::vector<Fe>>& aux, const Fe&) {
                        aux[7][i1] = aux[7][i1] + d;
                        aux[7][i2] = aux[7][i2] - d;
                        for (uint32_t r = i1 + 1; r <= i2; ++r) aux[25][r] = aux[25][r] + d;
                    });
    // The table term wrong on two table rows, cancelling; the running sum follows.
    RunMutationCase("aux_table_term_wrong_on_two_table_rows", seed, pub, honest, 5, 9,
                    [&](std::vector<std::vector<Fe>>& aux, const Fe&) {
                        aux[24][5] = aux[24][5] + d;
                        aux[24][9] = aux[24][9] - d;
                        for (uint32_t r = 6; r <= 9; ++r) aux[25][r] = aux[25][r] - d;
                    });
    // The running sum starts and ends at a non-zero value (every step right).
    RunMutationCase("aux_running_sum_shifted_everywhere", seed, pub, honest, 0, L.row_active_end,
                    [&](std::vector<std::vector<Fe>>& aux, const Fe&) {
                        for (uint32_t r = 0; r <= L.row_active_end; ++r) aux[25][r] = aux[25][r] + d;
                    });
    // Multiplicity column wrong on one table row; the auxiliary columns are those of the
    // honest multiplicities, so every step and both ends of the running sum are right.
    {
        Trace T = honest;
        T[L.col_lu_mult][7] = T[L.col_lu_mult][7] + Fp::One();
        RunMutationCase("multiplicity_wrong_aux_from_honest_trace", seed, pub, T, 7, 7,
                        [&](std::vector<std::vector<Fe>>& aux, const Fe& beta) {
                            std::vector<std::vector<Fe>> h;
                            BOOST_REQUIRE(testonly::BuildAux(pub, honest, beta, h));
                            for (size_t k = 0; k < aux.size(); ++k)
                                for (uint32_t r = 0; r <= L.row_active_end; ++r) aux[k][r] = h[k][r];
                        });
    }
    // One count moved from byte value 9 to byte value 7: the total is unchanged, each row is
    // locally consistent, and only the end value of the running sum is wrong.
    {
        Trace T = honest;
        T[L.col_lu_mult][7] = T[L.col_lu_mult][7] + Fp::One();
        T[L.col_lu_mult][9] = T[L.col_lu_mult][9] - Fp::One();
        RunMutationCase("multiplicity_moved_between_two_values", seed, pub, T, L.row_active_end, L.row_active_end);
    }
}

// An honest trace and honest commitments, with the FRI phase malformed.
BOOST_AUTO_TEST_CASE(r2_malformed_fri)
{
    const auto seed = DSeed(0xC1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xC1), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    struct FriCase { const char* name; int mode; };
    const FriCase cases[] = {
        {"fri_control_honest", 0},
        {"fri_layer_not_fold_of_previous", 1},
        {"fri_final_layer_wrong_degree_remainder_truncated", 2},
        {"fri_wrong_group_opening_queried_slot", 3},
        {"fri_wrong_group_opening_sibling_slot", 4},
    };
    for (const auto& c : cases) {
        const Outcome o = ProveAndVerify(c.name, seed, pub, honest, {}, c.mode);
        BOOST_CHECK_MESSAGE(o.viol.empty(), c.name << ": the trace is meant to be honest");
        BOOST_CHECK_MESSAGE(o.proved, c.name << ": no proof: " << o.why);
        if (std::getenv("QSAVE_DISHONEST_NATIVE_ONLY") != nullptr) continue;
        if (c.mode == 0) BOOST_CHECK_MESSAGE(o.accepted, "the test-only prover with no tampering must be accepted: " << o.why);
        else BOOST_CHECK_MESSAGE(!o.accepted, c.name << ": MALFORMED FRI ACCEPTED BY THE VERIFIER");
    }
}

// Which constraint reads which cell, produced from the
// constraint evaluator itself. With QSAVE_CELL_AUDIT_DIR set the raw data is written
// there for the report; the checks below hold either way.
BOOST_AUTO_TEST_CASE(r2_cell_binding_audit)
{
    const auto seed = DSeed(0xD1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xD1), pub));
    testonly::CellAuditData D;
    BOOST_REQUIRE(testonly::CellAudit(seed, pub, 6, D));
    const uint32_t NV = D.main_cols + D.aux_cols;
    uint64_t nonzero = 0, noticed = 0, nonzero_unnoticed = 0, lookup_only = 0, bits = 0, flip_unnoticed = 0;
    std::map<uint32_t, uint64_t> unnoticed_by_col;
    for (uint32_t r = 0; r < D.rows; ++r) {
        for (uint32_t c = 0; c < NV; ++c) {
            const uint8_t f = D.flags[size_t(r) * NV + c];
            if (f & 1) ++nonzero;
            if (f & 6) ++noticed;
            if ((f & 1) && !(f & 6)) { ++nonzero_unnoticed; ++unnoticed_by_col[c]; }
            if ((f & 6) == 4) ++lookup_only;
            if (f & 8) { ++bits; if (!(f & 48)) ++flip_unnoticed; }
        }
    }
    BOOST_TEST_MESSAGE("CELL_AUDIT rows=" << D.rows << " columns=" << NV << " constraints=" << D.n_constraints
                       << " nonzero_cells=" << nonzero << " noticed_cells=" << noticed
                       << " nonzero_but_unnoticed=" << nonzero_unnoticed << " lookup_only=" << lookup_only
                       << " zero_or_one_cells_tried=" << bits << " flip_unnoticed=" << flip_unnoticed
                       << " control_cells_nonzero_after_active_rows=" << D.ctrl_nonzero_after_end);
    for (const auto& [c, n] : unnoticed_by_col) BOOST_TEST_MESSAGE("CELL_AUDIT nonzero_but_unnoticed column=" << c << " cells=" << n);
    // The first n_lookup constraints are the lookup's: they read no control outside the lookup's own.
    for (uint32_t i = 0; i < D.n_lookup; ++i)
        for (uint32_t j : D.ctrl_deps[i]) BOOST_CHECK_MESSAGE(j <= 5, "constraint " << i << " reads control " << j);
    BOOST_CHECK(!D.ctrl_deps[D.n_lookup].empty() && D.ctrl_deps[D.n_lookup][0] > 5);
    BOOST_CHECK_EQUAL(D.ctrl_nonzero_after_end, 0U);

    if (const char* dir = std::getenv("QSAVE_CELL_AUDIT_DIR")) {
        const std::string d(dir);
        { std::ofstream f(d + "/cells.bin", std::ios::binary); f.write(reinterpret_cast<const char*>(D.flags.data()), D.flags.size()); }
        std::ofstream m(d + "/meta.txt");
        m << "rows " << D.rows << "\nmain_cols " << D.main_cols << "\naux_cols " << D.aux_cols << "\nnum_ctrl " << D.num_ctrl
          << "\nn_constraints " << D.n_constraints << "\nn_lookup " << D.n_lookup << "\n";
        for (const auto& [row, name] : D.stages) m << "stage " << row << " " << name << "\n";
        std::ofstream ss(d + "/stage_sets.txt");
        for (uint32_t st = 0; st < D.stages.size(); ++st)
            for (uint32_t c = 0; c < NV; ++c)
                for (uint32_t role = 0; role < 2; ++role) {
                    const uint64_t* set = &D.stage_sets[((size_t(st) * NV + c) * 2 + role) * D.set_words];
                    bool any = false;
                    for (uint32_t w = 0; w < D.set_words; ++w) any = any || set[w] != 0;
                    if (!any) continue;
                    ss << st << " " << c << " " << role << ":";
                    for (uint32_t i = 0; i < D.n_constraints; ++i) if ((set[i >> 6] >> (i & 63)) & 1ULL) ss << " " << i;
                    ss << "\n";
                }
        std::ofstream sr(d + "/static_reads.txt");
        for (uint32_t role = 0; role < 2; ++role)
            for (uint32_t c = 0; c < NV; ++c) {
                sr << role << " " << c << ":";
                for (uint32_t i : D.static_reads[role * NV + c]) sr << " " << i;
                sr << "\n";
            }
        std::ofstream cd(d + "/ctrl_deps.txt");
        for (uint32_t i = 0; i < D.n_constraints; ++i) {
            cd << i << ":";
            for (uint32_t j : D.ctrl_deps[i]) cd << " " << j;
            cd << "\n";
        }
        std::ofstream cr(d + "/ctrl_rows.txt");
        for (uint32_t j = 0; j < D.num_ctrl; ++j) {
            cr << j << ":";
            for (const auto& [a, b] : D.ctrl_rows[j]) cr << " " << a << "-" << b;
            cr << "\n";
        }
    }
}

// The limbs of the SHA-512 feed-forward output are range-checked, because the Poseidon
// band takes the auth secret from them as field elements. Without that check, writing a
// word with the other value of one of its two carry bits keeps the 64-bit value and
// both feed-forward equations, and gives Poseidon a different input, so the trace ends
// in a different Cx: a proof for that Cx would be a proof of a false statement (Cx is not
// the QD4 commitment of the seed). Each case below is such a second encoding of the
// auth secret; the verifier must reject every one.
//   QSAVE_SPN009_CASES=n  runs only the first n cases (default: all).
BOOST_AUTO_TEST_CASE(spn009_second_encoding_of_auth_secret)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xE1);
    UnifiedSeedPublicInputs honest_pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xE1), honest_pub));
    struct Enc { const char* name; uint32_t lo, hi; };
    const Enc cases[] = {
        {"high_carry_word0", 0x0, 0x1},
        {"low_carry_word1", 0x2, 0x0},
        {"high_carry_word0_and_low_carry_word2", 0x4, 0x1},
        {"both_carries_word3", 0x8, 0x8},
    };
    size_t limit = sizeof(cases) / sizeof(cases[0]);
    if (const char* e = std::getenv("QSAVE_SPN009_CASES")) limit = std::min<size_t>(limit, std::strtoul(e, nullptr, 10));
    unsigned accepted = 0, tried = 0;
    for (size_t k = 0; k < limit; ++k) {
        const Enc& c = cases[k];
        testonly::WitnessFaults f;
        f.ff_alt_base = L.stage_hmac1 + 3 * (L.hmac_rows / 4); // last block of HKDF-Expand
        f.ff_alt_lo = c.lo;
        f.ff_alt_hi = c.hi;
        UnifiedSeedPublicInputs pub{};
        Trace T;
        BOOST_REQUIRE(BuildFaultedStatement(seed, 0, 0xE1, f, pub, T));
        BOOST_CHECK(pub.spent_script_pub_key == honest_pub.spent_script_pub_key); // same address
        const bool other_cx = (pub.cx != honest_pub.cx);
        const std::string name = std::string("spn009_") + c.name;
        const Outcome o = ProveAndVerify(name.c_str(), seed, pub, T);
        BOOST_TEST_MESSAGE("SPN009 case=" << c.name << " cx_differs_from_the_true_commitment=" << other_cx
                           << " native_violations=" << o.viol.size() << " verifier=" << (o.accepted ? "ACCEPTED" : "rejected"));
        BOOST_CHECK_MESSAGE(other_cx, name << ": the second encoding did not change Cx");
        BOOST_CHECK_MESSAGE(!o.viol.empty(), name << ": a second Cx for the same seed violates NO constraint");
        for (const auto& v : o.viol)
            BOOST_CHECK_MESSAGE(v.row == f.ff_alt_base + 160, name << ": unexpected violation at row " << v.row << " constraint " << v.constraint);
        BOOST_CHECK_MESSAGE(!o.accepted, name << ": A PROOF FOR A Cx THAT IS NOT THE SEED'S COMMITMENT WAS ACCEPTED");
        ++tried;
        if (o.accepted) ++accepted;
    }
    BOOST_TEST_MESSAGE("SPN009 tried=" << tried << " accepted=" << accepted);
}

// ----------------------------------------------------------------------------
// The same class of fault (a second encoding of one value) at every other hand-off. Each case writes
// the SAME value with a second encoding where it is produced (the other value of a
// carry cell, or v + p for a residue), carries the changed cells to the consumer through
// every copy and hold constraint, and lists what the constraints say. Two outcomes are
// possible and both are recorded: a constraint of the consumer is violated (the encoding
// is forced), or nothing is violated and the public outputs are unchanged (a second
// witness for the same statement).
// ----------------------------------------------------------------------------
namespace {

//! Add `d` to column `col` from row `r0` on, for as long as the cell holds the value it
//! had on row `r0` (the run that the hold constraints tie together).
void ShiftRun(Trace& T, uint32_t col, uint32_t r0, uint32_t r_end, const Fp& d)
{
    const uint64_t was = T[col][r0].m_val;
    for (uint32_t r = r0; r < r_end && T[col][r].m_val == was; ++r) T[col][r] = T[col][r] + d;
}

Fp SignedTwo32(int s) { const Fp t(1ULL << 32); return s >= 0 ? t : (Fp::Zero() - t); }
Fp SignedOne(int s) { return s >= 0 ? Fp::One() : (Fp::Zero() - Fp::One()); }

struct SecondEncoding {
    std::string name;
    Trace T;
    uint32_t row_lo{0}, row_hi{0}; //!< rows of the consumer that must refuse it
    bool expect_forced{true};      //!< false: no consumer, the statement must be unchanged
};

//! Run one second encoding. Returns true when it was accepted although a consumer was
//! expected to refuse it, or when it changed a public output.
bool RunSecondEncoding(const SecondEncoding& c, std::span<const uint8_t> seed, const UnifiedSeedPublicInputs& pub,
                       const Trace& honest)
{
    std::array<uint8_t, 32> cx0{}, cx1{};
    std::array<uint8_t, 20> h0{}, h1{};
    testonly::ReadTraceOutputs(pub, honest, cx0, h0);
    testonly::ReadTraceOutputs(pub, c.T, cx1, h1);
    bool same_outputs = (cx0 == cx1 && h0 == h1);
    if (pub.source_family == QSAVE::seedproof::SourceFamily::P2TR_KEY_PATH) {
        std::array<uint8_t, 32> q0{}, q1{};
        testonly::ReadTraceOutputKey(honest, q0);
        testonly::ReadTraceOutputKey(c.T, q1);
        same_outputs = same_outputs && q0 == q1;
    }
    const Outcome o = ProveAndVerify(c.name.c_str(), seed, pub, c.T);
    std::set<uint32_t> cons;
    for (const auto& v : o.viol) cons.insert(v.constraint);
    std::string cons_s;
    for (uint32_t k : cons) cons_s += std::to_string(k) + " ";
    BOOST_TEST_MESSAGE("SECOND_ENCODING case=" << c.name << " public_outputs_unchanged=" << same_outputs
                       << " native_violations=" << o.viol.size() << " constraints={ " << cons_s << "}"
                       << " outcome=" << (o.viol.empty() ? "SECOND WITNESS, SAME STATEMENT" : "forced by the consumer")
                       << " verifier=" << (o.accepted ? "ACCEPTED" : "rejected"));
    BOOST_CHECK_MESSAGE(same_outputs, c.name << ": the second encoding changed a public output");
    if (c.expect_forced) {
        BOOST_CHECK_MESSAGE(!o.viol.empty(), c.name << ": the second encoding violates NO constraint");
        for (const auto& v : o.viol)
            BOOST_CHECK_MESSAGE(v.row >= c.row_lo && v.row <= c.row_hi,
                                c.name << ": unexpected violation at row " << v.row << " constraint " << v.constraint);
        BOOST_CHECK_MESSAGE(!o.accepted, c.name << ": second encoding accepted");
        return o.accepted || !same_outputs;
    }
    BOOST_CHECK_MESSAGE(o.viol.empty(), c.name << ": expected no consumer, found a violated constraint");
    return !same_outputs;
}

} // namespace

// SHA-512 feed-forward outputs that go to BUS_C (the HKDF-Extract output and the chain
// codes) and the SHA-256 output that goes to BUS_C, each written with the other value of
// a carry cell and copied onto the bus.
BOOST_AUTO_TEST_CASE(r3_handoff_second_encodings)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xE3);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xE3), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());

    std::vector<SecondEncoding> cases;
    // (hmac base, output word, low or high carry, first BUS_C limb of that word or -1,
    //  consumer rows, forced?)
    auto ff = [&](const char* name, uint32_t base, uint32_t w, bool low, int bus_lo_limb,
                  uint32_t row_lo, uint32_t row_hi, bool forced) {
        SecondEncoding c;
        c.name = name;
        c.T = honest;
        const uint32_t rff = base + L.hmac_rows - 1;
        const uint32_t cc = L.col_h_carry + 2 * w + (low ? 0 : 1);
        const uint64_t was = c.T[cc][rff].m_val;
        BOOST_REQUIRE(was <= 1);
        const int s = was ? +1 : -1; // carry 1 -> 0 adds 2^32 to the limb, 0 -> 1 takes it away
        c.T[cc][rff] = Fp(1 - was);
        Fp d_lo = Fp::Zero(), d_hi = Fp::Zero();
        if (low) { d_lo = SignedTwo32(s); d_hi = SignedOne(-s); }
        else d_hi = SignedTwo32(s);
        c.T[L.col_h_os + 2 * w][rff] = c.T[L.col_h_os + 2 * w][rff] + d_lo;
        c.T[L.col_h_os + 2 * w + 1][rff] = c.T[L.col_h_os + 2 * w + 1][rff] + d_hi;
        if (bus_lo_limb >= 0) {
            ShiftRun(c.T, L.col_bus_c + bus_lo_limb, rff + 1, L.row_active_end, d_lo);
            ShiftRun(c.T, L.col_bus_c + bus_lo_limb + 1, rff + 1, L.row_active_end, d_hi);
        }
        c.row_lo = row_lo;
        c.row_hi = row_hi;
        c.expect_forced = forced;
        cases.push_back(std::move(c));
    };
    const uint32_t h1 = L.stage_hmac1, h1e = L.stage_hmac1 + L.hmac_rows - 1;
    // HKDF-Extract output (all eight words go to BUS_C limbs 0..15, read by the key of HKDF-Expand).
    ff("extract_word5_high_to_expand_key", L.stage_hmac0, 5, false, 10, h1, h1e, true);
    ff("extract_word7_low_to_expand_key", L.stage_hmac0, 7, true, 14, h1, h1e, true);
    ff("extract_word6_high_to_expand_key", L.stage_hmac0, 6, false, 12, h1, h1e, true);
    // Words 0..3 are also refused on the feed-forward row itself.
    ff("extract_word1_high_to_expand_key", L.stage_hmac0, 1, false, 2, L.stage_hmac0 + L.hmac_rows - 1, h1e, true);
    // BIP32 master chain code (words 4..7 -> BUS_C limbs 0..7 -> key of the first CKD HMAC).
    ff("master_chain_code_word4_high", L.stage_hmac2, 4, false, 0, L.stage_hmac[0], L.stage_hmac[0] + L.hmac_rows - 1, true);
    ff("master_chain_code_word7_low", L.stage_hmac2, 7, true, 6, L.stage_hmac[0], L.stage_hmac[0] + L.hmac_rows - 1, true);
    // CKD chain codes.
    ff("ckd0_chain_code_word5_high", L.stage_hmac[0], 5, false, 2, L.stage_hmac[1], L.stage_hmac[1] + L.hmac_rows - 1, true);
    ff("ckd3_chain_code_word6_low", L.stage_hmac[3], 6, true, 4, L.stage_hmac[4], L.stage_hmac[4] + L.hmac_rows - 1, true);
    // The chain code of the last CKD step has no consumer.
    ff("ckd4_chain_code_word6_high_no_consumer", L.stage_hmac[4], 6, false, 4, 0, 0, false);
    ff("ckd4_chain_code_word4_low_no_consumer", L.stage_hmac[4], 4, true, 0, 0, 0, false);
    // HKDF-Expand output words 4..7 have no consumer either (Poseidon reads words 0..3).
    ff("expand_word5_high_no_consumer", L.stage_hmac1, 5, false, -1, 0, 0, false);

    // SHA-256 output word -> BUS_C -> the four bytes of the swap row.
    for (uint32_t i : {0u, 5u}) {
        SecondEncoding c;
        c.name = "sha256_out_word" + std::to_string(i) + "_to_swap_bytes";
        c.T = honest;
        const uint32_t rl = L.stage_sha256 + 63;
        const uint64_t was = c.T[L.col_s_ffc + i][rl].m_val;
        BOOST_REQUIRE(was <= 1);
        const Fp d = SignedTwo32(was ? +1 : -1);
        c.T[L.col_s_ffc + i][rl] = Fp(1 - was);
        c.T[L.col_s_out + i][rl] = c.T[L.col_s_out + i][rl] + d;
        ShiftRun(c.T, L.col_bus_c + i, rl + 1, L.row_active_end, d);
        c.row_lo = c.row_hi = L.stage_swap;
        cases.push_back(std::move(c));
    }

    size_t limit = cases.size();
    if (const char* e = std::getenv("QSAVE_R3_CASES")) limit = std::min<size_t>(limit, std::strtoul(e, nullptr, 10));
    unsigned bad = 0;
    for (size_t k = 0; k < limit; ++k) bad += RunSecondEncoding(cases[k], seed, pub, honest) ? 1u : 0u;
    BOOST_TEST_MESSAGE("R3_HANDOFF tried=" << limit << " accepted_where_forced_or_statement_changed=" << bad);
}

// The seed on BUS_SEED. Word 0 of the seed is W[0] of the message block of HKDF-Extract
// and of the BIP32 master HMAC. W[0] of a SHA-512 block is never bit-decomposed by the
// schedule (words 1..15 are), so without a constraint of their own its two limbs could be
// written with a carry moved between them. The 64-bit word is the same, so the seed is
// the same and the statement is unchanged; the test asks that the encoding be refused
// all the same, so that a seed has one encoding on the bus.
BOOST_AUTO_TEST_CASE(r3_seed_word0_second_encoding)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xE4);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xE4), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    const uint32_t blk = L.hmac_rows / 4;
    const uint32_t bases[2] = {L.stage_hmac0 + blk, L.stage_hmac2 + blk};
    auto get = [&](const Trace& T, uint32_t col, uint32_t row, int nbits) {
        uint64_t v = 0;
        for (int k = 0; k < nbits; ++k) v |= T[col + k][row].m_val << k;
        return v;
    };
    auto put = [&](Trace& T, uint32_t col, uint32_t row, int nbits, uint64_t v) {
        for (int k = 0; k < nbits; ++k) T[col + k][row] = Fp((v >> k) & 1ULL);
    };
    // W[0] sits in position t of the schedule window on both rows of round t, t = 0..16.
    for (uint32_t b : bases)
        for (uint32_t t = 0; t <= 16; ++t)
            for (uint32_t h = 0; h < 2; ++h) {
                BOOST_REQUIRE(honest[L.col_h_w + 2 * t + h][b + 2 * t].m_val == honest[L.col_h_w + h][b].m_val);
                BOOST_REQUIRE(honest[L.col_h_w + 2 * t + h][b + 2 * t + 1].m_val == honest[L.col_h_w + h][b].m_val);
            }
    struct Var { const char* name; bool hi; int s; };
    const Var vars[] = {{"low_limb_plus_2^32", false, +1}, {"low_limb_minus_2^32", false, -1},
                        {"high_limb_plus_2^32", true, +1}, {"high_limb_minus_2^32", true, -1}};
    unsigned tried = 0, accepted = 0;
    for (const Var& v : vars) {
        // The carries of round 0 (T1) and of round 16 (schedule) must have room to absorb it.
        bool room = true;
        for (uint32_t b : bases) {
            const int64_t ct1 = static_cast<int64_t>(get(honest, L.col_h_carry + (v.hi ? 3 : 0), b + 1, 3)) + v.s;
            const int64_t cw = static_cast<int64_t>(get(honest, L.col_h_carry + (v.hi ? 12 : 10), b + 33, 2)) + v.s;
            room = room && ct1 >= 0 && ct1 <= 7 && cw >= 0 && cw <= 3;
        }
        if (!room) { BOOST_TEST_MESSAGE("SEED_WORD0 variant=" << v.name << " skipped: a carry has no room"); continue; }
        Trace T = honest;
        Fp d_lo = Fp::Zero(), d_hi = Fp::Zero();
        if (v.hi) d_hi = SignedTwo32(v.s);
        else { d_lo = SignedTwo32(v.s); d_hi = SignedOne(-v.s); }
        ShiftRun(T, L.col_bus_seed + 1, 0, L.row_active_end + 1, d_lo);
        ShiftRun(T, L.col_bus_seed + 0, 0, L.row_active_end + 1, d_hi);
        for (uint32_t b : bases) {
            for (uint32_t t = 0; t <= 16; ++t)
                for (uint32_t r : {b + 2 * t, b + 2 * t + 1}) {
                    T[L.col_h_w + 2 * t][r] = T[L.col_h_w + 2 * t][r] + d_lo;
                    T[L.col_h_w + 2 * t + 1][r] = T[L.col_h_w + 2 * t + 1][r] + d_hi;
                }
            const uint32_t c1 = L.col_h_carry + (v.hi ? 3 : 0), c16 = L.col_h_carry + (v.hi ? 12 : 10);
            put(T, c1, b + 1, 3, static_cast<uint64_t>(static_cast<int64_t>(get(honest, c1, b + 1, 3)) + v.s));
            put(T, c16, b + 33, 2, static_cast<uint64_t>(static_cast<int64_t>(get(honest, c16, b + 33, 2)) + v.s));
        }
        std::array<uint8_t, 32> cx0{}, cx1{};
        std::array<uint8_t, 20> h0{}, h1{};
        testonly::ReadTraceOutputs(pub, honest, cx0, h0);
        testonly::ReadTraceOutputs(pub, T, cx1, h1);
        const std::string name = std::string("seed_word0_") + v.name;
        const Outcome o = ProveAndVerify(name.c_str(), seed, pub, T);
        BOOST_TEST_MESSAGE("SEED_WORD0 variant=" << v.name << " public_outputs_unchanged=" << (cx0 == cx1 && h0 == h1)
                           << " native_violations=" << o.viol.size() << " verifier=" << (o.accepted ? "ACCEPTED" : "rejected"));
        BOOST_CHECK(cx0 == cx1 && h0 == h1);
        BOOST_CHECK_MESSAGE(!o.viol.empty(), name << ": a second encoding of the seed violates NO constraint");
        for (const auto& x : o.viol)
            BOOST_CHECK_MESSAGE(x.row == bases[0] || x.row == bases[1],
                                name << ": unexpected violation at row " << x.row << " constraint " << x.constraint);
        BOOST_CHECK_MESSAGE(!o.accepted, name << ": a second encoding of the seed was accepted");
        ++tried;
        if (o.accepted) ++accepted;
        if (std::getenv("QSAVE_R3_CASES") != nullptr && tried >= 2) break;
    }
    BOOST_REQUIRE(tried > 0);
    BOOST_TEST_MESSAGE("SEED_WORD0 tried=" << tried << " accepted=" << accepted);
}

// Ladder: the result of a chain is byte-checked, so it is below 2^256, and it is not
// compared with p. A residue v below 2^256 - p (about 2^32) can therefore be written as
// v or as v + p. This happens where the complete-addition formulas give 0 or 1, in the
// first steps of each ladder. Every consumer is another chain modulo p, and the affine
// x and y read out at the end are compared with p. The test writes v + p wherever it
// fits and asks that the statement is unchanged.
BOOST_AUTO_TEST_CASE(r3_ladder_unreduced_intermediate)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xE5);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xE5), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    for (int lad : {0, 2}) {
        testonly::WitnessFaults f;
        f.alt_p_ladder_base = L.stage_ladder[lad];
        SecondEncoding c;
        c.name = "ladder" + std::to_string(lad) + "_small_residues_written_plus_p";
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, f, c.T, why), why);
        BOOST_TEST_MESSAGE("LADDER_PLUS_P ladder=" << lad << " chain_results_written_as_v_plus_p=" << f.alt_p_applied);
        BOOST_REQUIRE(f.alt_p_applied > 0);
        c.expect_forced = false;
        RunSecondEncoding(c, seed, pub, honest);
        if (std::getenv("QSAVE_R3_CASES") != nullptr) break;
    }
}


// RIPEMD-160: the last round writes its new word B' = rotl(S, s) + E - c2 * 2^32 onto the
// combine row. On every other row the next round decomposes B' into bits, which fixes c2.
// The combine row does not, so B' can be written with the other value of c2 (2^32 more or
// less), and the three-valued carry of the combine sum takes up the difference. The
// output word is pinned to the public HASH160 and comes out the same: a second witness
// for the same statement. The case writes that witness for each line and expects no
// violation and unchanged outputs; with the combine carry left alone it must be refused.
BOOST_AUTO_TEST_CASE(r3_ripemd_last_round_second_encoding)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xE6);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xE6), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    const uint32_t rb = L.col_r_base, last = L.stage_ripemd + 79, comb = L.stage_ripemd + 80;
    const Fp two32 = Fp(1ULL << 32);
    unsigned tried = 0;
    for (int line = 0; line < 2; ++line) {
        const uint32_t base = line == 0 ? 0u : 135u;
        const uint32_t d = line == 0 ? 4u : 3u; // the combine word that reads this line's B'
        const bool c2 = !honest[rb + base + 134][last].IsZero();
        const uint64_t cc = honest[rb + 291 + d][comb].m_val;
        // c2 1 -> 0 adds 2^32 to B' and one to the combine carry; 0 -> 1 takes them away.
        if ((c2 && cc >= 2) || (!c2 && cc == 0)) {
            BOOST_TEST_MESSAGE("RIPEMD_LAST line=" << line << " skipped: the combine carry has no room");
            continue;
        }
        for (int fix_cc = 1; fix_cc >= 0; --fix_cc) {
            SecondEncoding c;
            c.name = std::string("ripemd_last_round_line") + (line == 0 ? "L" : "R") + (fix_cc ? "_carry_adjusted" : "_carry_left");
            c.T = honest;
            c.T[rb + base + 134][last] = c2 ? Fp::Zero() : Fp::One();
            c.T[rb + base + 1][comb] = c2 ? honest[rb + base + 1][comb] + two32 : honest[rb + base + 1][comb] - two32;
            if (fix_cc) c.T[rb + 291 + d][comb] = Fp(c2 ? cc + 1 : cc - 1);
            c.expect_forced = !fix_cc;
            c.row_lo = comb; c.row_hi = comb;
            RunSecondEncoding(c, seed, pub, honest);
            ++tried;
        }
    }
    BOOST_TEST_MESSAGE("RIPEMD_LAST tried=" << tried);
}

// HMAC = H(key ^ opad || H(key ^ ipad || message)). The inner hash is saved on the
// feed-forward row of the second block, held through the third block, and read as the
// message of the fourth. The case runs the fourth block on a value that differs from
// the inner hash in one bit, with everything after it computed from the result, and
// publishes the Cx and the address that the trace then reaches.
BOOST_AUTO_TEST_CASE(r3_hmac_outer_hash_reads_the_inner_hash)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xE6);
    UnifiedSeedPublicInputs honest_pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xE6), honest_pub));
    struct H { const char* name; uint32_t base; };
    const H hm[] = {{"hkdf_extract", L.stage_hmac0}, {"hkdf_expand", L.stage_hmac1}, {"bip32_master", L.stage_hmac2},
                    {"ckd_step0", L.stage_hmac[0]}, {"ckd_step4", L.stage_hmac[4]}};
    size_t limit = sizeof(hm) / sizeof(hm[0]);
    if (const char* e = std::getenv("QSAVE_R3_CASES")) limit = std::min<size_t>(limit, std::strtoul(e, nullptr, 10));
    unsigned tried = 0, accepted = 0;
    for (size_t k = 0; k < limit; ++k) {
        testonly::WitnessFaults f;
        f.hmac_base = hm[k].base;
        f.hmac_inner_alt = true;
        UnifiedSeedPublicInputs pub{};
        Trace T;
        BOOST_REQUIRE(BuildFaultedStatement(seed, 0, 0xE6, f, pub, T));
        const bool other_cx = (pub.cx != honest_pub.cx);
        const bool other_addr = (pub.spent_script_pub_key != honest_pub.spent_script_pub_key);
        const std::string name = std::string("hmac_inner_hash_not_used_") + hm[k].name;
        const Outcome o = ProveAndVerify(name.c_str(), seed, pub, T);
        BOOST_TEST_MESSAGE("HMAC_INNER case=" << hm[k].name << " cx_differs=" << other_cx << " address_differs=" << other_addr
                           << " native_violations=" << o.viol.size() << " verifier=" << (o.accepted ? "ACCEPTED" : "rejected"));
        BOOST_CHECK_MESSAGE(other_cx || other_addr, name << ": the public outputs did not change");
        BOOST_CHECK_MESSAGE(!o.viol.empty(), name << ": an outer hash that does not read the inner hash violates NO constraint");
        const uint32_t link_row = hm[k].base + 3 * (L.hmac_rows / 4) - 1; // feed-forward row of the third block
        for (const auto& v : o.viol)
            BOOST_CHECK_MESSAGE(v.row == link_row, name << ": unexpected violation at row " << v.row << " constraint " << v.constraint);
        BOOST_CHECK_MESSAGE(!o.accepted, name << ": A PROOF WHOSE HMAC DOES NOT USE ITS INNER HASH WAS ACCEPTED");
        ++tried;
        if (o.accepted) ++accepted;
    }
    BOOST_TEST_MESSAGE("HMAC_INNER tried=" << tried << " accepted=" << accepted);
}


// The structure of the constraints on every row,
// with no witness involved: which cells are related to another cell by some constraint.
BOOST_AUTO_TEST_CASE(r2_cell_connectivity)
{
    const auto seed = DSeed(0xD1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xD1), pub));
    testonly::CellConnectivityData D;
    BOOST_REQUIRE(testonly::CellConnectivity(pub, 6, D));
    BOOST_TEST_MESSAGE("CELL_CONNECTIVITY rows=" << D.rows << " row_classes=" << D.n_classes << " classes_checked_on_a_second_row="
                       << D.classes_checked << " mismatches=" << D.check_mismatches);
    BOOST_CHECK_EQUAL(D.check_mismatches, 0U);
    if (const char* dir = std::getenv("QSAVE_CELL_AUDIT_DIR")) {
        const std::string d(dir);
        { std::ofstream f(d + "/row_class.bin", std::ios::binary); f.write(reinterpret_cast<const char*>(D.row_class.data()), D.row_class.size() * sizeof(uint32_t)); }
        { std::ofstream f(d + "/class_bits.bin", std::ios::binary); f.write(reinterpret_cast<const char*>(D.class_bits.data()), D.class_bits.size()); }
        std::ofstream m(d + "/connectivity_meta.txt");
        m << "rows " << D.rows << "\nvars " << D.vars << "\nn_classes " << D.n_classes << "\nwrap_class " << D.wrap_class
          << "\nclasses_checked " << D.classes_checked << "\ncheck_mismatches " << D.check_mismatches << "\n";
    }
}

// The circuit checks "X < n" by adding 2^256 - n to X and requiring no
// carry out of the top limb. A wrong constant would let values of n and above pass.
// The case writes a value X >= n into the cells
// of one such check, with the sum and the carries a prover would give it, and reads the
// constraints of that row alone. A value below n must leave the row clean and a value of
// n or more must not. The three places the check is used are tried: the master key, I_L
// of a derivation step, and the child key of that step.
BOOST_AUTO_TEST_CASE(spn011_less_than_n_refuses_n_and_above)
{
    const auto L = testonly::GetForgeLayout();
    // n, typed here from SEC 2 (not read from the circuit), least significant limb first.
    static const uint16_t N_LIMBS[16] = {0x4141, 0xD036, 0x5E8C, 0xBFD2, 0xA03B, 0xAF48, 0xDCE6, 0xBAAE,
                                         0xFFFE, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF};
    // The constant of the circuit plus n must be 2^256 exactly.
    {
        uint32_t carry = 0;
        bool zero = true;
        for (int l = 0; l < 16; ++l) {
            const uint32_t s = uint32_t(N_LIMBS[l]) + L.comp_n[l] + carry;
            zero = zero && (s & 0xFFFF) == 0;
            carry = s >> 16;
        }
        BOOST_CHECK_MESSAGE(zero && carry == 1, "the constant of the less-than-n check is not 2^256 - n");
    }
    const auto seed = DSeed(0xB1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xB1), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());

    struct Place { const char* name; uint32_t row; uint32_t bank; };
    const Place places[] = {{"master_key", L.stage_master_chk + 1, 1}, {"I_L_step0", L.stage_modn[0] + 2, 0},
                            {"child_key_step0", L.stage_modn[0] + 3, 1}, {"child_key_step4", L.stage_modn[4] + 3, 1}};
    // X = n + add (add may be negative one): limbs.
    auto value = [&](int kind, uint16_t X[16]) {
        for (int l = 0; l < 16; ++l) X[l] = N_LIMBS[l];
        if (kind == 0) { X[0] -= 1; return "n-1"; }                 // largest allowed value
        if (kind == 1) return "n";                                   // smallest refused value
        if (kind == 2) { X[0] += 1; return "n+1"; }
        if (kind == 3) { X[6] += 1; return "n+2^96"; }               // inside the window the wrong constant left open
        for (int l = 0; l < 16; ++l) X[l] = 0xFFFF;                  // 2^256 - 1
        return "2^256-1";
    };
    unsigned wrongly_clean = 0, wrongly_refused = 0;
    for (const Place& pl : places) {
        for (int kind = 0; kind < 5; ++kind) {
            uint16_t X[16];
            const char* vn = value(kind, X);
            Trace T = honest;
            uint32_t carry = 0;
            for (int l = 0; l < 16; ++l) {
                T[L.col_bank + 16 * pl.bank + l][pl.row] = Fp(uint64_t(X[l]));
                const uint32_t s = uint32_t(X[l]) + L.comp_n[l] + carry;
                carry = s >> 16;
                T[L.col_bytes + 2 * l][pl.row] = Fp(uint64_t(s & 0xFF));
                T[L.col_bytes + 2 * l + 1][pl.row] = Fp(uint64_t((s >> 8) & 0xFF));
                if (l < 15) T[L.col_e_c + l][pl.row] = Fp(uint64_t(carry)); // the carry out of the top limb has no cell
            }
            // What the row hands on is made to agree with it, so that only the check itself is read.
            if (pl.bank == 1)
                for (int l = 0; l < 16; ++l) T[L.col_bus_k + l][pl.row + 1] = Fp(uint64_t(X[l]));
            else
                for (int l = 0; l < 16; ++l) T[L.col_bank + l][pl.row + 1] = Fp(uint64_t(X[l]));
            unsigned on_row = 0;
            for (const auto& v : testonly::ListViolations(pub, T, 100000)) on_row += (v.row == pl.row);
            const bool must_refuse = kind != 0;
            BOOST_TEST_MESSAGE("LESS_THAN_N place=" << pl.name << " row=" << pl.row << " X=" << vn << " violations_on_row=" << on_row
                               << (must_refuse ? (on_row ? " refused" : " NOT REFUSED") : (on_row ? " WRONGLY REFUSED" : " clean")));
            if (must_refuse && on_row == 0) ++wrongly_clean;
            if (!must_refuse && on_row != 0) ++wrongly_refused;
        }
    }
    BOOST_CHECK_EQUAL(wrongly_clean, 0U);
    BOOST_CHECK_EQUAL(wrongly_refused, 0U);
}

// In a batch record the address index is item_index * 64 + leaf_index. The
// locator carries 31 bits of item index, so the product could wrap in 32 bits or set bit
// 31, which the derivation reads as "hardened". Item indices of 2^25 and above are
// refused, both when the public inputs are built and when they are read.
BOOST_AUTO_TEST_CASE(spn012_batch_item_index_bound)
{
    const auto seed = DSeed(0xC7);
    // Header with the batch format and the item index written into locator bits 38..8.
    auto header = [](uint32_t item_index) {
        std::array<uint8_t, 16> h = DHeader(0);
        h[4] = 0x42;
        h[11] = static_cast<uint8_t>((h[11] & 0x80) | ((item_index >> 24) & 0x7F));
        h[12] = static_cast<uint8_t>((item_index >> 16) & 0xFF);
        h[13] = static_cast<uint8_t>((item_index >> 8) & 0xFF);
        h[14] = static_cast<uint8_t>(item_index & 0xFF);
        return h;
    };
    UnifiedSeedPublicInputs good{};
    // The largest item index allowed: address index 2^31 - 1 with leaf 63.
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, header((1u << 25) - 1), 63, 5000ULL, DPpih(0xC7), good));
    Trace T;
    std::string why;
    BOOST_CHECK_MESSAGE(testonly::BuildTrace(seed, good, testonly::WitnessFaults{}, T, why), why);
    BOOST_CHECK(testonly::ListViolations(good, T, 4).empty());
    struct Bad { uint32_t item; uint32_t leaf; const char* what; };
    // 2^25 * 64 = 2^31: the hardened bit. 2^26 * 64 = 2^32: wraps to 0, the address of item 0.
    // 2^31 - 1: the largest value the locator can carry.
    const Bad bad[] = {{1u << 25, 0, "sets the hardened bit"}, {1u << 26, 5, "wraps to item 0"},
                       {(1u << 26) + 1, 5, "wraps to item 1"}, {0x7FFFFFFFu, 63, "largest locator value"}};
    for (const Bad& b : bad) {
        UnifiedSeedPublicInputs pub{};
        const bool built = BuildUnifiedPublicInputs(seed, header(b.item), b.leaf, 5000ULL, DPpih(0xC7), pub);
        // The reader, on public inputs made by someone who does not use the builder: a good
        // set of inputs with the header replaced.
        UnifiedSeedPublicInputs forged = good;
        forged.qd4_header_core = header(b.item);
        forged.leaf_index = b.leaf;
        Trace T2;
        std::string why2;
        const bool read = testonly::BuildTrace(seed, forged, testonly::WitnessFaults{}, T2, why2);
        const bool refused_for_index = !read && why2.find("batch item index too large") != std::string::npos;
        BOOST_TEST_MESSAGE("BATCH_INDEX item=" << b.item << " leaf=" << b.leaf << " (" << b.what << ") builder="
                           << (built ? "ACCEPTED" : "refused") << " reader=" << (refused_for_index ? "refused" : "NOT REFUSED FOR THE INDEX")
                           << " why=" << why2);
        BOOST_CHECK(!built);
        BOOST_CHECK(refused_for_index);
    }
}

// The multi-cell rank test: the kernel of the linearised constraint
// system on the honest witness, all rows together (testonly::KernelSweep).
//   run A  every constraint kept except the two public boundary ones;
//   run B  the same with the single-cell checks of carry-like cells dropped, which is
//          what lets a limb take a second encoding;
//   run C  run B on the system without the range check of the feed-forward limbs (the eight
//          recomposition constraints of the feed-forward row ignored): the test must
//          find the direction that reaches Cx.
// By default the first rows only (the two clause-1 HMACs and Poseidon). With
// QSAVE_RANK_FULL=1 every active row; with QSAVE_RANK_DIR set the reports are written there.
namespace {
void WriteKernelReport(const std::string& path, const char* title, const testonly::KernelOptions& opt, const testonly::KernelData& D)
{
    std::ofstream f(path);
    f << title << "\n";
    f << "rows " << D.rows << "  constraints_per_row " << D.n_constraints << "\n";
    f << "relax_small_domain " << opt.relax_small_domain << "  free_public " << opt.free_public << "  constraints_ignored " << opt.skip.size() << "\n";
    f << "constraints_not_zero_on_the_witness " << D.nonzero_on_witness << "\n";
    f << "jacobian_rows_kept " << D.jacobian_rows << "  lookup_cells_held " << D.byte_pins
      << "  single_cell_checks_kept " << D.membership_rows_kept << "  single_cell_checks_dropped " << D.membership_rows_dropped
      << "  boundary_rows_dropped " << D.public_rows_dropped << "  ignored_rows " << D.skipped_rows << "\n";
    f << "boundary_constraints";
    for (uint32_t i : D.public_constraints) f << " " << i;
    f << "\n\nKERNEL\n";
    f << "cells_read_by_no_kept_constraint " << D.free_unread << "\n";
    f << "single_cell_directions " << D.free_single << "\n";
    f << "multi_cell_directions " << D.free_multi << "  shapes " << D.kinds.size() << "\n";
    f << "\nCELLS WHOSE SINGLE-CELL CHECK WAS DROPPED (cell name: cells)\n";
    for (const auto& [n, c] : D.relaxed_by_cell) f << "  " << n << ": " << c << "\n";
    f << "\nSINGLE-CELL DIRECTIONS (stage | cell: cells)\n";
    for (const auto& [n, c] : D.free_single_by_cell) f << "  " << n << ": " << c << "\n";
    f << "\nMULTI-CELL DIRECTIONS BY SHAPE\n";
    std::vector<const testonly::KernelKind*> ks;
    for (const auto& k : D.kinds) ks.push_back(&k);
    std::sort(ks.begin(), ks.end(), [](const testonly::KernelKind* a, const testonly::KernelKind* b) {
        if (a->touches_public != b->touches_public) return a->touches_public;
        return a->first_end_row < b->first_end_row;
    });
    size_t n = 0;
    for (const auto* k : ks) {
        f << "\nshape " << ++n << "  directions " << k->count << "  cells " << k->example.size()
          << "  last_row_first " << k->first_end_row << "  last_row_last " << k->last_end_row
          << "  moves_public_output " << k->touches_public << "  moves_bus_cell " << k->touches_bus
          << "  moves_poseidon_cell " << k->touches_poseidon
          << "  stepped_on_witness " << k->tried << "  step_kept_every_constraint " << k->realised << "\n";
        f << "  stages:";
        for (const auto& [st, c] : k->by_stage) f << " [" << st << ": " << c << "]";
        f << "\n  cells (row offset from the last row, cell, coefficient): " << k->shape << "\n";
    }
}
} // namespace

// Every cell that a constraint reads and that no constraint of the
// row before ties to that row ("fresh" cell), by stage kind, kind of row and cell. The
// registers that carry a value from one part of the computation to a later part must
// not be fresh anywhere except where they are loaded. With QSAVE_RANK_DIR the table is
// written there.
BOOST_AUTO_TEST_CASE(r3_backward_link_audit)
{
    const auto seed = DSeed(0xD2);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xD2), pub));
    std::map<std::string, testonly::FreshCellClass> fresh;
    uint64_t n_read = 0, n_linked = 0;
    BOOST_REQUIRE(testonly::BackwardLinkAudit(seed, pub, 6, fresh, n_read, n_linked));
    uint64_t n_fresh = 0;
    for (const auto& [k, f] : fresh) n_fresh += f.count;
    BOOST_TEST_MESSAGE("BACKWARD_LINK cells_read=" << n_read << " linked_to_the_row_before=" << n_linked
                       << " fresh=" << n_fresh << " groups=" << fresh.size());
    BOOST_CHECK_EQUAL(n_read, n_linked + n_fresh);
    // The carried registers of the SHA-512 band: fresh only where the table below allows.
    // (The inner hash: never fresh in blocks 1 to 3.)
    for (const auto& [k, f] : fresh) {
        const bool hmac = k.rfind("HMAC", 0) == 0;
        if (hmac && k.find("H_INNER") != std::string::npos)
            BOOST_CHECK_MESSAGE(k.find("| block 0, first row |") != std::string::npos, "inner-hash cell not held: " << k << " x" << f.count);
        // The hash state and the chaining value: fresh only where the IV is loaded.
        if (hmac && (k.find("H_IS[") != std::string::npos || k.find("H_HIN[") != std::string::npos))
            BOOST_CHECK_MESSAGE(k.find("| block 0, first row |") != std::string::npos || k.find("| block 2, first row |") != std::string::npos,
                                "state or chaining cell not held: " << k << " x" << f.count);
        // The buses that carry a value between bands are never fresh, except the upper half
        // of BUS_C where only its lower half is written (a chain code is 32 bytes).
        if (k.find("BUS_") != std::string::npos) {
            bool upper_c = false;
            for (int i = 8; i < 16; ++i) upper_c = upper_c || k.find("BUS_C[" + std::to_string(i) + "]") != std::string::npos;
            BOOST_CHECK_MESSAGE(upper_c, "bus cell not held: " << k << " x" << f.count);
        }
    }
    const auto ladder = testonly::LadderProgramAudit();
    for (const auto& l : ladder) BOOST_ERROR("ladder program: " << l);
    BOOST_TEST_MESSAGE("LADDER_PROGRAM problems=" << ladder.size());
    if (const char* dir = std::getenv("QSAVE_RANK_DIR")) {
        std::ofstream f(std::string(dir) + "/backward_link_audit.txt");
        f << "BACKWARD-LINK AUDIT\ncells_read " << n_read << "  linked_to_the_row_before " << n_linked << "  fresh " << n_fresh
          << "  groups " << fresh.size() << "\n\nstage kind | kind of row | cell : cells (first row .. last row)\n";
        for (const auto& [k, c] : fresh) f << k << " : " << c.count << " (" << c.first_row << " .. " << c.last_row << ")\n";
    }
}

BOOST_AUTO_TEST_CASE(r3_kernel_rank_test)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0xD1);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeader(0), 0, 5000ULL, DPpih(0xD1), pub));
    const bool full = std::getenv("QSAVE_RANK_FULL") != nullptr;
    const char* dir = std::getenv("QSAVE_RANK_DIR");
    const char* only = std::getenv("QSAVE_RANK_RUN"); // "A", "B" or "C": that run alone

    // The constraints that tie feed-forward output limbs to the bit banks.
    // They are the constraints that read an output limb of words 0..3, read a bit bank and
    // depend on the feed-forward row selector, all three (the working columns are shared
    // between bands, so the first two alone also catch constraints of other bands).
    auto both = [](const std::vector<uint32_t>& x, const std::vector<uint32_t>& y) {
        std::vector<uint32_t> r;
        std::set_intersection(x.begin(), x.end(), y.begin(), y.end(), std::back_inserter(r));
        return r;
    };
    std::vector<uint32_t> os_cols, bit_cols, bank3_cols, w0_cols, wseed_ctl;
    for (uint32_t i = 0; i < 8; ++i) os_cols.push_back(L.col_h_os + i);
    for (uint32_t i = 0; i < 256; ++i) bit_cols.push_back(L.col_h_bits + i);
    for (uint32_t i = 0; i < 64; ++i) bank3_cols.push_back(L.col_h_bits + 192 + i);
    for (uint32_t i = 0; i < 2; ++i) w0_cols.push_back(L.col_h_w + i);
    for (uint32_t i = 0; i < 8; ++i) wseed_ctl.push_back(L.ctl_h_wseed + i);
    const std::vector<uint32_t> spn009 =
        both(both(testonly::ConstraintsReading(pub, os_cols), testonly::ConstraintsReading(pub, bit_cols)),
             testonly::ConstraintsReading(pub, {}, {L.ctl_h_ff}));
    BOOST_CHECK_EQUAL(spn009.size(), 8U);
    // The constraints that tie the seed words to bit bank 3 where they are loaded.
    const std::vector<uint32_t> seedw =
        both(both(testonly::ConstraintsReading(pub, w0_cols), testonly::ConstraintsReading(pub, bank3_cols)),
             testonly::ConstraintsReading(pub, {}, wseed_ctl));
    BOOST_CHECK_EQUAL(seedw.size(), 2U);
    // The constraints that hold the inner hash across the last row of block 2.
    std::vector<uint32_t> inner_cols;
    for (uint32_t i = 0; i < 16; ++i) inner_cols.push_back(L.col_h_inner + i);
    const std::vector<uint32_t> spn010 =
        both(testonly::ConstraintsReading(pub, inner_cols), testonly::ConstraintsReading(pub, {}, {L.ctl_h_chain_blk}));
    BOOST_CHECK_EQUAL(spn010.size(), 16U);
    std::vector<uint32_t> round3 = spn009;
    round3.insert(round3.end(), seedw.begin(), seedw.end());
    round3.insert(round3.end(), spn010.begin(), spn010.end());
    std::sort(round3.begin(), round3.end());

    struct Run { const char* id; const char* title; bool relax; bool unfixed; };
    const Run runs[] = {
        {"A", "RUN A: every constraint kept, public boundary free", false, false},
        {"B", "RUN B: single-cell checks of carry-like cells dropped, public boundary free", true, false},
        {"C", "RUN C: run B with the 8 feed-forward recompositions, the 2 seed-word recompositions and the 16 inner-hash holds ignored", true, true},
    };
    for (const Run& run : runs) {
        if (only != nullptr && std::string(only) != run.id) continue;
        testonly::KernelOptions opt;
        opt.relax_small_domain = run.relax;
        opt.free_public = true;
        if (run.unfixed) opt.skip = round3;
        opt.row_limit = full ? 0 : (L.stage_hmac2 + 400);
        testonly::KernelData D;
        BOOST_REQUIRE(testonly::KernelSweep(seed, pub, opt, D));
        // A direction that moves a HASH160 output word does so by a multiple of 2^32 against a carry
        // of the last RIPEMD-160 row. It exists only because this test frees the public pin: the
        // public words are built from script bytes and are below 2^32. Such directions are counted
        // apart and must not survive the step. A direction that moves a Cx cell is a defect.
        uint64_t pub_dirs = 0, hash_dirs = 0, hash_dirs_held = 0, bus_dirs = 0, pos_dirs = 0, realised = 0, tried = 0;
        for (const auto& k : D.kinds) {
            const bool hash_only = k.touches_public && k.shape.find("R_OUT[") != std::string::npos && k.shape.find("P_ST[") == std::string::npos;
            if (hash_only) { hash_dirs += k.count; hash_dirs_held += k.realised; }
            else if (k.touches_public) pub_dirs += k.count;
            if (k.touches_bus) bus_dirs += k.count;
            if (k.touches_poseidon) pos_dirs += k.count;
            tried += k.tried; realised += k.realised;
        }
        BOOST_TEST_MESSAGE("KERNEL run=" << run.id << " rows=" << D.rows << " constraints=" << D.n_constraints
                           << " jacobian_rows=" << D.jacobian_rows << " checks_dropped=" << D.membership_rows_dropped
                           << " unread_cells=" << D.free_unread << " single_cell_directions=" << D.free_single
                           << " multi_cell_directions=" << D.free_multi << " shapes=" << D.kinds.size()
                           << " directions_moving_public_output=" << pub_dirs << " moving_hash160_word_by_2^32=" << hash_dirs
                           << " of_those_step_held=" << hash_dirs_held << " moving_bus_cell=" << bus_dirs
                           << " moving_poseidon_cell=" << pos_dirs << " stepped=" << tried << " step_held=" << realised
                           << " nonzero_on_witness=" << D.nonzero_on_witness);
        BOOST_CHECK_EQUAL(D.nonzero_on_witness, 0U);
        // Constraints that read a public value: 4 of Cx and 5 of the HASH160 pin; in the P2TR
        // shape 16 more, the limbs of the output key.
        BOOST_CHECK_EQUAL(D.public_constraints.size(), DFamily() == 0x03 ? 25U : 9U);
        BOOST_CHECK_MESSAGE(hash_dirs_held == 0, "run " << run.id << ": a step that moves a HASH160 word kept every constraint");
        if (!run.unfixed) {
            BOOST_CHECK_MESSAGE(pub_dirs == 0, "run " << run.id << ": " << pub_dirs << " kernel directions move a public output");
            BOOST_CHECK_MESSAGE(pos_dirs == 0, "run " << run.id << ": " << pos_dirs << " kernel directions move a Poseidon cell");
        } else {
            BOOST_CHECK_MESSAGE(pub_dirs > 0, "run C: the test did not find the direction that reaches Cx in the system without those constraints");
        }
        if (dir != nullptr) WriteKernelReport(std::string(dir) + "/kernel_run_" + run.id + (full ? "_full" : "_first_rows") + ".txt", run.title, opt, D);
    }
}

// The source family is bound in the proof. A witness that is honest
// for one family (its path, its key, its HASH160) is proved against the statement of
// another family and must be refused by the production verifier:
//   - the P2WPKH witness (BIP84 path) under the P2PKH statement of the same seed and position;
//   - the P2PKH witness (BIP44 path) under the P2WPKH statement;
//   - the witness of one family under a statement that keeps that family's key hash and
//     Cx but wraps the hash in the other family's script and names the other family in
//     the locator ("the same key hash under another script shape").
// What refuses them is not new: the purpose word of the first derivation step and the
// leaf context are public words of the circuit, and both depend on the family.
BOOST_AUTO_TEST_CASE(r4_family_binding_forged_witness)
{
    const auto seed = DSeed(0x44);
    UnifiedSeedPublicInputs pub_wpkh{}, pub_pkh{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(0x02, 0), 0, 5000ULL, DPpih(0xF1), pub_wpkh));
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(0x00, 0), 0, 5000ULL, DPpih(0xF1), pub_pkh));
    BOOST_REQUIRE_EQUAL(pub_wpkh.spent_script_pub_key.size(), 22U);
    BOOST_REQUIRE_EQUAL(pub_pkh.spent_script_pub_key.size(), 25U);
    // Different paths, so different keys and different Cx.
    BOOST_CHECK(!std::equal(pub_wpkh.spent_script_pub_key.begin() + 2, pub_wpkh.spent_script_pub_key.begin() + 22,
                            pub_pkh.spent_script_pub_key.begin() + 3));
    BOOST_CHECK(pub_wpkh.cx != pub_pkh.cx);

    std::string why;
    Trace t_wpkh, t_pkh;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub_wpkh, testonly::WitnessFaults{}, t_wpkh, why), why);
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub_pkh, testonly::WitnessFaults{}, t_pkh, why), why);
    BOOST_CHECK(testonly::ListViolations(pub_wpkh, t_wpkh, 4).empty());
    BOOST_CHECK(testonly::ListViolations(pub_pkh, t_pkh, 4).empty());

    // The key hash of one family in the script shape and locator of the other.
    UnifiedSeedPublicInputs wpkh_hash_as_pkh = pub_wpkh;
    wpkh_hash_as_pkh.qd4_header_core = pub_pkh.qd4_header_core;
    wpkh_hash_as_pkh.source_family = pub_pkh.source_family;
    wpkh_hash_as_pkh.spent_script_pub_key = pub_pkh.spent_script_pub_key;
    std::copy(pub_wpkh.spent_script_pub_key.begin() + 2, pub_wpkh.spent_script_pub_key.begin() + 22,
              wpkh_hash_as_pkh.spent_script_pub_key.begin() + 3);
    UnifiedSeedPublicInputs pkh_hash_as_wpkh = pub_pkh;
    pkh_hash_as_wpkh.qd4_header_core = pub_wpkh.qd4_header_core;
    pkh_hash_as_wpkh.source_family = pub_wpkh.source_family;
    pkh_hash_as_wpkh.spent_script_pub_key = pub_wpkh.spent_script_pub_key;
    std::copy(pub_pkh.spent_script_pub_key.begin() + 3, pub_pkh.spent_script_pub_key.begin() + 23,
              pkh_hash_as_wpkh.spent_script_pub_key.begin() + 2);

    struct X { const char* name; const UnifiedSeedPublicInputs* pub; const Trace* T; };
    const X cases[] = {
        {"family_p2wpkh_witness_under_p2pkh_statement", &pub_pkh, &t_wpkh},
        {"family_p2pkh_witness_under_p2wpkh_statement", &pub_wpkh, &t_pkh},
        {"family_p2wpkh_key_hash_in_p2pkh_script", &wpkh_hash_as_pkh, &t_wpkh},
        {"family_p2pkh_key_hash_in_p2wpkh_script", &pkh_hash_as_wpkh, &t_pkh},
    };
    unsigned accepted = 0;
    for (const X& c : cases) {
        const Outcome o = ProveAndVerify(c.name, seed, *c.pub, *c.T);
        BOOST_CHECK_MESSAGE(!o.viol.empty(), c.name << ": a witness of the other family violates NO constraint");
        BOOST_CHECK_MESSAGE(!o.accepted, c.name << ": A PROOF FOR ONE FAMILY WAS ACCEPTED UNDER ANOTHER");
        if (o.accepted) ++accepted;
    }
    BOOST_TEST_MESSAGE("FAMILY_BINDING tried=" << std::size(cases) << " accepted=" << accepted);
}

// P2SH-P2WPKH. The public 20 bytes are HASH160 of the redeem script
// 0x00 0x14 || HASH160(pubkey). The new handoffs, each with a false or a second witness:
//   first RIPEMD-160 output -> the 20 bytes of the load row      (R_LINK2, row stage_ripemd + 80)
//   load row bytes, prefix and padding -> SHA-256 message words  (S_LOAD2, row stage_load2)
//   SHA-256 of the redeem script -> BUS_C -> byte swap            (S_LAST, R_SWAP: the constraints of the first pass)
//   second RIPEMD-160 output -> public                            (R_PIN)
BOOST_AUTO_TEST_CASE(r4_p2sh_redeem_handoffs)
{
    const auto L = testonly::GetForgeLayout();
    const uint8_t fam = 0x01;
    auto fault = [](void (*set)(testonly::WitnessFaults&)) { testonly::WitnessFaults f; set(f); return f; };
    auto mk = [](int kind, uint32_t base, uint32_t step) {
        testonly::WitnessFaults f; f.inband = kind; f.inband_base = base; f.inband_step = step; return f;
    };
    const uint32_t link = L.stage_ripemd + 80, load = L.stage_load2, s2 = L.stage_sha256b, sw2 = L.stage_swap2, r2 = L.stage_ripemd2;

    // 1. False witnesses: one value changed where it is handed over, everything after it
    //    computed from the changed value, the public script hash read off the trace.
    const Case cases[] = {
        {"p2sh_redeem_bytes_differ_from_key_hash", fault([](testonly::WitnessFaults& f) { f.redeem_in = true; }), link, link},
        {"p2sh_redeem_prefix_0x0015", fault([](testonly::WitnessFaults& f) { f.redeem_prefix = true; }), load, load},
        {"p2sh_sha256_of_redeem_to_bus", fault([](testonly::WitnessFaults& f) { f.sha2_out = true; }), s2 + 63, s2 + 63},
        {"p2sh_second_ripemd_input_differs_from_bus", fault([](testonly::WitnessFaults& f) { f.ripe2_in = true; }), sw2, sw2},
        {"p2sh_inband_sha256b_round_a_t20", mk(testonly::IB_SHA256_ROUND, s2, 20), s2 + 20, s2 + 20},
        {"p2sh_inband_sha256b_schedule_w33", mk(testonly::IB_SHA256_SCHED, s2, 33), s2 + 32, s2 + 33},
        {"p2sh_inband_sha256b_feed_forward_w2", mk(testonly::IB_SHA256_FF, s2, 2), s2 + 63, s2 + 63},
        {"p2sh_inband_ripemd2_round37_left", mk(testonly::IB_RIPEMD_ROUND, r2, 74), r2 + 37, r2 + 37},
        {"p2sh_inband_ripemd2_combine_w1", mk(testonly::IB_RIPEMD_FF, r2, 1), r2 + 80, r2 + 80},
    };
    unsigned accepted = 0, tried = 0;
    uint8_t tag = 0x30;
    for (const auto& c : cases) { accepted += RunFaultCase(c, tag++, fam) ? 1 : 0; ++tried; }

    // 2. Second encodings and cells nothing reads, on an honest trace.
    const auto seed = DSeed(0x3F);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(fam, 0), 0, 5000ULL, DPpih(0x3F), pub));
    BOOST_REQUIRE_EQUAL(pub.spent_script_pub_key.size(), 23U);
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());
    const uint32_t rb = L.col_r_base;
    const Fp two32 = Fp(1ULL << 32);
    std::vector<SecondEncoding> enc;
    {
        // A word of the key hash written as value + 2^32 with the combine carry one lower
        // (or value - 2^32 with it one higher): the same sum, a second encoding of the word.
        for (uint32_t d : {0u, 3u}) {
            const uint64_t cc = honest[rb + 291 + d][link].m_val;
            SecondEncoding c;
            c.name = "p2sh_key_hash_word" + std::to_string(d) + (cc >= 1 ? "_plus_2^32" : "_minus_2^32");
            c.T = honest;
            if (cc >= 1) { c.T[rb + 286 + d][link] = honest[rb + 286 + d][link] + two32; c.T[rb + 291 + d][link] = Fp(cc - 1); }
            else         { c.T[rb + 286 + d][link] = honest[rb + 286 + d][link] - two32; c.T[rb + 291 + d][link] = Fp(cc + 1); }
            c.row_lo = link; c.row_hi = link;
            enc.push_back(std::move(c));
        }
        // Two bytes of the load row written as (b0 + 256, b1 - 1) or (b0 - 256, b1 + 1): the
        // same word of the key hash, not bytes. The lookup must refuse them.
        {
            SecondEncoding c;
            c.name = "p2sh_load_row_bytes_second_encoding";
            c.T = honest;
            const bool up = honest[L.col_bytes + 1][load].m_val >= 1;
            c.T[L.col_bytes + 0][load] = up ? honest[L.col_bytes + 0][load] + Fp(256) : honest[L.col_bytes + 0][load] - Fp(256);
            c.T[L.col_bytes + 1][load] = up ? honest[L.col_bytes + 1][load] - Fp(1) : honest[L.col_bytes + 1][load] + Fp(1);
            c.row_lo = link; c.row_hi = L.row_active_end; // the lookup's running sum is wrong from the load row on
            enc.push_back(std::move(c));
        }
        // The same for the bytes of the second swap row (SHA-256 word 0 of the redeem hash).
        {
            SecondEncoding c;
            c.name = "p2sh_second_swap_row_bytes_second_encoding";
            c.T = honest;
            const bool up = honest[L.col_bytes + 1][sw2].m_val >= 1;
            c.T[L.col_bytes + 0][sw2] = up ? honest[L.col_bytes + 0][sw2] + Fp(256) : honest[L.col_bytes + 0][sw2] - Fp(256);
            c.T[L.col_bytes + 1][sw2] = up ? honest[L.col_bytes + 1][sw2] - Fp(1) : honest[L.col_bytes + 1][sw2] + Fp(1);
            c.row_lo = sw2 - 1; c.row_hi = L.row_active_end;
            enc.push_back(std::move(c));
        }
        // Cells nothing reads: message-word registers 6, 7 and 8 of the second SHA-256 are
        // held on rounds 0..5 and loaded by no round (words 6..15 are public).
        {
            SecondEncoding c;
            c.name = "p2sh_unread_word_registers_6_7_8";
            c.T = honest;
            for (uint32_t t = 0; t <= 5; ++t) {
                c.T[L.col_s_out + 6][s2 + t] = Fp(0x1234567ULL);
                c.T[L.col_s_out + 7][s2 + t] = Fp(0x7654321ULL);
                c.T[L.col_s_ffc + 0][s2 + t] = Fp(0x1111ULL);
            }
            c.expect_forced = false;
            enc.push_back(std::move(c));
        }
    }
    for (const auto& c : enc) { accepted += (RunSecondEncoding(c, seed, pub, honest) && c.expect_forced) ? 1 : 0; ++tried; }
    BOOST_TEST_MESSAGE("P2SH_HANDOFFS tried=" << tried << " false_or_forced_accepted=" << accepted);
}

// The rows of the redeem-script hash are idle in the other shapes.
// Written with other values in a P2WPKH (or P2PKH) trace they change nothing: no
// constraint reads them, the proof is accepted and the public outputs are the same.
// The bus columns on those rows are still held: changing one there is refused.
BOOST_AUTO_TEST_CASE(r4_idle_rows_of_the_other_shapes)
{
    const auto L = testonly::GetForgeLayout();
    const uint8_t fam = DFamily() == 0x01 ? uint8_t{0x02} : DFamily();
    const auto seed = DSeed(0x5A);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(fam, 0), 0, 5000ULL, DPpih(0x5A), pub));
    Trace honest;
    std::string why;
    BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why), why);
    {
        SecondEncoding c;
        c.name = "idle_rows_working_area_written";
        c.T = honest;
        for (uint32_t r = L.stage_load2; r < L.row_active_end; ++r)
            for (uint32_t col = L.col_bank; col < L.W; col += 7) c.T[col][r] = Fp(0xABCDEFULL + r + col);
        c.expect_forced = false;
        RunSecondEncoding(c, seed, pub, honest);
    }
    {
        SecondEncoding c;
        c.name = "idle_rows_seed_bus_changed";
        c.T = honest;
        c.T[L.col_bus_seed + 3][L.stage_sha256b + 10] = honest[L.col_bus_seed + 3][L.stage_sha256b + 10] + Fp::One();
        c.row_lo = L.stage_sha256b + 9; c.row_hi = L.stage_sha256b + 10;
        RunSecondEncoding(c, seed, pub, honest);
    }
}


// The shared statement vectors written by the builder of a second, independent
// implementation (a vectors.json file; the
// file is read, nothing of that builder's code is used). QSAVE_VECTORS_JSON names the file;
// without it the test reports that it did not run. QSAVE_VEC_ONLY="P01,N08" runs those alone.
//
// Positive vector: the public inputs this build computes from the seed and the record must
// equal the vector's (script and Cx), the honest trace must reach the vector's HASH160 and Cx
// and satisfy every constraint, and the production prover's proof must verify.
// Negative vector: the statement must be refused before any trace, or the witness the vector
// names must violate a constraint and the dishonest prover's proof of it must be rejected by
// the production verifier, or (where the trace does not carry the changed value) the proof of
// the base positive vector must be rejected under the negative's public inputs.
BOOST_AUTO_TEST_CASE(r5_shared_vectors)
{
    const char* path = std::getenv("QSAVE_VECTORS_JSON");
    if (path == nullptr) {
        BOOST_TEST_MESSAGE("VECTORS NOT RUN: set QSAVE_VECTORS_JSON to the path of vectors.json");
        return;
    }
    std::ifstream in(path);
    BOOST_REQUIRE_MESSAGE(in.good(), "cannot open " << path);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    UniValue root;
    BOOST_REQUIRE(root.read(text));
    std::set<std::string> only;
    if (const char* e = std::getenv("QSAVE_VEC_ONLY")) {
        std::string cur;
        for (const char* c = e;; ++c) {
            if (*c == ',' || *c == 0) { if (!cur.empty()) only.insert(cur); cur.clear(); if (*c == 0) break; }
            else cur.push_back(*c);
        }
    }
    const bool native_only = std::getenv("QSAVE_DISHONEST_NATIVE_ONLY") != nullptr;

    auto hex = [](const UniValue& v) { return ParseHex(v.get_str()); };
    auto read_public = [&](const UniValue& pubv, UnifiedSeedPublicInputs& pub) {
        pub = UnifiedSeedPublicInputs{};
        const auto hc = hex(pubv["qd4_header_core"]);
        const auto cx = hex(pubv["cx"]);
        const auto dg = hex(pubv["transaction_digest"]);
        if (hc.size() != 16 || cx.size() != 32 || dg.size() != 32) return false;
        std::copy(hc.begin(), hc.end(), pub.qd4_header_core.begin());
        std::copy(cx.begin(), cx.end(), pub.cx.begin());
        std::copy(dg.begin(), dg.end(), pub.ppih.begin());
        pub.leaf_index = static_cast<uint32_t>(pubv["leaf_index"].getInt<int64_t>());
        pub.spent_amount = static_cast<uint64_t>(pubv["spent_amount"].getInt<int64_t>());
        pub.source_family = static_cast<QSAVE::seedproof::SourceFamily>(pubv["source_family"].getInt<int>());
        pub.spent_script_pub_key = hex(pubv["script_pub_key"]);
        return true;
    };

    std::map<std::string, std::pair<UnifiedSeedPublicInputs, std::vector<uint8_t>>> proofs; // by positive id
    unsigned pos_agree = 0, pos_total = 0, neg_rejected = 0, neg_total = 0;

    const UniValue& positives = root["positive"];
    for (size_t i = 0; i < positives.size(); ++i) {
        const UniValue& v = positives[i];
        const std::string id = v["id"].get_str();
        // A negative that needs the proof of its base positive pulls that positive in.
        bool wanted = only.empty() || only.count(id) != 0;
        if (!wanted) {
            const UniValue& negs = root["negative"];
            for (size_t k = 0; k < negs.size(); ++k)
                if (only.count(negs[k]["id"].get_str()) != 0 && negs[k].exists("how_to_run") && negs[k]["base_positive"].get_str() == id) wanted = true;
        }
        if (!wanted) continue;
        ++pos_total;
        UnifiedSeedPublicInputs want{};
        BOOST_REQUIRE(read_public(v["public"], want));
        const auto seed = hex(v["secret"]["wallet_seed"]);
        UnifiedSeedPublicInputs got{};
        const bool built = BuildUnifiedPublicInputs(seed, want.qd4_header_core, want.leaf_index, want.spent_amount, want.ppih, got);
        const bool pub_agree = built && got.cx == want.cx && got.spent_script_pub_key == want.spent_script_pub_key &&
                               got.source_family == want.source_family;
        bool outputs = false, satisfied = false, proof_ok = false;
        size_t proof_bytes = 0;
        std::string why;
        if (pub_agree) {
            Trace T;
            if (testonly::BuildTrace(seed, got, testonly::WitnessFaults{}, T, why)) {
                std::array<uint8_t, 32> cx{};
                std::array<uint8_t, 20> h160{};
                testonly::ReadTraceOutputs(got, T, cx, h160);
                const auto want_h = hex(v["secret"]["hash160"]);
                outputs = cx == want.cx && want_h.size() == 20 && std::equal(h160.begin(), h160.end(), want_h.begin());
                satisfied = testonly::ListViolations(got, T, 4).empty();
            }
            if (!native_only) {
                const auto res = ProveUnifiedSeedStark(seed, got, FreshEntropy());
                proof_bytes = res.proof_bytes;
                proof_ok = res.ok && VerifyUnifiedSeedStark(res.proof, want, why);
                if (proof_ok) proofs[id] = {want, res.proof};
            }
        }
        const bool agree = pub_agree && outputs && satisfied && (native_only || proof_ok);
        if (agree) ++pos_agree;
        BOOST_CHECK_MESSAGE(agree, "vector " << id << " DISAGREES");
        BOOST_TEST_MESSAGE("VECTOR " << id << " public_inputs=" << (pub_agree ? "AGREE" : "DISAGREE")
                           << " trace_outputs=" << (outputs ? "AGREE" : "DISAGREE")
                           << " constraints=" << (satisfied ? "satisfied" : "VIOLATED")
                           << " proof=" << (native_only ? "not run" : (proof_ok ? "accepted" : "NOT ACCEPTED"))
                           << " proof_bytes=" << proof_bytes << " result=" << (agree ? "AGREE" : "DISAGREE"));
    }

    const UniValue& negatives = root["negative"];
    for (size_t i = 0; i < negatives.size(); ++i) {
        const UniValue& v = negatives[i];
        const std::string id = v["id"].get_str();
        if (!only.empty() && only.count(id) == 0) continue;
        ++neg_total;
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE(read_public(v["public"], pub));
        const auto seed = hex(v["witness_wallet_seed"]);
        std::string how, why;
        bool rejected = false;

        // The witness: the named seed; for a two-seed vector, the assignment of the two
        // seeds to the clauses under which the trace reaches the public Cx and HASH160.
        Trace T;
        std::vector<uint8_t> trace_seed = seed;
        bool have_trace = false;
        if (v.exists("second_witness_wallet_seed")) {
            const auto seed_b = hex(v["second_witness_wallet_seed"]);
            for (int order = 0; order < 2 && !have_trace; ++order) {
                const auto& c1 = order == 0 ? seed : seed_b;
                const auto& c2 = order == 0 ? seed_b : seed;
                testonly::WitnessFaults f{};
                f.two_seed = true;
                std::copy(c2.begin(), c2.end(), f.seed2.begin());
                Trace cand;
                if (!testonly::BuildTrace(c1, pub, f, cand, why)) continue;
                std::array<uint8_t, 32> cx{};
                std::array<uint8_t, 20> h160{};
                testonly::ReadTraceOutputs(pub, cand, cx, h160);
                if (cx == pub.cx && pub.spent_script_pub_key.size() == 22 && std::equal(h160.begin(), h160.end(), pub.spent_script_pub_key.begin() + 2)) {
                    T = std::move(cand); trace_seed = c1; have_trace = true;
                }
            }
            if (!have_trace) why = "neither assignment of the two seeds reaches the public outputs";
        } else {
            have_trace = testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, T, why);
        }

        if (!have_trace) {
            // Refused before any trace: the production verifier must refuse the statement too.
            std::string vwhy;
            const std::vector<uint8_t> dummy(64, 0);
            const bool acc = VerifyUnifiedSeedStark(dummy, pub, vwhy);
            rejected = !acc;
            how = "statement refused before any trace (" + why + ")";
        } else {
            const auto viol = testonly::ListViolations(pub, T, 64);
            if (!viol.empty()) {
                const Outcome o = ProveAndVerify(id.c_str(), trace_seed, pub, T);
                rejected = native_only ? true : (o.proved && !o.accepted);
                BOOST_CHECK_MESSAGE(native_only || o.proved, id << ": the dishonest prover produced no proof: " << o.why);
                how = "witness violates " + std::to_string(viol.size()) + " constraints; dishonest proof " +
                      (native_only ? "not run" : (o.accepted ? "ACCEPTED" : "rejected: " + o.why));
            } else {
                // The trace does not carry what was changed (transaction digest, amount): the
                // proof of the base positive, presented under these public inputs.
                const std::string base = v["base_positive"].get_str();
                const auto it = proofs.find(base);
                if (native_only) {
                    rejected = true;
                    how = "trace satisfied; needs the proof of " + base + ": not run";
                } else if (it == proofs.end()) {
                    how = "trace satisfied and no proof of " + base + " at hand";
                } else {
                    std::string vwhy;
                    const bool base_ok = VerifyUnifiedSeedStark(it->second.second, it->second.first, vwhy);
                    const bool acc = VerifyUnifiedSeedStark(it->second.second, pub, vwhy);
                    rejected = base_ok && !acc;
                    how = "trace satisfied; proof of " + base + " under these inputs " + (acc ? "ACCEPTED" : "rejected: " + vwhy);
                }
            }
        }
        if (rejected) ++neg_rejected;
        BOOST_CHECK_MESSAGE(rejected, "negative vector " << id << " NOT REJECTED: " << how);
        BOOST_TEST_MESSAGE("VECTOR " << id << " expected=reject result=" << (rejected ? "AGREE (rejected)" : "DISAGREE (not rejected)") << " how=" << how);
    }
    BOOST_TEST_MESSAGE("VECTORS positives_agree=" << pos_agree << "/" << pos_total << " negatives_rejected=" << neg_rejected << "/" << neg_total
                       << (native_only ? " NATIVE ONLY: no proof was made" : ""));
}

// ============================================================================================
// P2TR key path (family 0x03) as a
// shape of its own with 2^17 rows. After the leaf key P = k * G:
//   x(P) on the bus          -> 32 bytes of the load row -> tweak hash words   (T_XLOAD, row stage_t_load)
//   tweak hash t             -> BUS_C                                          (T_SLAST, row stage_t_sha + 63)
//   parity of y(P), k        -> d = k or n - k -> BUS_K                        (T_NEG, row stage_t_neg)
//   t on BUS_C               -> first addend of the addition                   (T_TFROMC, row stage_t_modn)
//   q = d + t mod n          -> BUS_K -> scalar of the fourth ladder           (mod-n rows, E_CHK_SBL)
//   x(Q) of the fourth ladder -> BUS_SERP_X -> public output key               (T_PIN, row stage_t_pin)
// ============================================================================================
namespace {
//! A seed tag whose P2TR leaf key at index 0 has the wanted y parity.
uint8_t TagWithParity(bool want_odd, const testonly::ForgeLayout& L, UnifiedSeedPublicInputs& pub, Trace& honest)
{
    for (uint8_t tag = 0xC0; tag < 0xF0; ++tag) {
        const auto seed = DSeed(tag);
        if (!BuildUnifiedPublicInputs(seed, DHeaderFamily(0x03, 0), 0, 5000ULL, DPpih(tag), pub)) continue;
        std::string why;
        if (!testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, honest, why)) continue;
        if ((honest[L.col_bus_serp_par][L.stage_t_neg].m_val == 1) == want_odd) return tag;
    }
    BOOST_FAIL("no seed tag with the wanted parity");
    return 0;
}
} // namespace

BOOST_AUTO_TEST_CASE(p2tr_handoffs)
{
    const auto L = testonly::GetForgeLayout();
    const uint8_t fam = 0x03;
    auto fault = [](void (*set)(testonly::WitnessFaults&)) { testonly::WitnessFaults f; set(f); return f; };
    auto mk = [](int kind, uint32_t base, uint32_t step) {
        testonly::WitnessFaults f; f.inband = kind; f.inband_base = base; f.inband_step = step; return f;
    };
    const uint32_t ld = L.stage_t_load, sh = L.stage_t_sha, ng = L.stage_t_neg, mn = L.stage_t_modn, la = L.stage_t_ladder,
                   pin = L.stage_t_pin, ro = 256 * 72, end = L.row_active_end_p2tr;

    // 1. False witnesses: one value changed where it is handed over, everything after it
    //    computed from the changed value, the public output key read off the trace.
    const Case cases[] = {
        {"p2tr_load_row_bytes_differ_from_x_of_P", fault([](testonly::WitnessFaults& f) { f.tap_x_bytes = true; }), ld, ld},
        {"p2tr_tweak_hash_input_differs_from_the_load_row", fault([](testonly::WitnessFaults& f) { f.tap_x_in = true; }), ld, ld},
        {"p2tr_tweak_hash_starts_from_another_state", fault([](testonly::WitnessFaults& f) { f.tap_init = true; }), sh, sh},
        {"p2tr_tweak_hash_output_to_bus", fault([](testonly::WitnessFaults& f) { f.tap_t_out = true; }), sh + 63, sh + 63},
        {"p2tr_secret_negated_on_the_wrong_parity", fault([](testonly::WitnessFaults& f) { f.tap_neg_wrong = true; }), ng, ng},
        {"p2tr_tweak_addend_differs_from_t", fault([](testonly::WitnessFaults& f) { f.tap_t_bank = true; }), mn, mn},
        {"p2tr_output_secret_to_bus_k", fault([](testonly::WitnessFaults& f) { f.modn_kout = true; f.ckd_step = 5; }), mn + 3, mn + 3},
        {"p2tr_bus_k_to_output_ladder_scalar", fault([](testonly::WitnessFaults& f) { f.ladder = 3; f.ladder_k = true; }), la + ro, la + ro},
        {"p2tr_output_ladder_x_to_bus", fault([](testonly::WitnessFaults& f) { f.ladder = 3; f.ladder_x = true; }), la + ro + 13, la + ro + 13},
        {"p2tr_leaf_parity_to_bus", fault([](testonly::WitnessFaults& f) { f.ladder = 2; f.ladder_par = true; }), L.stage_ladder[2] + ro + 13, L.stage_ladder[2] + ro + 13},
        {"p2tr_leaf_x_to_bus", fault([](testonly::WitnessFaults& f) { f.ladder = 2; f.ladder_x = true; }), L.stage_ladder[2] + ro + 13, L.stage_ladder[2] + ro + 13},
        {"p2tr_inband_tweak_hash_round_a_t20", mk(testonly::IB_SHA256_ROUND, sh, 20), sh + 20, sh + 20},
        {"p2tr_inband_tweak_hash_schedule_w33", mk(testonly::IB_SHA256_SCHED, sh, 33), sh + 32, sh + 33},
        {"p2tr_inband_tweak_hash_feed_forward_w2", mk(testonly::IB_SHA256_FF, sh, 2), sh + 63, sh + 63},
        {"p2tr_inband_tweak_addition_sum", mk(testonly::IB_MODN_SUM, mn, 0), mn, mn},
        {"p2tr_inband_output_ladder_point_bit100_chain5", mk(testonly::IB_LADDER_POINT, la, 100 * 18 + 5), la + 100 * 72 + 20, la + 100 * 72 + 23},
        {"p2tr_inband_output_ladder_wrong_bit_77", mk(testonly::IB_LADDER_BIT, la, 77), la + 77 * 72, la + 78 * 72},
    };
    // QSAVE_P2TR_ONLY="name,name" runs those cases alone.
    std::set<std::string> only;
    if (const char* e = std::getenv("QSAVE_P2TR_ONLY")) {
        std::string cur;
        for (const char* q = e;; ++q) {
            if (*q == ',' || *q == 0) { if (!cur.empty()) only.insert(cur); cur.clear(); if (*q == 0) break; }
            else cur.push_back(*q);
        }
    }
    auto wanted = [&](const std::string& name) { return only.empty() || only.count(name) != 0; };
    unsigned accepted = 0, tried = 0;
    uint8_t tag = 0x70;
    for (const auto& c : cases) {
        const uint8_t this_tag = tag++;
        if (!wanted(c.name)) continue;
        accepted += RunFaultCase(c, this_tag, fam) ? 1 : 0; ++tried;
    }

    // 2. An honest trace of a key with odd y (the negation is exercised).
    UnifiedSeedPublicInputs pub{};
    Trace honest;
    const uint8_t otag = TagWithParity(true, L, pub, honest);
    const auto seed = DSeed(otag);
    BOOST_REQUIRE_EQUAL(pub.spent_script_pub_key.size(), 34U);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());

    // 2a. The public output key is not the one the witness reaches: the trace is built for
    //     the altered statement (so clause 1 holds for it) and only the pin row fails.
    {
        UnifiedSeedPublicInputs p2 = pub;
        p2.spent_script_pub_key[33] ^= 0x01;
        Trace T;
        std::string why;
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, p2, testonly::WitnessFaults{}, T, why), why);
        std::array<uint8_t, 32> cx{};
        std::array<uint8_t, 20> h{};
        testonly::ReadTraceOutputs(p2, T, cx, h);
        p2.cx = cx;
        if (wanted("p2tr_public_output_key_is_not_the_derived_one")) {
            accepted += RunMutationCase("p2tr_public_output_key_is_not_the_derived_one", seed, p2, T, pin, pin) ? 1 : 0; ++tried;
        }
        // ... and the untweaked internal key in the script.
        UnifiedSeedPublicInputs p3 = pub;
        for (int l = 0; l < 16; ++l) {
            const uint64_t v = honest[L.col_bus_serp_x + l][ld].m_val;
            p3.spent_script_pub_key[2 + 30 - 2 * l] = static_cast<uint8_t>(v >> 8);
            p3.spent_script_pub_key[2 + 31 - 2 * l] = static_cast<uint8_t>(v);
        }
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, p3, testonly::WitnessFaults{}, T, why), why);
        testonly::ReadTraceOutputs(p3, T, cx, h);
        p3.cx = cx;
        if (wanted("p2tr_script_holds_the_untweaked_internal_key")) {
            accepted += RunMutationCase("p2tr_script_holds_the_untweaked_internal_key", seed, p3, T, pin, pin) ? 1 : 0; ++tried;
        }
    }

    // 2b. Second encodings and cells nothing reads.
    const Fp two32 = Fp(1ULL << 32), two16 = Fp(65536), c256 = Fp(256);
    std::vector<SecondEncoding> enc;
    {
        // Two bytes of x(P) on the load row written as (b0 + 1, b1 - 256): the same limb and the
        // same message word, not bytes. Only the lookup can refuse them.
        SecondEncoding c;
        c.name = "p2tr_load_row_bytes_second_encoding";
        c.T = honest;
        c.T[L.col_bytes + 0][ld] = honest[L.col_bytes + 0][ld] + Fp::One();
        c.T[L.col_bytes + 1][ld] = honest[L.col_bytes + 1][ld] - c256;
        c.row_lo = ld - 1; c.row_hi = end;
        enc.push_back(std::move(c));
    }
    {
        // The same for two bytes of the even-y secret d (limb = b0 + 256 * b1).
        SecondEncoding c;
        c.name = "p2tr_even_y_secret_bytes_second_encoding";
        c.T = honest;
        c.T[L.col_bytes + 0][ng] = honest[L.col_bytes + 0][ng] + c256;
        c.T[L.col_bytes + 1][ng] = honest[L.col_bytes + 1][ng] - Fp::One();
        c.row_lo = ng - 1; c.row_hi = end;
        enc.push_back(std::move(c));
    }
    {
        // d written with limb 0 one carry higher and limb 1 one lower (the same integer), the
        // carry cell of the negation and the carry byte of the addition moved to match, so
        // that the limb equations of both rows still hold. The byte decomposition of d on the
        // negation row is then all that stands against it: the high byte of limb 0 is 256 more.
        SecondEncoding c;
        c.name = "p2tr_even_y_secret_limbs_second_encoding_all_sums_kept";
        c.T = honest;
        const bool up = honest[L.col_e_c + 0][ng].m_val == 0; // carry 0 -> 1 (limb0 + 2^16, limb1 - 1) or 1 -> 0
        const Fp d0 = up ? two16 : (Fp::Zero() - two16), d1 = up ? (Fp::Zero() - Fp::One()) : Fp::One();
        c.T[L.col_e_c + 0][ng] = up ? Fp::One() : Fp::Zero();
        ShiftRun(c.T, L.col_bus_k + 0, ng + 1, mn + 4, d0);
        ShiftRun(c.T, L.col_bus_k + 1, ng + 1, mn + 4, d1);
        // A lookup slot moved from one byte value to another: the multiplicity column follows,
        // so that the lookup's sum still closes and only what the case is about can refuse it.
        auto move_byte = [&](Trace& T, uint32_t slot, uint32_t row, bool plus) {
            const uint64_t v0 = honest[L.col_bytes + slot][row].m_val;
            BOOST_REQUIRE_MESSAGE(plus ? v0 < 255 : v0 > 0, "pick another seed: slot " << slot << " cannot move and stay a byte");
            const uint64_t v1 = plus ? v0 + 1 : v0 - 1;
            T[L.col_bytes + slot][row] = Fp(v1);
            T[L.col_lu_mult][v0] = T[L.col_lu_mult][v0] - Fp::One();
            T[L.col_lu_mult][v1] = T[L.col_lu_mult][v1] + Fp::One();
        };
        move_byte(c.T, 32, mn, up);        // carry byte of limb 0 in the addition (stored + 2)
        Trace base = c.T;                  // limbs moved, every sum kept, bytes of the even-y row untouched
        c.T[L.col_bytes + 1][ng] = honest[L.col_bytes + 1][ng] + (up ? c256 : (Fp::Zero() - c256)); // not a byte
        move_byte(c.T, 2, ng, !up);        // low byte of limb 1
        c.row_lo = ng - 1; c.row_hi = end;
        // The same with the bytes of the negation row left as they were: the limbs on the
        // bus are then not the bytes of that row.
        SecondEncoding c0;
        c0.name = "p2tr_even_y_secret_limbs_second_encoding_bytes_left";
        c0.T = std::move(base);
        c0.row_lo = ng; c0.row_hi = ng;
        enc.push_back(std::move(c));
        enc.push_back(std::move(c0));
    }
    for (uint32_t w : {0u, 5u}) {
        // A word of t written as value + 2^32 with the feed-forward carry one lower (or the
        // reverse), copied onto the bus. The addend of the addition must refuse it.
        const uint64_t cc = honest[L.col_s_ffc + w][sh + 63].m_val;
        const Fp d = cc >= 1 ? two32 : (Fp::Zero() - two32);
        SecondEncoding c;
        c.name = "p2tr_t_word" + std::to_string(w) + (cc >= 1 ? "_plus_2^32" : "_minus_2^32");
        c.T = honest;
        c.T[L.col_s_out + w][sh + 63] = honest[L.col_s_out + w][sh + 63] + d;
        c.T[L.col_s_ffc + w][sh + 63] = cc >= 1 ? Fp(cc - 1) : Fp(cc + 1);
        ShiftRun(c.T, L.col_bus_c + w, ng, end, d);
        c.row_lo = mn; c.row_hi = mn;
        enc.push_back(std::move(c));
        // ... and with the high limb of the addend moved by 2^16 to match, on the three rows
        // that hold it: the limb is then no longer two bytes.
        SecondEncoding c2;
        c2.name = enc.back().name + "_addend_limb_moved_to_match";
        c2.T = enc.back().T;
        const Fp dl = cc >= 1 ? two16 : (Fp::Zero() - two16);
        for (uint32_t r = mn; r <= mn + 2; ++r) c2.T[L.col_bank + 15 - 2 * w][r] = honest[L.col_bank + 15 - 2 * w][r] + dl;
        c2.row_lo = mn; c2.row_hi = mn + 2;
        enc.push_back(std::move(c2));
    }
    {
        // The ninth held cell of the tweak hash carries nothing: it is pinned to zero.
        SecondEncoding c;
        c.name = "p2tr_ninth_held_cell_written";
        c.T = honest;
        for (uint32_t t = 0; t <= 7; ++t) c.T[L.col_s_ffc + 0][sh + t] = Fp(0x1111ULL);
        c.row_lo = ld; c.row_hi = ld;
        enc.push_back(std::move(c));
    }
    {
        // Parity written as 2 on its whole run (not a bit).
        SecondEncoding c;
        c.name = "p2tr_parity_not_a_bit";
        c.T = honest;
        ShiftRun(c.T, L.col_bus_serp_par, L.stage_ladder[2] + ro + 14, pin, Fp::One());
        c.row_lo = L.stage_ladder[2] + ro + 13; c.row_hi = ng;
        enc.push_back(std::move(c));
    }
    // 2c. The buses on the new rows, each changed from a row after its last reader (or between
    //     its writer and its reader's row) to the end of its run: only the hold before notices.
    {
        struct Hold { const char* name; uint32_t col; uint32_t from; uint32_t to; };
        const Hold holds[] = {
            {"p2tr_hold_bus_seed_in_the_output_ladder", L.col_bus_seed + 5, la + 5000, end},
            {"p2tr_hold_even_y_secret_in_the_addition", L.col_bus_k + 3, mn + 1, mn + 4},
            {"p2tr_hold_output_secret_after_the_ladder_read_it", L.col_bus_k + 3, la + ro + 1, end},
            {"p2tr_hold_tweak_after_the_addition_read_it", L.col_bus_c + 2, mn + 1, end},
            {"p2tr_hold_leaf_x_after_the_hash_read_it", L.col_bus_serp_x + 7, ld + 5, la + ro + 14},
        };
        for (const Hold& h : holds) {
            if (!wanted(h.name)) continue;
            Trace T = honest;
            for (uint32_t r = h.from; r < h.to; ++r) T[h.col][r] = T[h.col][r] + Fp::One();
            accepted += RunMutationCase(h.name, seed, pub, T, h.from - 1, h.from - 1) ? 1 : 0; ++tried;
        }
        // The parity between the leaf ladder and the row that reads it: the hold before the
        // changed rows and the reader both notice.
        if (wanted("p2tr_hold_leaf_parity_before_the_even_y_row")) {
            Trace T = honest;
            for (uint32_t r = ld + 5; r <= ng; ++r) T[L.col_bus_serp_par][r] = Fp::One() - T[L.col_bus_serp_par][r];
            accepted += RunMutationCase("p2tr_hold_leaf_parity_before_the_even_y_row", seed, pub, T, ld + 4, ng) ? 1 : 0; ++tried;
        }
    }
    for (const auto& c : enc) {
        if (!wanted(c.name)) continue;
        accepted += (RunSecondEncoding(c, seed, pub, honest) && c.expect_forced) ? 1 : 0; ++tried;
    }
    BOOST_TEST_MESSAGE("P2TR_HANDOFFS tried=" << tried << " false_or_forced_accepted=" << accepted);
    BOOST_CHECK_EQUAL(accepted, 0U);
}

// Exceptional cases of the tweak, natively (constraint by constraint, no proof):
//   t >= n            BIP341 fails; the "less than n" row of the addition refuses it.
//   q = 0             (P_even = -t*G, the output key would be the point at infinity): the
//                     "not zero" row of the addition has no inverse to offer.
//   both parities     d = k for even y, d = n - k for odd y, checked against Bitcoin Core.
// "t*G = P" is not a special case here: no point addition is made (the output key is one
// scalar multiplication of q = d + t mod n by the generator, with complete formulas).
BOOST_AUTO_TEST_CASE(p2tr_exceptional_cases)
{
    const auto L = testonly::GetForgeLayout();
    static const uint16_t N_LIMBS[16] = {0x4141, 0xD036, 0x5E8C, 0xBFD2, 0xA03B, 0xAF48, 0xDCE6, 0xBAAE,
                                         0xFFFE, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF};
    for (int l = 0; l < 16; ++l) BOOST_CHECK_EQUAL(L.n_limbs[l], N_LIMBS[l]); // the circuit's n is SEC 2's
    const uint32_t ng = L.stage_t_neg, mn = L.stage_t_modn;

    // Both parities, eight seeds: the trace is clean and d is k or n - k.
    unsigned n_odd = 0, n_even = 0;
    for (uint8_t tag = 0xA0; tag < 0xA8; ++tag) {
        const auto seed = DSeed(tag);
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(0x03, tag), 0, 5000ULL, DPpih(tag), pub));
        Trace T;
        std::string why;
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub, testonly::WitnessFaults{}, T, why), why);
        const auto viol = testonly::ListViolations(pub, T, 4);
        BOOST_CHECK_MESSAGE(viol.empty(), "honest P2TR trace violates constraint " << (viol.empty() ? 0 : viol[0].constraint) << " at row " << (viol.empty() ? 0 : viol[0].row));
        const bool odd = T[L.col_bus_serp_par][ng].m_val == 1;
        (odd ? n_odd : n_even) += 1;
        uint32_t carry = 0;
        bool sum_is_n = true, same = true;
        for (int l = 0; l < 16; ++l) {
            const uint32_t k = static_cast<uint32_t>(T[L.col_bus_k + l][ng].m_val), d = static_cast<uint32_t>(T[L.col_bus_k + l][ng + 1].m_val);
            const uint32_t s = k + d + carry;
            sum_is_n = sum_is_n && (s & 0xFFFF) == N_LIMBS[l];
            carry = s >> 16;
            same = same && k == d;
        }
        sum_is_n = sum_is_n && carry == 0;
        BOOST_CHECK_MESSAGE(odd ? sum_is_n : same, "tag " << unsigned(tag) << ": d is not " << (odd ? "n - k" : "k"));
        std::array<uint8_t, 32> xq{};
        testonly::ReadTraceOutputKey(T, xq);
        BOOST_CHECK(std::equal(xq.begin(), xq.end(), pub.spent_script_pub_key.begin() + 2));
        BOOST_TEST_MESSAGE("P2TR_PARITY tag=" << unsigned(tag) << " y_odd=" << odd << " d=" << (odd ? "n-k" : "k") << " clean=" << viol.empty());
    }
    BOOST_CHECK_MESSAGE(n_odd > 0 && n_even > 0, "both parities must be covered: odd " << n_odd << " even " << n_even);

    UnifiedSeedPublicInputs pub{};
    Trace honest;
    TagWithParity(true, L, pub, honest);

    // t and q against n: n - 1 is allowed, n and above are refused.
    struct Place { const char* name; uint32_t row; uint32_t bank; };
    const Place places[] = {{"tweak_t", mn + 2, 0}, {"output_secret_q", mn + 3, 1}};
    auto value = [&](int kind, uint16_t X[16]) {
        for (int l = 0; l < 16; ++l) X[l] = N_LIMBS[l];
        if (kind == 0) { X[0] -= 1; return "n-1"; }
        if (kind == 1) return "n";
        if (kind == 2) { X[0] += 1; return "n+1"; }
        if (kind == 3) { X[6] += 1; return "n+2^96"; }
        for (int l = 0; l < 16; ++l) X[l] = 0xFFFF;
        return "2^256-1";
    };
    unsigned wrongly_clean = 0, wrongly_refused = 0;
    for (const Place& pl : places) {
        for (int kind = 0; kind < 5; ++kind) {
            uint16_t X[16];
            const char* vn = value(kind, X);
            Trace T = honest;
            uint32_t carry = 0;
            for (int l = 0; l < 16; ++l) {
                T[L.col_bank + 16 * pl.bank + l][pl.row] = Fp(uint64_t(X[l]));
                const uint32_t s = uint32_t(X[l]) + L.comp_n[l] + carry;
                carry = s >> 16;
                T[L.col_bytes + 2 * l][pl.row] = Fp(uint64_t(s & 0xFF));
                T[L.col_bytes + 2 * l + 1][pl.row] = Fp(uint64_t((s >> 8) & 0xFF));
                if (l < 15) T[L.col_e_c + l][pl.row] = Fp(uint64_t(carry));
            }
            if (pl.bank == 1)
                for (int l = 0; l < 16; ++l) T[L.col_bus_k + l][pl.row + 1] = Fp(uint64_t(X[l]));
            unsigned on_row = 0;
            for (const auto& v : testonly::ListViolations(pub, T, 100000)) on_row += (v.row == pl.row);
            const bool must_refuse = kind != 0;
            BOOST_TEST_MESSAGE("P2TR_LESS_THAN_N place=" << pl.name << " row=" << pl.row << " X=" << vn << " violations_on_row=" << on_row
                               << (must_refuse ? (on_row ? " refused" : " NOT REFUSED") : (on_row ? " WRONGLY REFUSED" : " clean")));
            if (must_refuse && on_row == 0) ++wrongly_clean;
            if (!must_refuse && on_row != 0) ++wrongly_refused;
        }
    }
    BOOST_CHECK_EQUAL(wrongly_clean, 0U);
    BOOST_CHECK_EQUAL(wrongly_refused, 0U);

    // q = 0: the four rows of the addition written for an addend X = n - d, so that
    // d + X = n and the result is 0. Every equation of the four rows is made to hold except
    // the two this case is about: "the addend is t" (row mn; t is what the hash gave, not
    // n - d) and "the result is not zero" (row mn + 1), which no value of the inverse cell
    // satisfies.
    {
        uint16_t d[16], X[16];
        int borrow = 0;
        for (int l = 0; l < 16; ++l) {
            d[l] = static_cast<uint16_t>(honest[L.col_bus_k + l][mn].m_val);
            int v = int(N_LIMBS[l]) - int(d[l]) - borrow;
            borrow = v < 0 ? 1 : 0;
            X[l] = static_cast<uint16_t>(v + (borrow ? 65536 : 0));
        }
        BOOST_REQUIRE_EQUAL(borrow, 0);
        Trace T = honest;
        uint32_t c = 0;
        for (int l = 0; l < 16; ++l) {
            for (uint32_t r = mn; r <= mn + 2; ++r) T[L.col_bank + l][r] = Fp(uint64_t(X[l]));       // addend
            for (uint32_t r = mn; r <= mn + 3; ++r) T[L.col_bank + 16 + l][r] = Fp::Zero();          // result 0
            // row mn: bytes of the addend, quotient bit 1, carries of X + d = n (stored + 2)
            T[L.col_bytes + 2 * l][mn] = Fp(uint64_t(X[l] & 0xFF));
            T[L.col_bytes + 2 * l + 1][mn] = Fp(uint64_t(X[l] >> 8));
            const uint32_t s = uint32_t(X[l]) + d[l] + c;
            BOOST_REQUIRE_EQUAL(s & 0xFFFF, uint32_t(N_LIMBS[l]));
            c = s >> 16;
            if (l < 15) T[L.col_bytes + 32 + l][mn] = Fp(uint64_t(c + 2));
            // row mn + 1: bytes of the result (zero)
            T[L.col_bytes + 2 * l][mn + 1] = Fp::Zero();
            T[L.col_bytes + 2 * l + 1][mn + 1] = Fp::Zero();
        }
        BOOST_REQUIRE_EQUAL(c, 0U);
        T[L.col_e_bit][mn] = Fp::One();
        uint32_t c2 = 0, c3 = 0;
        for (int l = 0; l < 16; ++l) {
            const uint32_t s2 = uint32_t(X[l]) + L.comp_n[l] + c2;   // row mn + 2: X < n
            c2 = s2 >> 16;
            T[L.col_bytes + 2 * l][mn + 2] = Fp(uint64_t(s2 & 0xFF));
            T[L.col_bytes + 2 * l + 1][mn + 2] = Fp(uint64_t((s2 >> 8) & 0xFF));
            if (l < 15) T[L.col_e_c + l][mn + 2] = Fp(uint64_t(c2));
            const uint32_t s3 = uint32_t(L.comp_n[l]) + c3;           // row mn + 3: 0 < n
            c3 = s3 >> 16;
            T[L.col_bytes + 2 * l][mn + 3] = Fp(uint64_t(s3 & 0xFF));
            T[L.col_bytes + 2 * l + 1][mn + 3] = Fp(uint64_t((s3 >> 8) & 0xFF));
            if (l < 15) T[L.col_e_c + l][mn + 3] = Fp(uint64_t(c3));
            T[L.col_bus_k + l][mn + 4] = Fp::Zero();
        }
        const uint32_t n_all = testonly::CountConstraints(pub);
        for (uint64_t inv : {uint64_t{0}, uint64_t{1}, uint64_t{0x123456789ABCDEFULL}}) {
            T[L.col_e_q + 0][mn + 1] = Fp(inv);
            unsigned row0 = 0, row0_other = 0, row1 = 0, row2 = 0, row3 = 0;
            for (const auto& v : testonly::ListViolations(pub, T, 100000)) {
                if (v.row == mn) ++row0;
                if (v.row == mn && !(v.constraint >= n_all - 24 && v.constraint < n_all - 16)) ++row0_other;
                if (v.row == mn + 1) ++row1;
                if (v.row == mn + 2) ++row2;
                if (v.row == mn + 3) ++row3;
            }
            BOOST_TEST_MESSAGE("P2TR_Q_ZERO inverse_cell=" << inv << " violations: addend_row=" << row0 << " (other than \"the addend is t\": " << row0_other
                               << ") not_zero_row=" << row1 << " less_than_n_rows=" << row2 << "+" << row3
                               << (row1 ? " refused" : " NOT REFUSED"));
            BOOST_CHECK_MESSAGE(row1 >= 1, "q = 0 is not refused by the not-zero row");
            BOOST_CHECK_EQUAL(row0_other, 0U);
            BOOST_CHECK_EQUAL(row2, 0U);
            BOOST_CHECK_EQUAL(row3, 0U);
            BOOST_CHECK_GE(row0, 1U);
        }
    }
}

// Cross-family, witness level: the witness of one shape under the statement of another, all
// three other shapes against P2TR in both directions. The shapes differ in length, so the
// P2TR witness is cut to 2^16 rows and the others are extended with zero rows to 2^17.
BOOST_AUTO_TEST_CASE(p2tr_cross_family_witness)
{
    const auto L = testonly::GetForgeLayout();
    const auto seed = DSeed(0x77);
    const uint8_t fams[4] = {0x03, 0x02, 0x00, 0x01};
    const char* names[4] = {"p2tr", "p2wpkh", "p2pkh", "p2sh_p2wpkh"};
    UnifiedSeedPublicInputs pub[4];
    Trace tr[4];
    for (int i = 0; i < 4; ++i) {
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(fams[i], 0), 0, 5000ULL, DPpih(0x77), pub[i]));
        std::string why;
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(seed, pub[i], testonly::WitnessFaults{}, tr[i], why), why);
        BOOST_REQUIRE(testonly::ListViolations(pub[i], tr[i], 4).empty());
        BOOST_REQUIRE_EQUAL(tr[i][0].size(), size_t{i == 0 ? L.n_p2tr : L.N});
    }
    unsigned accepted = 0, tried = 0;
    for (int i = 1; i < 4; ++i) {
        Trace cut = tr[0];
        for (auto& col : cut) col.resize(L.N);
        const std::string n1 = std::string("family_p2tr_witness_cut_under_") + names[i] + "_statement";
        const Outcome o1 = ProveAndVerify(n1.c_str(), seed, pub[i], cut);
        BOOST_CHECK_MESSAGE(!o1.viol.empty(), n1 << ": violates NO constraint");
        BOOST_CHECK_MESSAGE(!o1.accepted, n1 << ": ACCEPTED");
        accepted += o1.accepted ? 1 : 0; ++tried;
        Trace ext = tr[i];
        for (auto& col : ext) col.resize(L.n_p2tr, Fp::Zero());
        const std::string n2 = std::string("family_") + names[i] + "_witness_extended_under_p2tr_statement";
        const Outcome o2 = ProveAndVerify(n2.c_str(), seed, pub[0], ext);
        BOOST_CHECK_MESSAGE(!o2.viol.empty(), n2 << ": violates NO constraint");
        BOOST_CHECK_MESSAGE(!o2.accepted, n2 << ": ACCEPTED");
        accepted += o2.accepted ? 1 : 0; ++tried;
    }
    BOOST_TEST_MESSAGE("P2TR_FAMILY_BINDING tried=" << tried << " accepted=" << accepted);
    BOOST_CHECK_EQUAL(accepted, 0U);
}

// Forged witnesses through the dishonest prover -> production verifier for the
// cases not yet proved end-to-end in p2tr_handoffs:
//   1. Foreign seed against a victim's Taproot address (seed B trace under victim seed A statement).
//   2. t not reduced (t = n on M_R2, with valid sum bytes and carries).
//   3. q = 0 (X = n - d, q = 0 on M_R0..M_R3, inverse cell = 1).
//   4. Second encoding of x(Q): (a) limb-carry shifted x(Q) at STAGE_T_PIN; (b) x(Q) + p at E_CANON_X.
BOOST_AUTO_TEST_CASE(p2tr_astra_forged_cases)
{
    const auto L = testonly::GetForgeLayout();
    static const uint16_t N_LIMBS[16] = {0x4141, 0xD036, 0x5E8C, 0xBFD2, 0xA03B, 0xAF48, 0xDCE6, 0xBAAE,
                                         0xFFFE, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF};
    static const uint16_t P_LIMBS[16] = {0xFC2F, 0xFFFF, 0xFFFE, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF,
                                         0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF};
    const uint32_t mn = L.stage_t_modn, la = L.stage_t_ladder, pin = L.stage_t_pin, ro = 256 * 72;

    UnifiedSeedPublicInputs pub{};
    Trace honest;
    const uint8_t vtag = TagWithParity(true, L, pub, honest);
    const auto victim_seed = DSeed(vtag);
    BOOST_REQUIRE(testonly::ListViolations(pub, honest, 4).empty());

    unsigned tried = 0, accepted = 0;

    // 1. Foreign seed against victim's Taproot address.
    {
        const auto attacker_seed = DSeed(static_cast<uint8_t>(vtag + 1));
        UnifiedSeedPublicInputs attacker_pub{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(attacker_seed, DHeaderFamily(0x03, vtag), 0, 5000ULL, DPpih(vtag), attacker_pub));
        BOOST_REQUIRE(attacker_pub.spent_script_pub_key != pub.spent_script_pub_key);
        Trace attacker_T;
        std::string why;
        BOOST_REQUIRE_MESSAGE(testonly::BuildTrace(attacker_seed, attacker_pub, testonly::WitnessFaults{}, attacker_T, why), why);
        const Outcome o = ProveAndVerify("p2tr_foreign_seed_against_victim_address", attacker_seed, pub, attacker_T);
        BOOST_CHECK_MESSAGE(!o.viol.empty(), "foreign seed violates NO native constraint");
        BOOST_CHECK_MESSAGE(!o.accepted, "FOREIGN SEED ACCEPTED AGAINST VICTIM TAPROOT ADDRESS");
        accepted += o.accepted ? 1 : 0; ++tried;
    }

    // 2. t not reduced (t = n on M_R2, row mn + 2, with matching bank/bytes/carries).
    {
        Trace T = honest;
        uint32_t carry = 0;
        for (int l = 0; l < 16; ++l) {
            T[L.col_bank + l][mn + 2] = Fp(uint64_t(N_LIMBS[l]));
            const uint32_t s = uint32_t(N_LIMBS[l]) + L.comp_n[l] + carry;
            carry = s >> 16;
            T[L.col_bytes + 2 * l][mn + 2] = Fp(uint64_t(s & 0xFF));
            T[L.col_bytes + 2 * l + 1][mn + 2] = Fp(uint64_t((s >> 8) & 0xFF));
            if (l < 15) T[L.col_e_c + l][mn + 2] = Fp(uint64_t(carry));
        }
        const Outcome o = ProveAndVerify("p2tr_t_not_reduced_ge_n", victim_seed, pub, T);
        BOOST_CHECK_MESSAGE(!o.viol.empty(), "t = n violates NO native constraint");
        BOOST_CHECK_MESSAGE(!o.accepted, "t = n ACCEPTED BY PRODUCTION VERIFIER");
        accepted += o.accepted ? 1 : 0; ++tried;
    }

    // 3. q = 0 (X = n - d, q = 0 on M_R0..M_R3, inverse cell = 1).
    {
        uint16_t d[16], X[16];
        int borrow = 0;
        for (int l = 0; l < 16; ++l) {
            d[l] = static_cast<uint16_t>(honest[L.col_bus_k + l][mn].m_val);
            int v = int(N_LIMBS[l]) - int(d[l]) - borrow;
            borrow = v < 0 ? 1 : 0;
            X[l] = static_cast<uint16_t>(v + (borrow ? 65536 : 0));
        }
        BOOST_REQUIRE_EQUAL(borrow, 0);
        Trace T = honest;
        uint32_t c = 0, c2 = 0, c3 = 0;
        for (int l = 0; l < 16; ++l) {
            for (uint32_t r = mn; r <= mn + 2; ++r) T[L.col_bank + l][r] = Fp(uint64_t(X[l]));
            for (uint32_t r = mn; r <= mn + 3; ++r) T[L.col_bank + 16 + l][r] = Fp::Zero();
            T[L.col_bytes + 2 * l][mn] = Fp(uint64_t(X[l] & 0xFF));
            T[L.col_bytes + 2 * l + 1][mn] = Fp(uint64_t(X[l] >> 8));
            const uint32_t s = uint32_t(X[l]) + d[l] + c;
            c = s >> 16;
            if (l < 15) T[L.col_bytes + 32 + l][mn] = Fp(uint64_t(c + 2));
            T[L.col_bytes + 2 * l][mn + 1] = Fp::Zero();
            T[L.col_bytes + 2 * l + 1][mn + 1] = Fp::Zero();
            const uint32_t s2 = uint32_t(X[l]) + L.comp_n[l] + c2;
            c2 = s2 >> 16;
            T[L.col_bytes + 2 * l][mn + 2] = Fp(uint64_t(s2 & 0xFF));
            T[L.col_bytes + 2 * l + 1][mn + 2] = Fp(uint64_t((s2 >> 8) & 0xFF));
            if (l < 15) T[L.col_e_c + l][mn + 2] = Fp(uint64_t(c2));
            const uint32_t s3 = uint32_t(L.comp_n[l]) + c3;
            c3 = s3 >> 16;
            T[L.col_bytes + 2 * l][mn + 3] = Fp(uint64_t(s3 & 0xFF));
            T[L.col_bytes + 2 * l + 1][mn + 3] = Fp(uint64_t((s3 >> 8) & 0xFF));
            if (l < 15) T[L.col_e_c + l][mn + 3] = Fp(uint64_t(c3));
            T[L.col_bus_k + l][mn + 4] = Fp::Zero();
        }
        T[L.col_e_bit][mn] = Fp::One();
        T[L.col_e_q + 0][mn + 1] = Fp::One();
        const Outcome o = ProveAndVerify("p2tr_q_zero", victim_seed, pub, T);
        BOOST_CHECK_MESSAGE(!o.viol.empty(), "q = 0 violates NO native constraint");
        BOOST_CHECK_MESSAGE(!o.accepted, "q = 0 ACCEPTED BY PRODUCTION VERIFIER");
        accepted += o.accepted ? 1 : 0; ++tried;
    }

    // 4a. Second encoding of x(Q): carry-shifted limbs (limb0 + 2^16, limb1 - 1) at STAGE_T_PIN.
    {
        Trace T = honest;
        const Fp two16(65536ULL);
        T[L.col_bus_serp_x + 0][pin] = T[L.col_bus_serp_x + 0][pin] + two16;
        T[L.col_bus_serp_x + 1][pin] = T[L.col_bus_serp_x + 1][pin] - Fp::One();
        const Outcome o = ProveAndVerify("p2tr_second_encoding_xQ_carry_shift", victim_seed, pub, T);
        BOOST_CHECK_MESSAGE(!o.viol.empty(), "carry-shifted x(Q) violates NO native constraint");
        BOOST_CHECK_MESSAGE(!o.accepted, "CARRY-SHIFTED x(Q) ACCEPTED BY PRODUCTION VERIFIER");
        accepted += o.accepted ? 1 : 0; ++tried;
    }

    // 4b. Second encoding of x(Q): x(Q) + p written on E_CANON_X / E_CANON_Y of ladder 3.
    {
        Trace T = honest;
        const uint32_t cx_row = la + ro + 12;
        uint32_t carry = 0;
        for (int l = 0; l < 16; ++l) {
            const uint32_t v = static_cast<uint32_t>(honest[L.col_bank + 7 * 16 + l][cx_row].m_val) + P_LIMBS[l] + carry;
            carry = v >> 16;
            const Fp nl(uint64_t(v & 0xFFFF));
            T[L.col_bank + 7 * 16 + l][cx_row] = nl;
            T[L.col_bank + 7 * 16 + l][cx_row + 1] = nl;
            T[L.col_bus_serp_x + l][pin] = nl;
        }
        const Outcome o = ProveAndVerify("p2tr_second_encoding_xQ_plus_p", victim_seed, pub, T);
        BOOST_CHECK_MESSAGE(!o.viol.empty(), "x(Q) + p violates NO native constraint");
        BOOST_CHECK_MESSAGE(!o.accepted, "x(Q) + p ACCEPTED BY PRODUCTION VERIFIER");
        accepted += o.accepted ? 1 : 0; ++tried;
    }

    BOOST_TEST_MESSAGE("P2TR_ASTRA_FORGED tried=" << tried << " accepted=" << accepted);
    BOOST_CHECK_EQUAL(accepted, 0U);
}

// Measure the P2TR shape at 31 queries without changing the committed
// default (30 queries). Checks proof size, prove/verify times, and hiding tail counts.
BOOST_AUTO_TEST_CASE(p2tr_astra_31_queries)
{
    const auto seed = DSeed(0x88);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(0x03, 0), 0, 5000ULL, DPpih(0x88), pub));

    testonly::ProveVariant v{};
    v.q = 31;
    v.entropy.fill(0x31);
    std::vector<Fp> tail0;
    const auto res = testonly::ProveVariantCapture(seed, pub, v, tail0);
    BOOST_REQUIRE_MESSAGE(res.ok, res.error);
    const auto t0 = std::chrono::steady_clock::now();
    std::string why;
    const bool ok = testonly::VerifyVariant(res.proof, pub, v, why);
    const double ver_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    BOOST_REQUIRE_MESSAGE(ok, why);

    testonly::ProofChallenges ch{};
    BOOST_REQUIRE(testonly::ReplayVariantChallenges(pub, res.proof, v, ch));
    BOOST_CHECK_EQUAL(ch.logN, 17U);
    BOOST_CHECK_EQUAL(ch.q, 31U);
    BOOST_CHECK_EQUAL(ch.R, 72U);
    BOOST_CHECK_EQUAL(ch.chunk_blind, 64U);
    BOOST_CHECK_LE(2U * ch.q + 6U, ch.R);
    BOOST_CHECK_LE(ch.q + 3U, ch.chunk_blind);
    BOOST_TEST_MESSAGE("P2TR_ASTRA_Q31 logN=" << ch.logN << " q=" << ch.q << " R=" << ch.R
                       << " col_eq=" << (2 * ch.q + 6) << " blind_eq=" << (ch.q + 3)
                       << " proof_bytes=" << res.proof.size()
                       << " prove_s=" << res.prove_seconds << " verify_s=" << ver_s);
}

// 3 honest production P2TR runs at default q = 30.
BOOST_AUTO_TEST_CASE(p2tr_astra_benchmark_3x)
{
    const auto seed = DSeed(0x89);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(0x03, 0), 0, 5000ULL, DPpih(0x89), pub));
    for (int run = 1; run <= 3; ++run) {
        std::array<uint8_t, 32> ent{};
        ent[0] = static_cast<uint8_t>(0xA0 + run);
        const auto res = ProveUnifiedSeedStark(seed, pub, ent);
        BOOST_REQUIRE_MESSAGE(res.ok, res.error);
        const auto t0 = std::chrono::steady_clock::now();
        std::string why;
        const bool ok = VerifyUnifiedSeedStark(res.proof, pub, why);
        const double ver_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        BOOST_REQUIRE_MESSAGE(ok, why);
        BOOST_TEST_MESSAGE("P2TR_ASTRA_BENCH run=" << run << " proof_bytes=" << res.proof.size()
                           << " prove_s=" << res.prove_seconds << " verify_s=" << ver_s);
    }
}

namespace {

//! Build a genuine all-zero-polynomial proof that passes
//! every cheap check in VerifyCore (header, grinding, all 30 query openings, all 8
//! Merkle multiproofs, DEEP, all 5 FRI layers, remainder, trailing bytes) and reaches
//! the control-evaluation + OOD composition check.
std::vector<uint8_t> BuildAllZeroProof(const UnifiedSeedPublicInputs& pub, uint32_t logN,
                                       const std::vector<uint8_t>& preamble)
{
    using namespace QSAVE::seedproof::ustark;
    constexpr uint32_t W = 450, K = 26, E_deg = 3, logB = 7, q = 30, grind = 16, L = 5, R = 72;
    const size_t N = size_t{1} << logN;
    const size_t B = size_t{1} << logB;
    const size_t M = N * B;
    const size_t rem_len = N >> (2 * L);
    const size_t nchunk = USTARK_NCHUNK; // 4

    auto put_u64 = [](std::vector<uint8_t>& out, uint64_t v) {
        for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    auto sha256 = [](const uint8_t* d, size_t n) {
        Digest out{};
        CSHA256().Write(d, n).Finalize(out.data());
        return out;
    };
    auto hash2 = [&](const Digest& a, const Digest& b) {
        uint8_t buf[64];
        std::memcpy(buf, a.data(), 32);
        std::memcpy(buf + 32, b.data(), 32);
        return sha256(buf, 64);
    };
    // Constant-leaf Merkle tree: every node at level h has the exact same hash!
    auto const_tree_levels = [&](const Digest& leaf_hash, size_t n_leaves) {
        std::vector<Digest> lvl;
        lvl.push_back(leaf_hash);
        for (size_t s = n_leaves; s > 1; s >>= 1) lvl.push_back(hash2(lvl.back(), lvl.back()));
        return lvl; // lvl[0] = leaf, lvl.back() = root
    };
    auto const_multiproof = [&](const std::vector<Digest>& lvl, size_t n_leaves, const std::vector<size_t>& idx) {
        std::vector<Digest> out;
        std::vector<size_t> cur;
        cur.reserve(idx.size());
        for (size_t i : idx) cur.push_back(i + n_leaves);
        size_t h = 0;
        while (cur[0] != 1) {
            std::vector<size_t> next;
            for (size_t k = 0; k < cur.size(); ++k) {
                size_t nd = cur[k];
                if (k + 1 < cur.size() && cur[k + 1] == (nd ^ 1)) { next.push_back(nd >> 1); ++k; continue; }
                out.push_back(lvl[h]);
                next.push_back(nd >> 1);
            }
            cur.swap(next);
            ++h;
        }
        return out;
    };

    // Transcript mirror of unified_stark_engine.cpp
    Digest tr_st{};
    uint64_t tr_ctr = 0;
    auto absorb = [&](const uint8_t* d, size_t n) {
        CSHA256 h;
        h.Write(tr_st.data(), 32);
        if (n) h.Write(d, n);
        h.Finalize(tr_st.data());
        tr_ctr = 0;
    };
    auto squeeze = [&]() {
        uint8_t b[40];
        std::memcpy(b, tr_st.data(), 32);
        for (int i = 0; i < 8; ++i) b[32 + i] = static_cast<uint8_t>((tr_ctr >> (8 * i)) & 0xFF);
        ++tr_ctr;
        return sha256(b, 40);
    };
    auto draw_u64 = [&]() {
        Digest d = squeeze();
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(d[i]) << (8 * i);
        return v;
    };
    auto draw_fe = [&]() { squeeze(); squeeze(); squeeze(); };

    // AbsorbHeader (mirrors unified_stark_engine.cpp:362-371 verbatim)
    {
        absorb(USTARK_MAGIC, 4);
        uint8_t b[96];
        uint32_t f[12] = {W, logN, logB, q, grind, L, K, R,
                          E_deg, static_cast<uint32_t>(nchunk), USTARK_CHUNK_BLIND, static_cast<uint32_t>(preamble.size())};
        for (int i = 0; i < 12; ++i) {
            uint64_t v = f[i];
            for (int k = 0; k < 8; ++k) b[8 * i + k] = static_cast<uint8_t>((v >> (8 * k)) & 0xFF);
        }
        absorb(b, 96);
        if (!preamble.empty()) absorb(preamble.data(), preamble.size());
    }

    // Zero leaf hashes & constant Merkle trees
    const std::vector<uint8_t> zT(W * 8, 0), zA(E_deg * K * 8, 0), zC(E_deg * (nchunk + 1) * 8, 0), zF(4 * E_deg * 8, 0);
    const auto lvlT = const_tree_levels(sha256(zT.data(), zT.size()), M);
    const auto lvlA = const_tree_levels(sha256(zA.data(), zA.size()), M);
    const auto lvlC = const_tree_levels(sha256(zC.data(), zC.size()), M);
    std::vector<std::vector<Digest>> lvlF(L);
    for (uint32_t l = 0; l < L; ++l) lvlF[l] = const_tree_levels(sha256(zF.data(), zF.size()), M >> (2 * l + 2));

    std::vector<uint8_t> pf;
    pf.insert(pf.end(), USTARK_MAGIC, USTARK_MAGIC + 4);
    // Trace, aux, comp roots
    absorb(lvlT.back().data(), 32); pf.insert(pf.end(), lvlT.back().begin(), lvlT.back().end());
    draw_fe(); // beta
    absorb(lvlA.back().data(), 32); pf.insert(pf.end(), lvlA.back().begin(), lvlA.back().end());
    draw_fe(); // alpha
    absorb(lvlC.back().data(), 32); pf.insert(pf.end(), lvlC.back().begin(), lvlC.back().end());
    draw_fe(); // z
    // OOD evals: (2*W + 2*K + (nchunk + 1)) Fe elements, all zero
    const size_t ood_bytes = (2 * W + 2 * K + (nchunk + 1)) * E_deg * 8;
    std::vector<uint8_t> ood(ood_bytes, 0);
    absorb(ood.data(), ood.size()); pf.insert(pf.end(), ood.begin(), ood.end());
    draw_fe(); // gamma
    // FRI roots
    for (uint32_t l = 0; l < L; ++l) {
        absorb(lvlF[l].back().data(), 32);
        pf.insert(pf.end(), lvlF[l].back().begin(), lvlF[l].back().end());
        draw_fe(); // fbeta[l]
    }
    // FRI remainder (all zero)
    std::vector<uint8_t> rem(rem_len * E_deg * 8, 0);
    absorb(rem.data(), rem.size()); pf.insert(pf.end(), rem.begin(), rem.end());

    // Find valid 16-bit grinding nonce (~2 ms)
    uint64_t nonce = 0;
    for (;; ++nonce) {
        uint8_t b[45];
        std::memcpy(b, tr_st.data(), 32);
        std::memcpy(b + 32, "grind", 5);
        for (int i = 0; i < 8; ++i) b[37 + i] = static_cast<uint8_t>((nonce >> (8 * i)) & 0xFF);
        Digest d = sha256(b, 45);
        if (d[0] == 0 && d[1] == 0) break;
    }
    put_u64(pf, nonce);
    absorb(pf.data() + pf.size() - 8, 8);

    // DrawPositions (mirrors unified_stark_engine.cpp:382-395)
    std::vector<size_t> pos;
    while (pos.size() < q) {
        const size_t p = static_cast<size_t>(draw_u64() & (M - 1));
        if (std::find(pos.begin(), pos.end(), p) == pos.end()) pos.push_back(p);
    }
    std::sort(pos.begin(), pos.end());

    // Trace, aux, comp openings + constant multiproofs
    for (size_t i = 0; i < q; ++i) pf.insert(pf.end(), zT.begin(), zT.end());
    for (const auto& d : const_multiproof(lvlT, M, pos)) pf.insert(pf.end(), d.begin(), d.end());
    for (size_t i = 0; i < q; ++i) pf.insert(pf.end(), zA.begin(), zA.end());
    for (const auto& d : const_multiproof(lvlA, M, pos)) pf.insert(pf.end(), d.begin(), d.end());
    for (size_t i = 0; i < q; ++i) pf.insert(pf.end(), zC.begin(), zC.end());
    for (const auto& d : const_multiproof(lvlC, M, pos)) pf.insert(pf.end(), d.begin(), d.end());

    // FRI layer openings + constant multiproofs
    for (uint32_t l = 0; l < L; ++l) {
        const size_t G = M >> (2 * l + 2);
        std::vector<size_t> gs;
        for (size_t p : pos) gs.push_back(p % G);
        std::sort(gs.begin(), gs.end());
        gs.erase(std::unique(gs.begin(), gs.end()), gs.end());
        for (size_t i = 0; i < gs.size(); ++i) pf.insert(pf.end(), zF.begin(), zF.end());
        for (const auto& d : const_multiproof(lvlF[l], G, gs)) pf.insert(pf.end(), d.begin(), d.end());
    }
    (void)pub;
    return pf;
}

} // namespace

// An all-zero-polynomial proof with valid grinding, Merkle paths
// and FRI must be refused quickly (< 150 ms) with minimal RAM via EvalUnifiedControlsAtZ,
// instead of 1.2–2.4 s and 137–278 MiB.
BOOST_AUTO_TEST_CASE(fa12_all_zero_proof_refused_fast)
{
    const auto seed = DSeed(0xF1);
    for (uint8_t fam : {uint8_t{0x02}, uint8_t{0x03}}) {
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(fam, 0), 0, 5000ULL, DPpih(0xF1), pub));
        const uint32_t logN = (fam == 0x03) ? 17u : 16u;

        // Build exact public preamble matching BuildPublicPreamble in unified_seed_stark.cpp.
        // We get it cleanly via ReplayProofChallenges? No, construct it directly from pub + ctx!
        // Even cleaner: use a tiny helper that builds the exact preamble bytes from DecodeAndValidatePublicInputs.
        // Wait: we already have qd4recon in scope — let's build the exact preamble here!
        const char* tag = (fam == 0x03) ? "QSAVE/v1/unified-seed-stark-p2tr/v1" : "QSAVE/v1/unified-seed-stark-p2wpkh/v1";
        std::vector<uint8_t> pre(reinterpret_cast<const uint8_t*>(tag), reinterpret_cast<const uint8_t*>(tag) + std::strlen(tag));
        pre.push_back(0); // without_cx_check = 0
        pre.insert(pre.end(), pub.qd4_header_core.begin(), pub.qd4_header_core.end());
        for (int i = 0; i < 4; ++i) pre.push_back(static_cast<uint8_t>((pub.leaf_index >> (8 * i)) & 0xFF));
        pre.insert(pre.end(), pub.cx.begin(), pub.cx.end());
        pre.insert(pre.end(), pub.spent_script_pub_key.begin(), pub.spent_script_pub_key.end());
        for (int i = 0; i < 8; ++i) pre.push_back(static_cast<uint8_t>((pub.spent_amount >> (8 * i)) & 0xFF));
        pre.push_back(static_cast<uint8_t>(pub.source_family));
        pre.insert(pre.end(), pub.ppih.begin(), pub.ppih.end());
        QSAVE::seedproof::qd4recon::HdLocator loc{};
        BOOST_REQUIRE(QSAVE::seedproof::qd4recon::ParseHdLocator(pub.qd4_header_core, loc));
        std::vector<uint32_t> bpath;
        BOOST_REQUIRE(QSAVE::seedproof::qd4recon::LocatorToBip32Path(loc, pub.qd4_header_core[5], bpath));
        QSAVE::seedproof::qd4recon::AssetDescriptor desc{};
        desc.chain = "bitcoin"; desc.network_id = pub.qd4_header_core[5]; desc.source_family = loc.source_family;
        desc.account = loc.account; desc.change = loc.change; desc.address_index = loc.item_index;
        desc.script_pub_key = pub.spent_script_pub_key; desc.scope = 0;
        const auto ah = QSAVE::seedproof::qd4recon::ComputeAssetHash(desc);
        const auto lc = QSAVE::seedproof::qd4recon::ComputeLeafContext(pub.qd4_header_core, pub.leaf_index, ah);
        pre.insert(pre.end(), lc.begin(), lc.end());
        for (uint32_t idx : bpath)
            for (int i = 0; i < 4; ++i) pre.push_back(static_cast<uint8_t>((idx >> (8 * i)) & 0xFF));

        const std::vector<uint8_t> zproof = BuildAllZeroProof(pub, logN, pre);
        const auto t0 = std::chrono::steady_clock::now();
        std::string why;
        const bool ok = VerifyUnifiedSeedStark(zproof, pub, why);
        const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        BOOST_CHECK(!ok);
        BOOST_CHECK_EQUAL(why, "OOD composition check");
        BOOST_TEST_MESSAGE("FA12_ALL_ZERO family=" << unsigned(fam) << " logN=" << logN
                           << " bytes=" << zproof.size() << " reason=\"" << why << "\" ms=" << ms);
    }
}

// Equivalence: compare EvalUnifiedControlsAtZ(z) against BuildUnifiedControls + INTT
// + Horner at 3 distinct random Fp3 points for ALL FOUR shapes (P2PKH, P2SH-P2WPKH, P2WPKH, P2TR).
// Proves no cell is double-written or cleared when unset.
BOOST_AUTO_TEST_CASE(fa12_barycentric_matches_intt_all_4_shapes)
{
    const auto seed = DSeed(0xF2);
    const std::array<Fp3, 3> zs = {
        Fp3(Fp(0x1122334455667788ULL), Fp(0x99AABBCCDDEEFF01ULL), Fp(0x23456789ABCDEF12ULL)),
        Fp3(Fp(0xDEADBEEFCAFEBABEULL), Fp(0x0123456789ABCDEFULL), Fp(0xFEDCBA9876543210ULL)),
        Fp3(Fp(0x0000000100000007ULL), Fp(0x7777777777777777ULL), Fp(0x3141592653589793ULL)),
    };
    for (uint8_t fam : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}}) {
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(fam, 5), 0, 5000ULL, DPpih(0xF2), pub));
        size_t nctrl = 0, total_mm = 0;
        for (const auto& z : zs) {
            size_t mm = 0;
            BOOST_CHECK(testonly::VerifyControlsEquivalence(pub, z, nctrl, mm));
            total_mm += mm;
        }
        BOOST_CHECK_EQUAL(total_mm, 0U);
        BOOST_TEST_MESSAGE("FA12_BARYCENTRIC_EQUIV family=" << unsigned(fam)
                           << " num_ctrl=" << nctrl << " points=3 mismatches=" << total_mm);
    }
}

// Taproot (P2TR, N = 2^17) hiding-hypotheses check on a real proof (re-derivation for
// the larger 2^17 shape, RemLen = 128, R = 72, q = 30, d = 64, unbiased PrfStream).
BOOST_AUTO_TEST_CASE(p2tr_hiding_hypotheses_on_real_proof)
{
    const auto seed = DSeed(0x92);
    UnifiedSeedPublicInputs pub{};
    BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(0x03, 0), 0, 5000ULL, DPpih(0x92), pub));
    const auto res = ProveUnifiedSeedStark(seed, pub, FreshEntropy());
    BOOST_REQUIRE_MESSAGE(res.ok, res.error);
    const auto t0 = std::chrono::steady_clock::now();
    std::string why;
    BOOST_REQUIRE_MESSAGE(VerifyUnifiedSeedStark(res.proof, pub, why), why);
    const double ver_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();

    testonly::ProofChallenges ch{};
    BOOST_REQUIRE(testonly::ReplayProofChallenges(pub, res.proof, ch));
    const size_t N = size_t{1} << ch.logN, M = N << ch.logB, q = ch.q, R = ch.R, d = ch.chunk_blind;
    BOOST_REQUIRE_EQUAL(ch.logN, 17U);
    BOOST_REQUIRE_EQUAL(q, 30U);
    BOOST_REQUIRE_EQUAL(R, 72U);
    BOOST_REQUIRE_EQUAL(d, 64U);
    const Fp shift(Fp::GENERATOR), wM = Fp::RootOfUnity(M), g = Fp::RootOfUnity(N);
    const Fp n_inv = Fp(static_cast<uint64_t>(N)).Inv();
    const Fp3 z = ch.z, gz = z.MulBase(g);

    // (1) Event E
    BOOST_REQUIRE_EQUAL(ch.positions.size(), q);
    for (size_t i = 1; i < q; ++i) BOOST_CHECK(ch.positions[i - 1] < ch.positions[i]);
    BOOST_CHECK(!(z.c1.IsZero() && z.c2.IsZero()));
    BOOST_CHECK(!(z.Pow(N) == Fp3::One()));
    BOOST_CHECK(!(gz == z) && !(gz == z.Frobenius()) && !(gz == z.Frobenius().Frobenius()));
    BOOST_CHECK(!ch.gamma.IsZero());

    std::vector<Fp> xs;
    for (size_t pos : ch.positions) xs.push_back(shift * wM.Pow(pos));
    std::set<uint64_t> seen;
    std::vector<Fp> pts;
    for (const Fp& x : xs)
        for (const Fp& y : {x, x * g})
            if (seen.insert(y.m_val).second) pts.push_back(y);
    for (const Fp& y : pts) BOOST_CHECK(!(y.Pow(N) == Fp::One()));

    // (2) Masking matrix rank over N = 2^17
    std::vector<Fp> wr(R);
    for (size_t j = 0; j < R; ++j) wr[j] = g.Pow(N - R + j);
    std::vector<std::vector<Fp>> mask;
    for (const Fp& y : pts) {
        const Fp c = (y.Pow(N) - Fp::One()) * n_inv;
        std::vector<Fp> row(R);
        for (size_t j = 0; j < R; ++j) row[j] = c * wr[j] * (y - wr[j]).Inv();
        mask.push_back(row);
    }
    for (const Fp3& y : {z, gz}) {
        const Fp3 c = (y.Pow(N) - Fp3::One()).MulBase(n_inv);
        std::vector<Fp> r0(R), r1(R), r2(R);
        for (size_t j = 0; j < R; ++j) {
            const Fp3 v = c.MulBase(wr[j]) * (y - Fp3(wr[j])).Inv();
            r0[j] = v.c0; r1[j] = v.c1; r2[j] = v.c2;
        }
        mask.push_back(r0); mask.push_back(r1); mask.push_back(r2);
    }
    const size_t n_eq = mask.size();
    BOOST_CHECK_LE(n_eq, 2 * q + 6);
    BOOST_CHECK_LE(n_eq, R);
    const size_t mask_rank = RankFp(mask);
    BOOST_CHECK_EQUAL(mask_rank, n_eq);

    // (3) Chunk blinding matrix rank
    std::vector<std::vector<Fp>> blind;
    for (const Fp& x : xs) {
        std::vector<Fp> row(d);
        Fp pw = Fp::One();
        for (size_t k = 0; k < d; ++k, pw = pw * x) row[k] = pw;
        blind.push_back(row);
    }
    {
        std::vector<Fp> r0(d), r1(d), r2(d);
        Fp3 pw = Fp3::One();
        for (size_t k = 0; k < d; ++k, pw = pw * z) { r0[k] = pw.c0; r1[k] = pw.c1; r2[k] = pw.c2; }
        blind.push_back(r0); blind.push_back(r1); blind.push_back(r2);
    }
    const size_t blind_rank = RankFp(blind);
    BOOST_CHECK_EQUAL(blind_rank, q + 3);

    BOOST_TEST_MESSAGE("P2TR_HIDING_HYPOTHESES logN=" << ch.logN << " q=" << q << " R=" << R << " d=" << d
                       << " distinct_base_points=" << pts.size() << " column_equations=" << n_eq
                       << " mask_rank=" << mask_rank << " blind_equations=" << blind.size()
                       << " blind_rank=" << blind_rank << " proof_bytes=" << res.proof_bytes
                       << " prove_s=" << res.prove_seconds << " verify_ms=" << ver_ms);
}

// ---------------------------------------------------------------------------------------
// Checks of the direct control evaluation.
// The verifier does not build the control columns and transform them; it adds up, for
// each column, the Lagrange basis values of the rows the shared visitor names. The column
// builder ASSIGNS cells and the evaluator ACCUMULATES, so a cell visited twice, a
// clear of a cell that was not set, or a visit above the last active row would change a
// control value at z and with it the composition check. Two cases, written apart from the
// helper testonly::VerifyControlsEquivalence:
//  int10_control_visits_once: every call of the visitor is checked, for every shape.
//  int10_controls_at_z_by_two_other_methods: the evaluator's values against (a) a Lagrange
//    sum over all N rows of the builder's columns, each basis value by its own inversion
//    and another form of the formula, and (b) the coefficients by inverse transform and
//    Horner's rule; at random points and at the points an attacker would pick.
// ---------------------------------------------------------------------------------------
namespace {

uint64_t Int10Next(uint64_t& s)
{
    s += 0x9E3779B97F4A7C15ULL;
    uint64_t x = s;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

//! l_r(z) = (z^N - 1) / (N * (z * g^-r - 1)) for every row r of the trace domain.
std::vector<Fp3> Int10Basis(const Fp3& z, uint32_t N)
{
    const Fp g_inv = Fp::RootOfUnity(N).Inv();
    const Fp3 zh = z.Pow(N) - Fp3::One();
    const Fp n(static_cast<uint64_t>(N));
    std::vector<Fp3> l(N);
    Fp gi = Fp::One();
    for (uint32_t r = 0; r < N; ++r, gi = gi * g_inv) {
        const Fp3 den = (z.MulBase(gi) - Fp3::One()).MulBase(n);
        l[r] = zh * den.Inv();
    }
    return l;
}

std::string Int10Hex(const Fp3& z)
{
    char b[80];
    std::snprintf(b, sizeof(b), "(%016llx,%016llx,%016llx)", static_cast<unsigned long long>(z.c0.m_val),
                  static_cast<unsigned long long>(z.c1.m_val), static_cast<unsigned long long>(z.c2.m_val));
    return b;
}

} // namespace

BOOST_AUTO_TEST_CASE(int10_control_visits_once)
{
    const auto seed = DSeed(0xA7);
    for (uint8_t fam : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}}) {
        for (uint32_t item : {0u, 7u, 0x7FFFFFFEu}) {
            UnifiedSeedPublicInputs pub{};
            if (!BuildUnifiedPublicInputs(seed, DHeaderFamily(fam, item), 0, 5000ULL, DPpih(0xA7), pub)) {
                BOOST_TEST_MESSAGE("INT10_VISITS family=" << unsigned(fam) << " item=" << item << " public inputs not built, skipped");
                BOOST_CHECK(item != 0u && item != 7u);
                continue;
            }
            for (bool without_cx : {false, true}) {
                testonly::ControlVisitAudit A;
                BOOST_REQUIRE(testonly::AuditControlVisits(pub, without_cx, A));
                BOOST_CHECK_MESSAGE(A.n_double == 0, "cell written twice: " << A.first);
                BOOST_CHECK_MESSAGE(A.n_clear_bad == 0, "bad clear: " << A.first);
                BOOST_CHECK_MESSAGE(A.n_out_of_rows == 0, "visit above the last active row: " << A.first);
                BOOST_CHECK_MESSAGE(A.n_out_of_cols == 0, "visit outside the columns: " << A.first);
                BOOST_CHECK_EQUAL(A.n_range_repeat, 0U);
                BOOST_CHECK_EQUAL(A.n_range_other, 0U);
                BOOST_CHECK_EQUAL(A.n_range, 5U);
                BOOST_CHECK_EQUAL(A.n_range_to_active_end, 1U);
                BOOST_CHECK_EQUAL(A.n_range_to_hold_end, 4U);
                BOOST_CHECK_EQUAL(A.nonzero_after_end, 0U);
                BOOST_CHECK_EQUAL(A.cells_differ, 0U);
                BOOST_CHECK(A.active_end >= 2 && A.active_end < A.N);
                BOOST_TEST_MESSAGE("INT10_VISITS family=" << unsigned(fam) << " item=" << item << " without_cx=" << without_cx
                                   << " N=" << A.N << " active_end=" << A.active_end << " num_ctrl=" << A.num_ctrl
                                   << " set1=" << A.n_set1 << " setV=" << A.n_setv << " setFp=" << A.n_setfp
                                   << " clear1=" << A.n_clear << " ranges=" << A.n_range << " (to active_end " << A.n_range_to_active_end
                                   << ", to active_end-1 " << A.n_range_to_hold_end << ", other " << A.n_range_other << ")"
                                   << " zero_valued_sets=" << A.n_zero_value << " double=" << A.n_double << " bad_clear=" << A.n_clear_bad
                                   << " above_active_end=" << A.n_out_of_rows << " outside_columns=" << A.n_out_of_cols
                                   << " builder_nonzero_after_end=" << A.nonzero_after_end << " cells_differ=" << A.cells_differ
                                   << " columns_never_visited=" << A.columns_never_visited
                                   << (A.first.empty() ? "" : " FIRST: ") << A.first);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(int10_controls_at_z_by_two_other_methods)
{
    const auto seed = DSeed(0xA8);
    uint64_t rng = 0x5106A7E5EED0010AULL;
    for (uint8_t fam : {uint8_t{0x00}, uint8_t{0x01}, uint8_t{0x02}, uint8_t{0x03}}) {
        UnifiedSeedPublicInputs pub{};
        BOOST_REQUIRE(BuildUnifiedPublicInputs(seed, DHeaderFamily(fam, 11), 0, 5000ULL, DPpih(0xA8), pub));
        std::vector<std::vector<Fp>> C;
        uint32_t active_end = 0;
        BOOST_REQUIRE(testonly::ControlColumns(pub, false, C, active_end));
        const uint32_t num_ctrl = static_cast<uint32_t>(C.size());
        BOOST_REQUIRE(num_ctrl > 0);
        const uint32_t N = static_cast<uint32_t>(C[0].size());
        BOOST_REQUIRE(N == (fam == 0x03 ? (1u << 17) : (1u << 16)));
        const Fp g = Fp::RootOfUnity(N);

        // The non-zero cells of each column, from all N rows.
        std::vector<std::vector<std::pair<uint32_t, Fp>>> cells(num_ctrl);
        uint64_t n_cells = 0, n_not_one = 0;
        uint32_t last_row = 0;
        for (uint32_t j = 0; j < num_ctrl; ++j) {
            BOOST_REQUIRE_EQUAL(C[j].size(), N);
            for (uint32_t r = 0; r < N; ++r) {
                if (C[j][r].IsZero()) continue;
                cells[j].emplace_back(r, C[j][r]);
                ++n_cells;
                if (!(C[j][r] == Fp::One())) ++n_not_one;
                last_row = std::max(last_row, r);
            }
        }
        BOOST_CHECK_EQUAL(last_row, active_end);
        // Method (b): coefficients of every column, in place.
        for (uint32_t j = 0; j < num_ctrl; ++j) QSAVE::stark::INTT(C[j], g);

        struct Pt { Fp3 z; const char* what; };
        std::vector<Pt> valid, refused;
        for (int i = 0; i < 8; ++i) {
            const Fp a(Int10Next(rng)), b(Int10Next(rng)), c(Int10Next(rng));
            valid.push_back({Fp3(a, b, c), "random"});
        }
        const uint64_t M = uint64_t{N} << 7;
        valid.push_back({Fp3(Fp::Zero()), "zero"});
        valid.push_back({Fp3(Fp(2)), "base field: 2"});
        valid.push_back({Fp3(Fp(Fp::GENERATOR)), "base field: the coset shift"});
        valid.push_back({Fp3(Fp(Fp::GENERATOR) * Fp::RootOfUnity(M).Pow(12345)), "base field: a point of the evaluation domain"});
        valid.push_back({Fp3(Fp::RootOfUnity(2 * uint64_t{N})), "base field: z^N = -1"});
        valid.push_back({Fp3(g.Pow(3), Fp::One(), Fp::Zero()), "c0 on the trace domain, c1 = 1"});
        valid.push_back({Fp3(g.Pow(active_end), Fp::Zero(), Fp::One()), "c0 = g^active_end, c2 = 1"});
        valid.push_back({Fp3(Fp::Zero(), Fp::One(), Fp::Zero()), "the extension generator"});
        valid.push_back({Fp3(Fp::One(), Fp(Fp::MODULUS - 1), Fp(Fp::MODULUS - 1)), "one and two largest coordinates"});
        for (uint32_t k : {0u, 1u, 255u, 256u, active_end - 1, active_end, active_end + 1, N / 2, N - 73, N - 1})
            refused.push_back({Fp3(g.Pow(k)), "trace domain"});

        uint64_t mm_lagrange = 0, mm_intt = 0, basis_bad = 0, nonzero_values = 0;
        for (const Pt& p : valid) {
            BOOST_REQUIRE(!(p.z.Pow(N) == Fp3::One()));
            std::vector<Fp3> got;
            const int rc = testonly::ControlsAtZ(pub, false, p.z, got);
            BOOST_CHECK_MESSAGE(rc == 1, "evaluator refused a point off the trace domain: " << p.what << " " << Int10Hex(p.z));
            if (rc != 1) continue;
            BOOST_REQUIRE_EQUAL(got.size(), num_ctrl);
            // Method (a): the basis, checked on three polynomials whose values at z are known
            // (1, X and X^(N-1)), then the sum over the builder's cells.
            const std::vector<Fp3> l = Int10Basis(p.z, N);
            Fp3 s1 = Fp3::Zero(), sx = Fp3::Zero(), sinv = Fp3::Zero();
            Fp gr = Fp::One(), gri = Fp::One();
            const Fp g_inv = g.Inv();
            for (uint32_t r = 0; r < N; ++r, gr = gr * g, gri = gri * g_inv) {
                s1 = s1 + l[r];
                sx = sx + l[r].MulBase(gr);
                sinv = sinv + l[r].MulBase(gri);
            }
            if (!(s1 == Fp3::One()) || !(sx == p.z) || !(sinv == p.z.Pow(N - 1))) ++basis_bad;
            uint64_t mm_a = 0, mm_b = 0;
            for (uint32_t j = 0; j < num_ctrl; ++j) {
                Fp3 a = Fp3::Zero();
                for (const auto& [r, v] : cells[j]) a = a + l[r].MulBase(v);
                Fp3 b = Fp3::Zero();
                for (uint32_t k = N; k-- > 0;) b = b * p.z + Fp3(C[j][k]);
                if (!(a == got[j])) ++mm_a;
                if (!(b == got[j])) ++mm_b;
                if (!got[j].IsZero()) ++nonzero_values;
            }
            mm_lagrange += mm_a; mm_intt += mm_b;
            BOOST_TEST_MESSAGE("INT10_POINT family=" << unsigned(fam) << " z=" << Int10Hex(p.z) << " [" << p.what << "] columns=" << num_ctrl
                               << " differ_from_lagrange_sum=" << mm_a << " differ_from_coefficients=" << mm_b);
        }
        uint64_t refused_ok = 0;
        for (const Pt& p : refused) {
            BOOST_REQUIRE(p.z.Pow(N) == Fp3::One());
            std::vector<Fp3> got;
            const int rc = testonly::ControlsAtZ(pub, false, p.z, got);
            BOOST_CHECK_MESSAGE(rc == 0, "evaluator did not refuse a point of the trace domain " << Int10Hex(p.z));
            if (rc == 0) ++refused_ok;
        }
        BOOST_CHECK_EQUAL(basis_bad, 0U);
        BOOST_CHECK_EQUAL(mm_lagrange, 0U);
        BOOST_CHECK_EQUAL(mm_intt, 0U);
        BOOST_CHECK_EQUAL(refused_ok, refused.size());
        // The comparison is not of zeros with zeros.
        BOOST_CHECK(nonzero_values > uint64_t{valid.size()} * num_ctrl / 2);
        BOOST_TEST_MESSAGE("INT10_EQUIV family=" << unsigned(fam) << " N=" << N << " active_end=" << active_end << " num_ctrl=" << num_ctrl
                           << " nonzero_cells=" << n_cells << " cells_not_one=" << n_not_one << " last_nonzero_row=" << last_row
                           << " points=" << valid.size() << " values_compared=" << valid.size() * num_ctrl << " nonzero_values=" << nonzero_values
                           << " basis_checks_failed=" << basis_bad << " differ_from_lagrange_sum=" << mm_lagrange
                           << " differ_from_coefficients=" << mm_intt << " domain_points_refused=" << refused_ok << "/" << refused.size());
    }
}

BOOST_AUTO_TEST_SUITE_END()
