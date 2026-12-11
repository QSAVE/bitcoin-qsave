// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the CHAIN VERIFIER tests (native trace check, no STARK round-trip).
//
// Walks the contiguous seed->leaf chain for the fixture path
//   master --(hardened m/0')--> m/0' --(non-hardened m/0'/1)--> m/0'/1
// composing the two steps:
//   step-1  hardened both-ends C_k journal (ckd_air): C_k_parent =
//           ComputeCk(master e8f32e72..), C_k_child = ComputeCk(m/0' edb2e14f..)
//           = cb58b41a.., PUBLIC index 0x80000000.
//   step-2  seg-1(k*G)+seg-2(CKD) link (a4c2_verifier): parent-side C_k =
//           seg-1.C_k = cb58b41a.., child-side C_k = ComputeCk(m/0'/1 3c6cb8d0..),
//           PUBLIC index 1.
//
// Locks the FOUR checks native-verified — [1] per-step own, [2] the one boundary
// C_k equality cb58b41a.., [3] index sequence {0x80000000, 1} + per-step kind, [4]
// both endpoints (seed-side == ComputeCk(master); leaf-side settled -> leaf-binding handoff)
// — plus the negatives genuinely REJECTING: broken boundary, wrong index sequence,
// wrong dispatch/kind, unbound seed endpoint, and a failing sub-segment.

#include <test/util/qsave_a4d_chain_verifier.h>
#include <test/util/qsave_a4c2_verifier.h>
#include <test/util/qsave_ckd_air.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/statement.h>

#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::a4d;
using QSAVE::seedproof::eccomplete::ComputeCk;

BOOST_FIXTURE_TEST_SUITE(qsave_a4d_chain_verifier_tests, BasicTestingSetup)

namespace {

std::array<unsigned char, 32> Hex32(const std::string& h)
{
    BOOST_REQUIRE_EQUAL(h.size(), 64U);
    std::array<unsigned char, 32> k{};
    for (size_t i = 0; i < 32; ++i)
        k[i] = static_cast<unsigned char>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    return k;
}

std::vector<unsigned char> ParseSeed(const std::string& h) { return ParseHex(h); }
std::vector<unsigned char> Bind() { return std::vector<unsigned char>(32, 0x5A); }
std::string Hex(const std::array<unsigned char, 32>& v) { return HexStr(v); }

// ---- Fixture path master -> m/0' -> m/0'/1 (BIP32 TV1, seed 000102..0f) -----
constexpr const char* kSeedV1     = "000102030405060708090a0b0c0d0e0f";
constexpr const char* kMasterIL   = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"; // master I_L
constexpr const char* kM0hKey     = "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"; // m/0' key
constexpr const char* kM0hCpar    = "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"; // m/0' chain code
constexpr const char* kChildPriv  = "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"; // m/0'/1 key
constexpr const char* kBoundaryCk = "cb58b41a2541b6d4033973a7982d7d391ea577406e0bc7a8211c1fe9419dcf6e"; // ComputeCk(m/0')
constexpr const char* kCseedTV1   = "bf9f6543bf0eb41d2aaf681b9b6d47238706f82101e2cd19afd26f59d02981f2"; // ComputeCseed(TV1 16B)
constexpr uint32_t kHardIndex     = 0x80000000u; // 0'
constexpr uint32_t kSoftIndex     = 1u;          // 1

// Build the two fixture steps.
ChainStep FixtureStep1() { return BuildHardenedStep(ParseSeed(kSeedV1), Bind(), kHardIndex); }
ChainStep FixtureStep2() { return BuildNonHardenedStep(Hex32(kM0hKey), Hex32(kM0hCpar), kSoftIndex); }

} // namespace

// ---------------------------------------------------------------------------
// Happy path: the chain LOCKS the fixture master -> m/0' -> m/0'/1. All four
// checks native-verified, chain_ok == true.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4d_chain_locks_fixture_path)
{
    const ChainStep s1 = FixtureStep1();
    const ChainStep s2 = FixtureStep2();

    // Each step own-verified against its OWN circuit.
    BOOST_REQUIRE(s1.own_ok);
    BOOST_REQUIRE(s2.own_ok);
    BOOST_CHECK(s1.kind == StepKind::Hardened);
    BOOST_CHECK(s2.kind == StepKind::NonHardened);

    // Endpoints / boundary journal values lock to the fixture.
    BOOST_CHECK_EQUAL(Hex(s1.ck_parent), HexStr(ComputeCk(Hex32(kMasterIL)))); // seed-side anchor
    BOOST_CHECK_EQUAL(Hex(s1.ck_child), std::string(kBoundaryCk));             // boundary (step-1 child)
    BOOST_CHECK_EQUAL(Hex(s2.ck_parent), std::string(kBoundaryCk));            // boundary (a4c2 parent)
    BOOST_CHECK(s1.ck_child == s2.ck_parent);                                  // BYTE-equal boundary
    BOOST_CHECK_EQUAL(Hex(s1.child_priv), std::string(kM0hKey));
    BOOST_CHECK_EQUAL(Hex(s2.child_priv), std::string(kChildPriv));
    BOOST_CHECK_EQUAL(Hex(s2.ck_child), HexStr(ComputeCk(Hex32(kChildPriv)))); // leaf handoff

    // SEED COMMITMENT (ADDITIVE; SEED-BEARING master/step[0] ONLY): step-1 carries
    // C_seed = ComputeCseed(seed) over its LIVE b1 wallet-seed block — the SAME hardened
    // ckd_air proof that gives ck_parent — while the NON-master step-2 carries NO c_seed
    // (absent: all-zero, seed_len 0). This is the seed the QD4 fold binds to the
    // authority (clause1.C_seed == chain.step[0].c_seed).
    BOOST_CHECK_EQUAL(Hex(s1.c_seed), std::string(kCseedTV1));
    BOOST_CHECK_EQUAL(s1.seed_len, 16U);
    const std::array<unsigned char, 32> zero_cseed{};
    BOOST_CHECK(s2.c_seed == zero_cseed);
    BOOST_CHECK_EQUAL(s2.seed_len, 0U);

    const std::vector<ChainStep> steps{s1, s2};
    const std::vector<uint32_t> path{kHardIndex, kSoftIndex};
    const SeedEndpoint seed = DefaultSeedEndpoint();

    // The SWAPPABLE seed anchor defaults to ComputeCk(fixture master).
    BOOST_CHECK_EQUAL(Hex(seed.expected_seed_ck), HexStr(ComputeCk(Hex32(kMasterIL))));
    BOOST_CHECK(ExpectedSeedCk() == ComputeCk(Hex32(kMasterIL)));

    const ChainResult r = VerifyChain(steps, path, seed);
    BOOST_CHECK(r.steps_own_ok);   // [1]
    BOOST_CHECK(r.boundaries_ok);  // [2]
    BOOST_CHECK(r.index_ok);       // [3]
    BOOST_CHECK(r.seed_bound);     // [4] seed-side
    BOOST_CHECK(r.leaf_settled);   // [4] leaf-side settled
    BOOST_CHECK(r.endpoints_ok);   // [4]
    BOOST_CHECK(r.chain_ok);       // AND of all four

    // The leaf-binding handoff value is the settled leaf C_k.
    BOOST_CHECK_EQUAL(Hex(r.leaf_ck), HexStr(ComputeCk(Hex32(kChildPriv))));

    BOOST_TEST_MESSAGE("chain (m/0'/1): chain_ok=" << r.chain_ok
                       << " own=" << r.steps_own_ok << " boundary=" << r.boundaries_ok
                       << " index=" << r.index_ok << " endpoints=" << r.endpoints_ok
                       << " boundary_ck=" << Hex(s1.ck_child)
                       << " leaf_ck=" << Hex(r.leaf_ck));
}

// ---------------------------------------------------------------------------
// Negatives — each REJECTING (the required result).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4d_chain_negatives)
{
    const ChainStep s1 = FixtureStep1();
    const ChainStep s2 = FixtureStep2();
    const std::vector<uint32_t> path{kHardIndex, kSoftIndex};
    const SeedEndpoint seed = DefaultSeedEndpoint();

    // control: the honest chain holds.
    BOOST_REQUIRE(VerifyChain({s1, s2}, path, seed).chain_ok);

    // (A) BROKEN BOUNDARY: step-1 C_k_child != a4c2 parent C_k (arbitrary-key splice).
    {
        ChainStep s1_bad = s1;
        s1_bad.ck_child[0] ^= 0x01;             // no longer cb58b41a..
        const ChainResult r = VerifyChain({s1_bad, s2}, path, seed);
        BOOST_CHECK(!r.boundaries_ok);
        BOOST_CHECK(!r.chain_ok);               // REJECT
    }

    // (B) WRONG INDEX SEQUENCE (reordered / wrong path): the registered path does
    //     not match the steps' index sequence.
    {
        const std::vector<uint32_t> reordered{kSoftIndex, kHardIndex};
        const ChainResult r = VerifyChain({s1, s2}, reordered, seed);
        BOOST_CHECK(!r.index_ok);
        BOOST_CHECK(!r.chain_ok);               // REJECT
    }

    // (C) WRONG DISPATCH/KIND: a hardened index routed to the non-hardened pair (or
    //     vice-versa) -> the KIND check ([3]) REJECTS.
    {
        // (C1) BuildNonHardenedStep at a HARDENED index: seg-2 is out of the
        //      non-hardened circuit (own_ok false) AND the kind mismatches its
        //      index -> both [1] and [3] REJECT.
        const ChainStep s2_hard = BuildNonHardenedStep(Hex32(kM0hKey), Hex32(kM0hCpar), kHardIndex);
        BOOST_CHECK(!s2_hard.own_ok);
        const std::vector<uint32_t> path_hh{kHardIndex, kHardIndex};
        const ChainResult r = VerifyChain({s1, s2_hard}, path_hh, seed);
        BOOST_CHECK(!r.steps_own_ok);
        BOOST_CHECK(!r.index_ok);               // non-hardened KIND vs hardened index
        BOOST_CHECK(!r.chain_ok);               // REJECT

        // (C2) ISOLATED kind/index routing mismatch: a valid non-hardened step
        //      carried under a HARDENED index slot -> KIND != index top-bit REJECTS
        //      even though its own verification passed.
        ChainStep s2_route = s2;                // kind == NonHardened, own_ok == true
        s2_route.index = kHardIndex;            // but presented at a hardened index
        // keep step-1's child->parent boundary intact by leaving s2_route.ck_parent.
        const std::vector<uint32_t> path_route{kHardIndex, kHardIndex};
        const ChainResult r2 = VerifyChain({s1, s2_route}, path_route, seed);
        BOOST_CHECK(r2.steps_own_ok);           // own verification still passed...
        BOOST_CHECK(!r2.index_ok);              // ...but the routing KIND check REJECTS
        BOOST_CHECK(!r2.chain_ok);              // REJECT

        // (C3) reverse: a hardened step presented at a NON-HARDENED index slot.
        ChainStep s1_route = s1;                // kind == Hardened, own_ok == true
        s1_route.index = kSoftIndex;
        const std::vector<uint32_t> path_rev{kSoftIndex, kSoftIndex};
        const ChainResult r3 = VerifyChain({s1_route, s2}, path_rev, seed);
        BOOST_CHECK(!r3.index_ok);
        BOOST_CHECK(!r3.chain_ok);              // REJECT
    }

    // (D) UNBOUND SEED ENDPOINT: step-1 C_k_parent != expected_seed_ck. Present the
    //     chain against a WRONG seed anchor (here ComputeCk of the m/0' key, not
    //     the master) -> the seed-side check REJECTS. (A wrong master fails here.)
    {
        SeedEndpoint wrong;
        wrong.expected_seed_ck = ComputeCk(Hex32(kM0hKey)); // != ComputeCk(master)
        BOOST_CHECK(wrong.expected_seed_ck != seed.expected_seed_ck);
        const ChainResult r = VerifyChain({s1, s2}, path, wrong);
        BOOST_CHECK(!r.seed_bound);
        BOOST_CHECK(!r.endpoints_ok);
        BOOST_CHECK(!r.chain_ok);               // REJECT
    }
    // (D') isolated byte-level seed mismatch: flip one C_k_parent byte, all else intact.
    {
        ChainStep s1_bad = s1;
        s1_bad.ck_parent[0] ^= 0x01;
        const ChainResult r = VerifyChain({s1_bad, s2}, path, seed);
        BOOST_CHECK(!r.seed_bound);
        BOOST_CHECK(!r.chain_ok);               // REJECT
    }

    // (E) FAILING SUB-SEGMENT: a step whose own circuit did NOT verify
    //     (own_ok == false) -> [1] REJECTS the whole chain.
    {
        ChainStep s2_fail = s2;
        s2_fail.own_ok = false;                 // e.g. a sub-segment that failed to verify
        const ChainResult r = VerifyChain({s1, s2_fail}, path, seed);
        BOOST_CHECK(!r.steps_own_ok);
        BOOST_CHECK(!r.chain_ok);               // REJECT
    }

    // (F) EMPTY chain is not a chain -> REJECT.
    {
        const ChainResult r = VerifyChain({}, {}, seed);
        BOOST_CHECK(!r.chain_ok);
    }
}

// ===========================================================================
// The FULL 5-step wallet path m/84'/0'/0'/0/0 (BIP84 native SegWit),
// dispatching THREE step kinds by circuit:
//   step0  m       -> m/84'          Hardened        (seed-anchored)      0x80000054
//   step1  m/84'   -> m/84'/0'       DeeperHardened  (witnessed parent)   0x80000000
//   step2  m/84'/0'-> m/84'/0'/0'    DeeperHardened  (witnessed parent)   0x80000000
//   step3  m/84'/0'/0'   -> .../0    NonHardened     (seg-2)              0
//   step4  m/84'/0'/0'/0 -> .../0/0  NonHardened     (seg-2)              0
// Chained by PUBLIC C_k equalities; endpoint == the wallet leaf 8d98d2f7..
// Every intermediate cross-checked against the values of an INDEPENDENT clean-room
// implementation (published BEFORE this fixture existed).
// ===========================================================================
namespace {

// Derive priv+chain at `path` over the BIP32 TV1 seed (statement.cpp ground truth,
// libsecp-locked). This is the SAME DeriveBip32Path the per-step circuits lock to.
bool DerivePath(const std::vector<QSAVE::seedproof::PathElement>& path,
                std::array<unsigned char, 32>& priv,
                std::array<unsigned char, 32>& chain)
{
    QSAVE::seedproof::Bip32Node node;
    if (!DeriveBip32Path(ParseSeed(kSeedV1), path, node)) return false;
    std::copy(node.private_key, node.private_key + 32, priv.begin());
    std::copy(node.chain_code, node.chain_code + 32, chain.begin());
    return true;
}

// BIP84 hardened index for 84' and the full path prefixes.
constexpr uint32_t kIdx84h = 0x80000000u | 84u; // 84'
constexpr uint32_t kIdx0h  = 0x80000000u;       // 0'
constexpr uint32_t kIdx0   = 0u;                // 0

// INDEPENDENT clean-room intermediates (m/84'/0' onward) + the leaf.
constexpr const char* kSA6_84h0h_priv    = "93656761d6b3737faff3c504dc6fde4acfe63bb7702393fa7fde2b07bb11abe2";
constexpr const char* kSA6_84h0h_chain   = "30493e4e7b143d9d9ae2c0a59bc374d040a14b0ee37ec70cba3a7b0ae8e4461b";
constexpr const char* kSA6_84h0h0h_priv  = "a5916ad01dd4e1a436c2b9101017e01346bf7e884d6b08cc3a75625f2b9bf37f";
constexpr const char* kSA6_84h0h0h_chain = "85ec728f6520b589e1c19b3cab96ef35c56294b0951611e692217f6501947d4e";
constexpr const char* kSA6_84h0h0h0_priv = "99e64c50b240928591d88c9405211b48d53bf8b31b06ea015741525463f4b49e";
constexpr const char* kSA6_84h0h0h0_chain= "597354c4ef773a7f4657588e3b7d5400383cd12422f98f72b11348732236f1df";
constexpr const char* kSA6_leaf_priv     = "8d98d2f794f9935b7fb57e18dfe8d9ae34149a58835c299f219ac5fa0bac739a";
// The leaf's C_k = ComputeCk(m/84'/0'/0'/0/0 leaf 8d98d2f7..). BYTE-STABILITY anchor for
// the IN-CIRCUIT leaf C_k (seg-2 both-ends, COL_C2_KI): it reproduces the value of the
// verifier-side recompute UNCHANGED, and it == the qd4 leaf-binding
// leaf.c_k (== ComputeCk(8d98d2f7..)). (NB: this is NOT 290c492a.. — that is the SHORTER
// m/0'/1 fixture's leaf C_k, ComputeCk(3c6cb8d0..); the two fixtures have distinct leaves.)
constexpr const char* kSA6_leaf_ck       = "58ffae3f32806b856c720731e9f828a69d7aeadbba6ede44746e25dc29adf7bc";

// Build all five steps of the full wallet path. Each intermediate node is derived
// once and fed as the WITNESSED parent of the next step.
struct FiveSteps {
    ChainStep s0, s1, s2, s3, s4;
    std::array<unsigned char, 32> n84h_priv{}, n84h_chain{};
    std::array<unsigned char, 32> n0h_priv{}, n0h_chain{};
    std::array<unsigned char, 32> n0h0h_priv{}, n0h0h_chain{};
    std::array<unsigned char, 32> n0h0h0_priv{}, n0h0h0_chain{};
    std::array<unsigned char, 32> leaf_priv{}, leaf_chain{};
};

FiveSteps BuildFiveSteps()
{
    FiveSteps f;
    BOOST_REQUIRE(DerivePath({{84u, true}}, f.n84h_priv, f.n84h_chain));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}}, f.n0h_priv, f.n0h_chain));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}, {0u, true}}, f.n0h0h_priv, f.n0h0h_chain));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}, {0u, true}, {0u, false}}, f.n0h0h0_priv, f.n0h0h0_chain));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}, {0u, true}, {0u, false}, {0u, false}}, f.leaf_priv, f.leaf_chain));

    f.s0 = BuildHardenedStep(ParseSeed(kSeedV1), Bind(), kIdx84h);          // seed-anchored
    f.s1 = BuildDeeperHardenedStep(f.n84h_priv, f.n84h_chain, kIdx0h);      // deeper-hardened
    f.s2 = BuildDeeperHardenedStep(f.n0h_priv, f.n0h_chain, kIdx0h);        // deeper-hardened
    f.s3 = BuildNonHardenedStepBothEnds(f.n0h0h_priv, f.n0h0h_chain, kIdx0);// seg-2 BOTH-ENDS (IN-CIRCUIT child C_k)
    f.s4 = BuildNonHardenedStepBothEnds(f.n0h0h0_priv, f.n0h0h0_chain, kIdx0);// seg-2 BOTH-ENDS (leaf child C_k IN-CIRCUIT -> chain.leaf_ck is in-circuit)
    return f;
}

std::vector<ChainStep> Chain(const FiveSteps& f) { return {f.s0, f.s1, f.s2, f.s3, f.s4}; }
std::vector<uint32_t> Path5() { return {kIdx84h, kIdx0h, kIdx0h, kIdx0, kIdx0}; }

} // namespace

// ---------------------------------------------------------------------------
// Full-path happy path: the 5-step chain NATIVE-verifies, every intermediate
// matches the clean-room values, and the endpoint reaches the wallet leaf 8d98d2f7..
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4d_chain_locks_full_wallet_path_bip84)
{
    const FiveSteps f = BuildFiveSteps();

    // --- CROSS-CHECK: DeriveBip32Path intermediates == the clean-room values ---
    BOOST_CHECK_EQUAL(Hex(f.n0h_priv),    std::string(kSA6_84h0h_priv));
    BOOST_CHECK_EQUAL(Hex(f.n0h_chain),   std::string(kSA6_84h0h_chain));
    BOOST_CHECK_EQUAL(Hex(f.n0h0h_priv),  std::string(kSA6_84h0h0h_priv));
    BOOST_CHECK_EQUAL(Hex(f.n0h0h_chain), std::string(kSA6_84h0h0h_chain));
    BOOST_CHECK_EQUAL(Hex(f.n0h0h0_priv), std::string(kSA6_84h0h0h0_priv));
    BOOST_CHECK_EQUAL(Hex(f.n0h0h0_chain),std::string(kSA6_84h0h0h0_chain));
    BOOST_CHECK_EQUAL(Hex(f.leaf_priv),   std::string(kSA6_leaf_priv));

    // --- Each step own-verified against its OWN circuit + correct KIND ---
    BOOST_REQUIRE(f.s0.own_ok); BOOST_CHECK(f.s0.kind == StepKind::Hardened);
    BOOST_REQUIRE(f.s1.own_ok); BOOST_CHECK(f.s1.kind == StepKind::DeeperHardened);
    BOOST_REQUIRE(f.s2.own_ok); BOOST_CHECK(f.s2.kind == StepKind::DeeperHardened);
    BOOST_REQUIRE(f.s3.own_ok); BOOST_CHECK(f.s3.kind == StepKind::NonHardened);
    BOOST_REQUIRE(f.s4.own_ok); BOOST_CHECK(f.s4.kind == StepKind::NonHardened);

    // --- Each step's child_priv == the derived intermediate (the witnessed key) ---
    BOOST_CHECK_EQUAL(Hex(f.s0.child_priv), Hex(f.n84h_priv));
    BOOST_CHECK_EQUAL(Hex(f.s1.child_priv), std::string(kSA6_84h0h_priv));
    BOOST_CHECK_EQUAL(Hex(f.s2.child_priv), std::string(kSA6_84h0h0h_priv));
    BOOST_CHECK_EQUAL(Hex(f.s3.child_priv), std::string(kSA6_84h0h0h0_priv));
    BOOST_CHECK_EQUAL(Hex(f.s4.child_priv), std::string(kSA6_leaf_priv));

    // --- Boundaries: step[i].ck_child == step[i+1].ck_parent, BYTE-equal ---
    //   b0 (hardened -> deeper-hardened) IN-CIRCUIT/IN-CIRCUIT, b1 (deeper-hardened -> deeper-hardened) IN-CIRCUIT/IN-CIRCUIT,
    //   b2 (deeper-hardened child -> seg-1 parent) IN-CIRCUIT/IN-CIRCUIT,
    //   b3 (seg-2 BOTH-ENDS child -> seg-1 parent) IN-CIRCUIT/IN-CIRCUIT (mid-chain NH).
    BOOST_CHECK(f.s0.ck_child == f.s1.ck_parent);
    BOOST_CHECK(f.s1.ck_child == f.s2.ck_parent);
    BOOST_CHECK(f.s2.ck_child == f.s3.ck_parent);
    BOOST_CHECK(f.s3.ck_child == f.s4.ck_parent);
    // Each in-circuit C_k end equals ComputeCk of the corresponding derived key.
    BOOST_CHECK(f.s1.ck_parent == ComputeCk(f.n84h_priv));
    BOOST_CHECK(f.s2.ck_parent == ComputeCk(f.n0h_priv));
    BOOST_CHECK(f.s3.ck_parent == ComputeCk(f.n0h0h_priv));
    BOOST_CHECK(f.s4.ck_parent == ComputeCk(f.n0h0h0_priv));
    // BYTE-STABILITY: the mid-chain non-hardened boundary value is the IN-CIRCUIT
    // seg-2 child C_k, and it reproduces the native ComputeCk(m/84'/0'/0'/0) value
    // UNCHANGED (== step4.parent_C_k). The in-circuit journal replaces the recompute with
    // no drift.
    BOOST_CHECK(f.s3.ck_child == ComputeCk(f.n0h0h0_priv));

    // --- C_seed: PRESENT on step[0] (seed-anchored master) ONLY; ABSENT elsewhere ---
    const std::array<unsigned char, 32> zero_cseed{};
    BOOST_CHECK_EQUAL(Hex(f.s0.c_seed), std::string(kCseedTV1));
    BOOST_CHECK_EQUAL(f.s0.seed_len, 16U);
    BOOST_CHECK(f.s1.c_seed == zero_cseed); BOOST_CHECK_EQUAL(f.s1.seed_len, 0U);
    BOOST_CHECK(f.s2.c_seed == zero_cseed); BOOST_CHECK_EQUAL(f.s2.seed_len, 0U);
    BOOST_CHECK(f.s3.c_seed == zero_cseed); BOOST_CHECK_EQUAL(f.s3.seed_len, 0U);
    BOOST_CHECK(f.s4.c_seed == zero_cseed); BOOST_CHECK_EQUAL(f.s4.seed_len, 0U);

    // --- Verify the full chain end-to-end (native) ---
    const ChainResult r = VerifyChain(Chain(f), Path5(), DefaultSeedEndpoint());
    BOOST_CHECK(r.steps_own_ok);   // [1]
    BOOST_CHECK(r.boundaries_ok);  // [2] all FOUR boundaries
    BOOST_CHECK(r.index_ok);       // [3] sequence + kind + Hardened<=>step[0]
    BOOST_CHECK(r.seed_bound);     // [4] seed-side == ComputeCk(master)
    BOOST_CHECK(r.leaf_settled);   // [4] leaf-side settled
    BOOST_CHECK(r.endpoints_ok);
    BOOST_CHECK(r.chain_ok);       // AND of all four -> NATIVE GREEN

    // --- ENDPOINT: the leaf-binding handoff is the wallet leaf's C_k, == ComputeCk(8d98d2f7..) ---
    //   chain.leaf_ck is the IN-CIRCUIT seg-2 both-ends child C_k (step4
    //   wired to BuildNonHardenedStepBothEnds), and it reproduces ComputeCk(leaf) 58ffae3f..
    //   BYTE-STABLE — equal to the verifier-side recompute.
    BOOST_CHECK(r.leaf_ck == ComputeCk(Hex32(kSA6_leaf_priv)));
    BOOST_CHECK_EQUAL(Hex(r.leaf_ck), HexStr(ComputeCk(Hex32(kSA6_leaf_priv))));
    BOOST_CHECK_EQUAL(Hex(r.leaf_ck), std::string(kSA6_leaf_ck)); // literal byte-stability lock
    // The endpoint is SPECIFIC to the leaf (not the m/84'/0'/0'/0 penult key).
    BOOST_CHECK(r.leaf_ck != ComputeCk(f.n0h0h0_priv));

    BOOST_TEST_MESSAGE("chain, full path m/84'/0'/0'/0/0: chain_ok=" << r.chain_ok
                       << " leaf=" << Hex(f.s4.child_priv)
                       << " leaf_ck=" << Hex(r.leaf_ck));
}

// ---------------------------------------------------------------------------
// Full-path negatives — each REJECTING.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4d_chain_full_wallet_path_negatives)
{
    const FiveSteps f = BuildFiveSteps();
    const SeedEndpoint seed = DefaultSeedEndpoint();

    // control: the honest 5-step chain holds.
    BOOST_REQUIRE(VerifyChain(Chain(f), Path5(), seed).chain_ok);

    // (A) WRONG-KIND DISPATCH — route a HARDENED step as NON-HARDENED.
    {
        // (A1) A DeeperHardened step whose KIND is flipped to NonHardened but kept at
        //      its hardened index -> [3] top-bit consistency REJECTS.
        ChainStep s1_mis = f.s1;
        s1_mis.kind = StepKind::NonHardened;          // routed to the wrong circuit
        std::vector<ChainStep> steps{f.s0, s1_mis, f.s2, f.s3, f.s4};
        const ChainResult r = VerifyChain(steps, Path5(), seed);
        BOOST_CHECK(!r.index_ok);
        BOOST_CHECK(!r.chain_ok);                     // REJECT

        // (A2) Actually BUILD a hardened-index step through the NON-hardened builder:
        //      seg-2 is out of scope for a hardened index -> own_ok false.
        const ChainStep s1_asnh = BuildNonHardenedStep(f.n84h_priv, f.n84h_chain, kIdx0h);
        BOOST_CHECK(!s1_asnh.own_ok);
        std::vector<ChainStep> steps2{f.s0, s1_asnh, f.s2, f.s3, f.s4};
        // path presents a hardened index at slot 1 but the built step is NonHardened.
        const ChainResult r2 = VerifyChain(steps2, Path5(), seed);
        BOOST_CHECK(!r2.steps_own_ok);
        BOOST_CHECK(!r2.index_ok);
        BOOST_CHECK(!r2.chain_ok);                    // REJECT
    }

    // (A') POSITIONAL WRONG-KIND — a witnessed-parent DeeperHardened step cannot be
    //      the ROOT (step[0]); only the seed-anchored Hardened step may. This is
    //      the structural seed-anchor guard (protects the QD4 gate #1 c_seed bind).
    {
        // Present the DeeperHardened step1 at slot 0 (path index still hardened).
        std::vector<ChainStep> steps{f.s1, f.s2, f.s3, f.s4};
        std::vector<uint32_t> path{kIdx0h, kIdx0h, kIdx0, kIdx0};
        const ChainResult r = VerifyChain(steps, path, seed);
        BOOST_CHECK(!r.index_ok);                     // Hardened<=>step[0] violated
        BOOST_CHECK(!r.chain_ok);                     // REJECT
    }

    // (B) BROKEN BOUNDARY — the MID-CHAIN NON-HARDENED boundary (step3->step4). Flip a
    //     byte of step3's IN-CIRCUIT child C_k (sourced from the seg-2 both-ends
    //     gadget, NOT a recompute) -> step3.ck_child != step4.ck_parent.
    {
        ChainStep s3_bad = f.s3;
        s3_bad.ck_child[0] ^= 0x01;
        std::vector<ChainStep> steps{f.s0, f.s1, f.s2, s3_bad, f.s4};
        const ChainResult r = VerifyChain(steps, Path5(), seed);
        BOOST_CHECK(!r.boundaries_ok);
        BOOST_CHECK(!r.chain_ok);                     // REJECT
    }
    // (B') BROKEN BOUNDARY — a HARDENED boundary (step1->step2). Flip step1's in-circuit
    //      child C_k.
    {
        ChainStep s1_bad = f.s1;
        s1_bad.ck_child[0] ^= 0x01;
        std::vector<ChainStep> steps{f.s0, s1_bad, f.s2, f.s3, f.s4};
        const ChainResult r = VerifyChain(steps, Path5(), seed);
        BOOST_CHECK(!r.boundaries_ok);
        BOOST_CHECK(!r.chain_ok);                     // REJECT
    }

    // (C) WRONG ENDPOINT — the leaf handoff is corrupted so it no longer commits the
    //     settled child (leaf != 8d98d2f7..). Flip a byte of the leaf C_k -> the
    //     leaf-settled check (ck_child == ComputeCk(child)) fails.
    {
        ChainStep s4_bad = f.s4;
        s4_bad.ck_child[0] ^= 0x01;                   // no longer ComputeCk(leaf)
        std::vector<ChainStep> steps{f.s0, f.s1, f.s2, f.s3, s4_bad};
        const ChainResult r = VerifyChain(steps, Path5(), seed);
        BOOST_CHECK(!r.leaf_settled);
        BOOST_CHECK(!r.endpoints_ok);
        BOOST_CHECK(!r.chain_ok);                     // REJECT
    }
}

// ---------------------------------------------------------------------------
// The MID-CHAIN NON-HARDENED step3 child C_k is IN-CIRCUIT (seg-2 both-ends),
// REPLACING the verifier-side ComputeCk(child_priv) recompute at the step3->step4 handoff.
// This case checks:
//   (i)  child_C_k = ComputeCk(k_i) via the gadget IN-CIRCUIT (bound to COL_C2_KI)
//   (ii) child_C_k == step4.parent_C_k handoff (two IN-CIRCUIT values)
//   BYTE-STABILITY: the in-circuit value reproduces ComputeCk(m/84'/0'/0'/0) 99e64c50..
//                   UNCHANGED, and the whole 5-step chain still reaches leaf 8d98d2f7..
//   THREE ISOLATED NEGATIVES: (a) free/unbound child C_k; (b) perturbed handoff value
//                   (load-bearing: ONLY the boundary flips); (c) tampered k_i output.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4d_p1a_mid_chain_nonhardened_child_ck_in_circuit)
{
    namespace ckd = QSAVE::seedproof::ckdair;
    const FiveSteps f = BuildFiveSteps();
    const SeedEndpoint seed = DefaultSeedEndpoint();

    // step3 = m/84'/0'/0' -> m/84'/0'/0'/0, built via the seg-2 BOTH-ENDS variant.
    BOOST_REQUIRE(f.s3.own_ok);
    BOOST_CHECK(f.s3.kind == StepKind::NonHardened);

    // --- CONSTRAINT (i): the seg-2 both-ends self-check forms child_C_k IN-CIRCUIT over
    //     COL_C2_KI via the gadget (c_input_bound live-wire + c_output_bound +
    //     c_matches_ref). The parent end is UNCHANGED from seg-2 (bound to COL_KPAR).
    const ckd::Seg2BothEndsResult be =
        ckd::SelfCheckSeg2BothEnds_TESTONLY(f.n0h0h_priv, f.n0h0h_chain, kIdx0);
    BOOST_REQUIRE(be.built);
    BOOST_CHECK(be.sha_check_passed);
    BOOST_CHECK(be.serp_msg_bound);
    BOOST_CHECK(be.p_rounds_ok && be.p_input_bound && be.p_output_bound && be.p_matches_ref);
    BOOST_CHECK(be.c_rounds_ok);      // in-circuit Poseidon child C_k rounds hold
    BOOST_CHECK(be.c_input_bound);    // (i) row-0 lanes == pack8_BE(COL_C2_KI @ ROW_CHILD) LIVE WIRE
    BOOST_CHECK(be.c_output_bound);   // gadget output == journal ck_child
    BOOST_CHECK(be.c_matches_ref);    // (i) journal ck_child == ComputeCk(k_i)
    BOOST_CHECK(be.child_locked);

    // The step's ck_child is SOURCED FROM that in-circuit journal (BuildNonHardenedStepBothEnds),
    // NOT ComputeCk(child_priv). The recompute is GONE from this handoff path.
    BOOST_CHECK(f.s3.ck_child == be.ck_child);

    // --- BYTE-STABILITY: the in-circuit child C_k == ComputeCk(m/84'/0'/0'/0) 99e64c50.. ---
    BOOST_CHECK_EQUAL(Hex(f.s3.ck_child), HexStr(ComputeCk(Hex32(kSA6_84h0h0h0_priv))));
    BOOST_CHECK(be.ck_child == ComputeCk(Hex32(kSA6_84h0h0h0_priv)));
    BOOST_CHECK_EQUAL(Hex(f.s3.child_priv), std::string(kSA6_84h0h0h0_priv));

    // --- CONSTRAINT (ii): child_C_k == step4.parent_C_k handoff (both IN-CIRCUIT). ---
    BOOST_CHECK(f.s3.ck_child == f.s4.ck_parent);            // byte-equal boundary
    BOOST_CHECK(f.s4.ck_parent == ComputeCk(f.n0h0h0_priv)); // step4 parent = in-circuit seg-1 C_k
    const ChainResult r = VerifyChain(Chain(f), Path5(), seed);
    BOOST_CHECK(r.chain_ok);
    BOOST_CHECK(r.boundaries_ok);
    BOOST_CHECK_EQUAL(Hex(f.s4.child_priv), std::string(kSA6_leaf_priv)); // leaf 8d98d2f7..

    // --- NEGATIVE (a): free/unbound child C_k -> REJECT (ISOLATES constraint (i)). A C_k
    //     over a DECOUPLED scalar, internally consistent (its own input_bound TRUE — the
    //     "free/auxiliary parallel input"), is caught by the LIVE-WIRE binding to COL_C2_KI.
    //     wrong_child = the PARENT key (!= k_i); the honest trace + parent end stay green.
    BOOST_CHECK(ckd::Seg2DecoupledChildRejected_TESTONLY(
        f.n0h0h_priv, f.n0h0h_chain, kIdx0, /*wrong_child=*/f.n0h0h_priv));

    // --- NEGATIVE (b): perturb the IN-CIRCUIT handoff value -> boundary REJECTS, and ONLY
    //     boundaries_ok flips. Targets the EXACT value the handoff consumes (step3.ck_child
    //     is sourced from the in-circuit gadget), so the in-circuit value is LOAD-BEARING
    //     (ISOLATES constraint (ii)).
    {
        ChainStep s3_bad = f.s3;
        s3_bad.ck_child[0] ^= 0x01;                 // the in-circuit child C_k the boundary reads
        const ChainResult rb = VerifyChain({f.s0, f.s1, f.s2, s3_bad, f.s4}, Path5(), seed);
        BOOST_CHECK(!rb.boundaries_ok);             // the ONLY failing check...
        BOOST_CHECK(rb.steps_own_ok);               // ...isolation: own-verification still ok
        BOOST_CHECK(rb.index_ok);                   //   index/kind still ok
        BOOST_CHECK(rb.endpoints_ok);               //   endpoints still ok
        BOOST_CHECK(!rb.chain_ok);                  // REJECT (attributable ONLY to the handoff)
    }

    // --- NEGATIVE (c): tampered k_i output (COL_C2_KI) -> the seg-2 add-with-reduce/mod-n
    //     CheckTrace REJECTS in-circuit (a consistent k_i tamper also changes child_C_k).
    const ckd::Seg2Layout L = ckd::Seg2Layout_TESTONLY();
    BOOST_CHECK(ckd::Seg2CellMutateRejected_TESTONLY(
        f.n0h0h_priv, f.n0h0h_chain, kIdx0, L.row_child, L.col_ki, 1));

    BOOST_TEST_MESSAGE("step3 IN-CIRCUIT child C_k=" << Hex(f.s3.ck_child)
                       << " == ComputeCk(99e64c50..)=" << HexStr(ComputeCk(Hex32(kSA6_84h0h0h0_priv)))
                       << "  handoff==step4.parent:" << (f.s3.ck_child == f.s4.ck_parent));
}

// ---------------------------------------------------------------------------
// The LEAF NON-HARDENED step4 child C_k is IN-CIRCUIT (seg-2 both-ends),
// so chain.leaf_ck (the leaf-binding/qd4 handoff) is an IN-CIRCUIT journal, NOT the verifier-side
// ComputeCk(child_priv) recompute. A uniform continuation of the step3 case above: step4 is
// wired to BuildNonHardenedStepBothEnds, so the WHOLE derivation chain is in-circuit before
// masking. This case carries the step3 case's checks PLUS FOUR AUGMENTATIONS that show
// the leaf_settled recompute in a4d_chain_verifier.cpp is redundant:
//   AUG#1  the recompute checks the SAME value — leaf.child_priv (its ComputeCk arg) is
//          byte-== the in-circuit k_i the both-ends gadget binds to COL_C2_KI @ S2_ROW_CHILD.
//   AUG#2  both leaf_settled halves subsumed in-circuit: (i) ck_child == ComputeCk(leaf key)
//          by the both-ends CHILD binding (c_rounds/c_input_bound live-wire/c_output/c_matches_ref);
//          (ii) NonZero32(leaf.child_priv) by the seg-2 mod-n NONZERO gadget over k_i
//          (S*Ninv-1=0, ckd_air.cpp G8 @ ~1308, selMODN @ S2_ROW_CHILD, inverse witness @ ~2569).
//   AUG#3  leaf decoupled-child negative — a free/unbound child C_k is caught by the LIVE-WIRE
//          binding to COL_C2_KI (the in-circuit binding, NOT the recompute, is load-bearing); ISOLATES.
//   AUG#4  the leaf_settled endpoint check (the recompute) is marked for removal
//          (comment at the out.leaf_settled assignment in a4d_chain_verifier.cpp).
// BYTE-STABILITY: the in-circuit leaf C_k reproduces ComputeCk(8d98d2f7..) 58ffae3f.. UNCHANGED.
// NOTE: the recompute is LEFT IN PLACE here (belt-and-suspenders at native scope).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(a4d_p1a_leaf_nonhardened_child_ck_in_circuit)
{
    namespace ckd = QSAVE::seedproof::ckdair;
    const FiveSteps f = BuildFiveSteps();
    const SeedEndpoint seed = DefaultSeedEndpoint();

    // step4 = m/84'/0'/0'/0 -> m/84'/0'/0'/0/0 (the LEAF), built via the seg-2 BOTH-ENDS variant.
    BOOST_REQUIRE(f.s4.own_ok);
    BOOST_CHECK(f.s4.kind == StepKind::NonHardened);

    // --- CONSTRAINT (i) / AUG#2(i): the seg-2 both-ends self-check forms leaf_C_k IN-CIRCUIT
    //     over COL_C2_KI via the gadget (c_input_bound live-wire + c_output_bound +
    //     c_matches_ref). Parent end UNCHANGED from seg-2 (bound to COL_KPAR). The leaf's
    //     WITNESSED parent is m/84'/0'/0'/0 (99e64c50..); its child is the leaf 8d98d2f7...
    const ckd::Seg2BothEndsResult be =
        ckd::SelfCheckSeg2BothEnds_TESTONLY(f.n0h0h0_priv, f.n0h0h0_chain, kIdx0);
    BOOST_REQUIRE(be.built);
    BOOST_CHECK(be.sha_check_passed);   // includes the mod-n NONZERO gadget over k_i (AUG#2(ii))
    BOOST_CHECK(be.serp_msg_bound);
    BOOST_CHECK(be.p_rounds_ok && be.p_input_bound && be.p_output_bound && be.p_matches_ref);
    BOOST_CHECK(be.c_rounds_ok);        // in-circuit Poseidon leaf C_k rounds hold
    BOOST_CHECK(be.c_input_bound);      // (i) row-0 lanes == pack8_BE(COL_C2_KI @ S2_ROW_CHILD) LIVE WIRE
    BOOST_CHECK(be.c_output_bound);     // gadget output == journal ck_child
    BOOST_CHECK(be.c_matches_ref);      // (i) journal ck_child == ComputeCk(k_i)
    BOOST_CHECK(be.child_locked);

    // The step's ck_child is SOURCED FROM that in-circuit journal (BuildNonHardenedStepBothEnds),
    // NOT ComputeCk(child_priv). The recompute is GONE from this endpoint/handoff path.
    BOOST_CHECK(f.s4.ck_child == be.ck_child);

    // --- BYTE-STABILITY: the in-circuit leaf C_k == ComputeCk(8d98d2f7..) 58ffae3f.., UNCHANGED
    //     from the verifier-side recompute (== the value BuildNonHardenedStep produces). ---
    BOOST_CHECK_EQUAL(Hex(f.s4.ck_child), HexStr(ComputeCk(Hex32(kSA6_leaf_priv))));
    BOOST_CHECK_EQUAL(Hex(f.s4.ck_child), std::string(kSA6_leaf_ck)); // literal lock (NOT 290c492a..)
    BOOST_CHECK(be.ck_child == ComputeCk(Hex32(kSA6_leaf_priv)));
    BOOST_CHECK_EQUAL(Hex(f.s4.child_priv), std::string(kSA6_leaf_priv));

    // --- AUG#1: the recompute checks the SAME value. leaf.child_priv (the arg ComputeCk(leaf.child_priv)
    //     consumes in a4d_chain_verifier.cpp) is BYTE-== the in-circuit k_i the both-ends
    //     gadget binds to COL_C2_KI (be.child_priv == wit.ki). So the recompute is genuinely REDUNDANT
    //     with the in-circuit subsumption — it recomputes ComputeCk over the identical scalar. ---
    BOOST_CHECK(f.s4.child_priv == be.child_priv);                 // == the bound in-circuit k_i
    BOOST_CHECK_EQUAL(Hex(be.child_priv), std::string(kSA6_leaf_priv));
    BOOST_CHECK(ComputeCk(f.s4.child_priv) == be.ck_child);        // the recompute == in-circuit value

    // --- AUG#2(ii): NonZero32(leaf.child_priv) is subsumed by the seg-2 mod-n NONZERO gadget
    //     over k_i (the modular-inverse witness at S2_ROW_CHILD: S = sum_k COL_C2_KI[k],
    //     S * Ninv[0] - 1 = 0, so k_i invertible <=> k_i != 0). It rides inside be.sha_check_passed
    //     (checked above) AND the honest leaf key is non-zero. A consistent k_i-> 0 tamper is
    //     caught by NEGATIVE (c) below; the native NonZero32 in the recompute is redundant with it. ---
    {
        const std::array<unsigned char, 32> zero32{};
        BOOST_CHECK(f.s4.child_priv != zero32);                   // NonZero32 holds natively (redundant)
        const ckd::ModNResult mn = ckd::ModNCheck_TESTONLY(f.s4.child_priv);
        BOOST_CHECK(mn.nonzero);                                  // the in-circuit nonzero rule over k_i
        BOOST_CHECK(mn.lt_n);
    }

    // --- CONSTRAINT (ii): the leaf child C_k IS the chain endpoint (no post-leaf boundary). The
    //     leaf-tie (qd4_verifier.cpp:134 chain.leaf_ck == leaf.c_k) is UNCHANGED — a C_k
    //     comparison — now with BOTH sides IN-CIRCUIT: chain.leaf_ck (seg-2 both-ends, here) ==
    //     the leaf-binding leaf.c_k (== ComputeCk(8d98d2f7..) == 58ffae3f..). ---
    const ChainResult r = VerifyChain(Chain(f), Path5(), seed);
    BOOST_CHECK(r.chain_ok);
    BOOST_CHECK(r.leaf_settled);                                  // the recompute STILL holds (left in place)
    BOOST_CHECK(r.leaf_ck == f.s4.ck_child);                      // the endpoint IS the in-circuit leaf C_k
    BOOST_CHECK(r.leaf_ck == ComputeCk(Hex32(kSA6_leaf_priv)));   // == leaf.c_k (both in-circuit == 58ffae3f..)

    // --- AUG#3 / NEGATIVE (a): free/unbound leaf child C_k -> REJECT (ISOLATES constraint (i)).
    //     A C_k over a DECOUPLED scalar, internally self-consistent (its own input_bound TRUE — the
    //     "free/auxiliary parallel input"), is caught by the LIVE-WIRE binding to COL_C2_KI. This
    //     proves the IN-CIRCUIT binding — NOT the recompute — is what is load-bearing for the
    //     leaf. wrong_child = the PARENT key (99e64c50.. != leaf k_i); honest trace + parent end green.
    BOOST_CHECK(ckd::Seg2DecoupledChildRejected_TESTONLY(
        f.n0h0h0_priv, f.n0h0h0_chain, kIdx0, /*wrong_child=*/f.n0h0h0_priv));
    // ISOLATION: with the leaf built honestly the whole chain stays green (the negative above only
    // perturbs the gadget input, not the fixture), so the rejection is attributable to the binding.
    BOOST_CHECK(VerifyChain(Chain(f), Path5(), seed).chain_ok);

    // --- NEGATIVE (b): perturb the IN-CIRCUIT leaf C_k value the endpoint consumes -> leaf handoff
    //     REJECTS, and it is LOAD-BEARING (the endpoint reads f.s4.ck_child, the in-circuit gadget
    //     output). Here the endpoint check flips (leaf_ck no longer == ComputeCk(leaf)). ---
    {
        ChainStep s4_bad = f.s4;
        s4_bad.ck_child[0] ^= 0x01;                              // the in-circuit leaf C_k the endpoint reads
        const ChainResult rb = VerifyChain({f.s0, f.s1, f.s2, f.s3, s4_bad}, Path5(), seed);
        BOOST_CHECK(!rb.leaf_settled);                          // endpoint no longer well-formed...
        BOOST_CHECK(!rb.endpoints_ok);
        BOOST_CHECK(rb.steps_own_ok);                           // ...isolation: own-verify still ok
        BOOST_CHECK(rb.boundaries_ok);                          //   boundaries still ok
        BOOST_CHECK(rb.index_ok);                               //   index/kind still ok
        BOOST_CHECK(!rb.chain_ok);                              // REJECT (attributable to the leaf handoff)
    }

    // --- NEGATIVE (c): tampered leaf k_i output (COL_C2_KI) -> the seg-2 add-with-reduce/mod-n
    //     CheckTrace REJECTS in-circuit (a consistent k_i tamper also changes the leaf C_k AND
    //     drives the mod-n NONZERO/borrow gadget). This is the in-circuit backstop for AUG#2. ---
    const ckd::Seg2Layout L = ckd::Seg2Layout_TESTONLY();
    BOOST_CHECK(ckd::Seg2CellMutateRejected_TESTONLY(
        f.n0h0h0_priv, f.n0h0h0_chain, kIdx0, L.row_child, L.col_ki, 1));

    BOOST_TEST_MESSAGE("step4 IN-CIRCUIT leaf C_k=" << Hex(f.s4.ck_child)
                       << " == ComputeCk(8d98d2f7..)=" << HexStr(ComputeCk(Hex32(kSA6_leaf_priv)))
                       << "  leaf_ck==endpoint:" << (r.leaf_ck == f.s4.ck_child)
                       << "  recompute-arg==in-circuit-k_i:" << (f.s4.child_priv == be.child_priv));
}

BOOST_AUTO_TEST_SUITE_END()
