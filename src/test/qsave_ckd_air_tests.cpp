// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: private-witness hardened BIP32 CKD CHILD KEY AIR tests.
//
// On the CKD HMAC I' = HMAC-SHA512(c_par, 0x00||k_par||
// index) (master b0..b3 + CKD b4..b7, all private), the add-with-reduce produces
// the child private key k_i = (parse256(I_L') + k_par) mod n. Journal is the
// child node (seed_len, index, k_i, I_R'). Locks k_i/I_R' against BIP32 Test
// Vector 1 for TWO fixtures (the reduce branch is untested without the second):
//   m/0' (index 0x80000000): s < n, ge=0, k_i = s          (no reduce)
//   m/2' (index 0x80000002): s >= n (257-bit), ge=1, k_i = s - n  (REDUCE)
// against DeriveBip32Path (private_key == k_i, chain_code == I_R') + libsecp.
// The primary convergence loop is the native SelfCheckTrace (no proving); the
// STARK round-trip + negatives are the final confirmation. Negatives: invalid
// child (I_L' >= n; k_i = 0) via the isolated reduce arithmetic, wrong index /
// forged k_i / forged I_R' end to end, gap-cell + mod-n borrow
// malleability, and trace blinding hides the further-enlarged private set.
//
// Production-shape measurement:
//   QSAVE_CKD_AIR_MEASURE=1 ./build/bin/test_bitcoin \
//     --run_test=qsave_ckd_air_tests/measurement

#include <test/util/qsave_ckd_air.h>
#include <test/util/qsave_cseed.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/statement.h>

#include <crypto/hmac_sha512.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::ckdair;

BOOST_FIXTURE_TEST_SUITE(qsave_ckd_air_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> Bind() { return std::vector<unsigned char>(32, 0x5A); }

std::vector<unsigned char> Hex(const std::string& h)
{
    auto v = ParseHex(h);
    return std::vector<unsigned char>(v.begin(), v.end());
}

std::string ToHex(const std::vector<unsigned char>& v) { return HexStr(v); }

// BIP32 Test Vector 1 master (seed 000102030405060708090a0b0c0d0e0f). I_R is the
// fixture bip32[0] value up-chain; I_L/I_R are locked here as the canonical
// master and cross-checked against statement.cpp::DeriveBip32Path.
constexpr const char* kSeedV1 = "000102030405060708090a0b0c0d0e0f";
constexpr const char* kMasterIL = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
constexpr const char* kMasterIR = "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508";

// Hardened CKD CHILD node of BIP32 TV1 (seed 000102..0f):
//   m/0' (index 0x80000000, NO reduce, ge=0): s = I_L'+k_par < n, so k_i = s.
//     k_i is the fixture child priv; I_R' the fixture child chain code.
//   m/2' (index 0x80000002, REDUCE, ge=1): s = I_L'+k_par >= n (a 257-bit sum,
//     c_out=1), so k_i = s - n — this exercises the conditional-subtract.
// All triple-checked against an independent HMAC-SHA512 + mod-n oracle and
// DeriveBip32Path (private_key == k_i, chain_code == I_R').
constexpr const char* kChildILp = "04bfb2dd60fa8921c2a4085ec15507a921f49cdc839f27f0f280e9c1495d44b5"; // m/0' I_L'
constexpr const char* kChildKi  = "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"; // m/0' k_i
constexpr const char* kChildIRp = "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"; // m/0' I_R'
constexpr uint32_t kHardIndex = 0x80000000u;
constexpr uint32_t kIndex2 = 0x80000002u;
constexpr const char* kChildILp2 = "a3541068becf05b07e6cc8bbd5465834822bce347074ff23593672ed1131a41c"; // m/2' I_L' (<n)
constexpr const char* kChildKi2  = "8c473edafcbbf9b5995c754a01da21fb79912285d8fa0f01adf8cd78093ece10"; // m/2' k_i = s-n
constexpr const char* kChildIR2  = "5c90610aa1aaabe6ecfa90066373bdb6118c2422f305da94e8f7e292b94f8ae0"; // m/2' I_R'

// The 62-byte non-word-aligned seed (exercises the mixed-word padding path).
constexpr const char* kSeed62 =
    "0909090909090909090909090909090909090909090909090909090909090909"
    "090909090909090909090909090909090909090909090909090909090909";

// secp256k1 group order n, and n-1 / n+1 as 32-byte big-endian.
constexpr const char* kN     = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
constexpr const char* kNm1   = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
constexpr const char* kNp1   = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142";
constexpr const char* kZero  = "0000000000000000000000000000000000000000000000000000000000000000";
constexpr const char* kMax   = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

// Serialized-journal offsets (header 4+1+20+8, then seed_len(2), index(4),
// k_i(32), I_R'(32)).
size_t IndexOffset() { return 4 + 1 + 4 * 5 + 8 + 2; } // 35
size_t IlOffset() { return IndexOffset() + 4; }        // 39 (k_i)
size_t IrOffset() { return IlOffset() + 32; }          // 71 (I_R')

// DeriveBip32Path ground-truth master (empty path == master node), plus validity.
bool GroundTruthMaster(const std::vector<unsigned char>& seed,
                       std::vector<unsigned char>& il, std::vector<unsigned char>& ir)
{
    QSAVE::seedproof::Bip32Node node;
    std::vector<QSAVE::seedproof::PathElement> empty;
    if (!DeriveBip32Path(seed, empty, node)) return false;
    il.assign(node.private_key, node.private_key + 32);
    ir.assign(node.chain_code, node.chain_code + 32);
    return true;
}

// Independent ground truth for the CKD HMAC output at `index`: I' =
// HMAC-SHA512(c_par, 0x00||k_par||ser32(index)) computed with crypto/hmac_sha512
// (NOT the trace builder). I_R' is additionally cross-checked against
// DeriveBip32Path's child chain_code (statement.cpp does not expose I_L').
bool GroundTruthChild(const std::vector<unsigned char>& seed, uint32_t index,
                      std::vector<unsigned char>& ilp, std::vector<unsigned char>& irp)
{
    std::vector<unsigned char> mil, mir;
    if (!GroundTruthMaster(seed, mil, mir)) return false; // c_par = mir, k_par = mil
    unsigned char msg[37];
    msg[0] = 0x00;
    std::memcpy(msg + 1, mil.data(), 32);
    msg[33] = static_cast<unsigned char>(index >> 24);
    msg[34] = static_cast<unsigned char>(index >> 16);
    msg[35] = static_cast<unsigned char>(index >> 8);
    msg[36] = static_cast<unsigned char>(index);
    unsigned char out[64];
    CHMAC_SHA512{mir.data(), 32}.Write(msg, sizeof(msg)).Finalize(out);
    ilp.assign(out, out + 32);
    irp.assign(out + 32, out + 64);
    return true;
}

// Ground-truth child key + chain code at a hardened `index`: DeriveBip32Path's
// private_key is the POST-add child == k_i (libsecp tweak_add), chain_code == I_R'.
bool GroundTruthChildKey(const std::vector<unsigned char>& seed, uint32_t index,
                         std::vector<unsigned char>& ki, std::vector<unsigned char>& irp)
{
    QSAVE::seedproof::Bip32Node node;
    std::vector<QSAVE::seedproof::PathElement> path{{index & 0x7fffffffu, (index & 0x80000000u) != 0}};
    if (!DeriveBip32Path(seed, path, node)) return false;
    ki.assign(node.private_key, node.private_key + 32);
    irp.assign(node.chain_code, node.chain_code + 32);
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// FAST, native — the primary circuit-arithmetic convergence check. Runs the
// native CheckTrace (NO STARK proving) and locks the in-trace CHILD key k_i for
// BOTH fixture paths: m/0' (no reduce, ge=0) and m/2' (REDUCE, ge=1) — the reduce
// branch (conditional subtract of n) is untested without the m/2' case. Includes
// the isolated add-with-reduce ARITHMETIC negatives (I_L' >= n; k_i = 0).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(native_self_check_and_child_lock)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    // Independent ground truth (never the trace builder): I_L' via HMAC, k_i/I_R'
    // via DeriveBip32Path (its private_key IS the post-add child == k_i).
    std::vector<unsigned char> gilp, girp;
    BOOST_REQUIRE(GroundTruthChild(seed, kHardIndex, gilp, girp));
    BOOST_CHECK_EQUAL(ToHex(gilp), kChildILp);
    std::vector<unsigned char> gki, gir;
    BOOST_REQUIRE(GroundTruthChildKey(seed, kHardIndex, gki, gir));
    BOOST_CHECK_EQUAL(ToHex(gki), kChildKi);
    BOOST_CHECK_EQUAL(ToHex(gir), kChildIRp);

    // --- m/0' (no reduce): native self-check green, k_i / I_R' == fixture. ---
    std::vector<unsigned char> ki, irp;
    BOOST_CHECK(SelfCheckTrace_TESTONLY(seed, bind, kHardIndex, ki, irp));
    BOOST_CHECK_EQUAL(ToHex(ki), kChildKi);
    BOOST_CHECK_EQUAL(ToHex(irp), kChildIRp);

    // --- m/2' (REDUCE PATH, ge=1, s>=n): the conditional subtract fires. ---
    std::vector<unsigned char> gki2, gir2;
    BOOST_REQUIRE(GroundTruthChildKey(seed, kIndex2, gki2, gir2));
    BOOST_CHECK_EQUAL(ToHex(gki2), kChildKi2);
    BOOST_CHECK_EQUAL(ToHex(gir2), kChildIR2);
    std::vector<unsigned char> ki2, irp2;
    BOOST_CHECK(SelfCheckTrace_TESTONLY(seed, bind, kIndex2, ki2, irp2));
    BOOST_CHECK_EQUAL(ToHex(ki2), kChildKi2); // k_i = s - n, canonical
    BOOST_CHECK_EQUAL(ToHex(irp2), kChildIR2);

    // Reduce-path arithmetic: ge must be 1 for m/2', 0 for m/0'.
    BOOST_CHECK(ReduceCheck_TESTONLY(Hex(kChildILp2), Hex(kMasterIL)).ge);
    BOOST_CHECK(!ReduceCheck_TESTONLY(Hex(kChildILp), Hex(kMasterIL)).ge);
    BOOST_CHECK_EQUAL(ToHex(ReduceCheck_TESTONLY(Hex(kChildILp2), Hex(kMasterIL)).ki), kChildKi2);

    // --- isolated invalid-child ARITHMETIC negatives ---
    // I_L' >= n -> the derivation gate rejects (ilbor[0] != 1).
    BOOST_CHECK(!ReduceCheck_TESTONLY(Hex(kN), Hex(kMasterIL)).ilp_lt_n);
    BOOST_CHECK(ReduceCheck_TESTONLY(Hex(kChildILp), Hex(kMasterIL)).ilp_lt_n); // valid I_L' < n
    // Craft I_L' = (n - k_par) so k_i = (I_L' + k_par) mod n = 0 -> nonzero rejects.
    {
        // n - k_par (both < n, < 2^256): big-endian subtract.
        auto nb = Hex(kN); auto kp = Hex(kMasterIL);
        std::vector<unsigned char> ilp0(32);
        int borrow = 0;
        for (int i = 31; i >= 0; --i) {
            int d = static_cast<int>(nb[i]) - static_cast<int>(kp[i]) - borrow;
            borrow = (d < 0) ? 1 : 0;
            ilp0[i] = static_cast<unsigned char>(d + (borrow ? 256 : 0));
        }
        const auto r = ReduceCheck_TESTONLY(ilp0, Hex(kMasterIL));
        BOOST_CHECK(r.ilp_lt_n);       // I_L' = n - k_par < n
        BOOST_CHECK(!r.ki_nonzero);    // k_i == 0 -> invalid child
    }

    // Foreign seed derives a different child (self-check still passes for it).
    const auto seed62 = Hex(kSeed62);
    std::vector<unsigned char> fgki, fgir;
    BOOST_REQUIRE(GroundTruthChildKey(seed62, kHardIndex, fgki, fgir));
    std::vector<unsigned char> fki, firp;
    BOOST_CHECK(SelfCheckTrace_TESTONLY(seed62, bind, kHardIndex, fki, firp));
    BOOST_CHECK_EQUAL(ToHex(fki), ToHex(fgki));
    BOOST_CHECK(ToHex(fki) != std::string(kChildKi)); // different from TV1
}

// ---------------------------------------------------------------------------
// Fixture lock: the prover's in-trace master matches BIP32 Test Vector 1
// AND the statement.cpp DeriveBip32Path ground truth (NEVER self-oracled).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(reference_locks_against_bip32_vector1)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    // Independent ground truth (statement.cpp -> CHMAC_SHA512 + libsecp).
    std::vector<unsigned char> gil, gir;
    BOOST_REQUIRE(GroundTruthMaster(seed, gil, gir));
    BOOST_CHECK_EQUAL(ToHex(gil), kMasterIL);
    BOOST_CHECK_EQUAL(ToHex(gir), kMasterIR);

    // The prover's in-trace child key k_i / I_R' agree with the fixture (it fails
    // closed otherwise). The master and I_L' are private; the journal is the
    // child node (index, k_i, I_R').
    std::vector<unsigned char> il, ir;
    const auto blob = ProveMasterDerivation(seed, bind, il, ir);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(ToHex(il), kChildKi);
    BOOST_CHECK_EQUAL(ToHex(ir), kChildIRp);
    BOOST_CHECK_EQUAL(blob.size(), CkdProofExactLength());
}

// ---------------------------------------------------------------------------
// The REDUCE PATH end to end: m/2' (index 0x80000002) has s = I_L'+k_par
// >= n, so the conditional subtract fires and k_i = s - n. Full STARK prove +
// verify, locked to the fixture and DeriveBip32Path.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(reduce_path_roundtrip_m2)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);
    std::vector<unsigned char> il, ir;
    const auto blob = ProveMasterDerivationIndexed(seed, bind, kIndex2, il, ir);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(ToHex(il), kChildKi2); // k_i = s - n (reduce)
    BOOST_CHECK_EQUAL(ToHex(ir), kChildIR2);

    CkdStarkProof proof;
    BOOST_REQUIRE(DeserializeCkdProof(blob, proof));
    BOOST_CHECK_EQUAL(proof.index, kIndex2);
    BOOST_CHECK_EQUAL(ToHex(proof.il), kChildKi2);
    BOOST_CHECK(VerifyMasterDerivationProofCore(proof, bind));
}

// ---------------------------------------------------------------------------
// Full STARK round-trip on the fixture seed + shape/tamper negatives.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(roundtrip_and_negatives)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    std::vector<unsigned char> il, ir;
    const auto blob = ProveMasterDerivation(seed, bind, il, ir);
    BOOST_REQUIRE(!blob.empty());

    CkdStarkProof proof;
    BOOST_REQUIRE(DeserializeCkdProof(blob, proof));
    BOOST_CHECK_EQUAL(proof.seed_len, seed.size());
    BOOST_CHECK_EQUAL(proof.index, kHardIndex);
    BOOST_CHECK_EQUAL(ToHex(proof.il), kChildKi);
    BOOST_CHECK_EQUAL(ToHex(proof.ir), kChildIRp);
    BOOST_CHECK(VerifyMasterDerivationProofCore(proof, bind));

    // Wrong binding rejected.
    BOOST_CHECK(!VerifyMasterDerivationProofCore(proof, std::vector<unsigned char>(32, 0x11)));

    // WRONG PUBLIC index: flip one journal index byte -> reject (byte-shift M4).
    {
        std::vector<unsigned char> bad = blob;
        bad[IndexOffset()] ^= 0x01; // 0x80000000 -> 0x80000001
        CkdStarkProof p2;
        BOOST_REQUIRE(DeserializeCkdProof(bad, p2));
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p2, bind));
    }
    // WRONG PUBLIC k_i: flip one journal byte -> reject (k_i boundary pin).
    {
        std::vector<unsigned char> bad = blob;
        bad[IlOffset()] ^= 0x01;
        CkdStarkProof p2;
        BOOST_REQUIRE(DeserializeCkdProof(bad, p2));
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p2, bind));
    }
    // WRONG PUBLIC I_R': flip one journal byte -> reject.
    {
        std::vector<unsigned char> bad = blob;
        bad[IrOffset()] ^= 0x01;
        CkdStarkProof p2;
        BOOST_REQUIRE(DeserializeCkdProof(bad, p2));
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p2, bind));
    }
    // WRONG PUBLIC seed_len -> reject (verifier rebuilds public words/boundary).
    {
        std::vector<unsigned char> bad = blob;
        bad[4 + 1 + 4 * 5 + 8] = 32; // seed_len 16 -> 32 (in-scope but wrong)
        CkdStarkProof p2;
        BOOST_REQUIRE(DeserializeCkdProof(bad, p2));
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p2, bind));
    }

    // TAMPERED WITNESS COLUMN: corrupt an opened trace value -> path fails.
    {
        CkdStarkProof p2;
        BOOST_REQUIRE(DeserializeCkdProof(blob, p2));
        p2.queries[0].trace_values[5] = p2.queries[0].trace_values[5] + QSAVE::stark::Fp::One();
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p2, bind));
    }

    // Tampering every proof section must fail closed.
    const std::vector<size_t> offsets = {
        25,                // grinding nonce region
        IlOffset() + 3,    // journal I_L
        IrOffset() + 3,    // journal I_R
        IrOffset() + 32 + 3, // trace commitment
        blob.size() / 2,   // a query byte
        blob.size() - 1,   // last byte
    };
    for (size_t off : offsets) {
        std::vector<unsigned char> bad = blob;
        bad[off] ^= 0x01;
        CkdStarkProof p2;
        const bool ok = DeserializeCkdProof(bad, p2) && VerifyMasterDerivationProofCore(p2, bind);
        BOOST_CHECK_MESSAGE(!ok, "tampered byte at offset " << off << " was accepted");
    }

    // Truncation / extension rejected at deserialize.
    {
        std::vector<unsigned char> bad(blob.begin(), blob.end() - 1);
        CkdStarkProof p2;
        BOOST_CHECK(!DeserializeCkdProof(bad, p2));
        bad = blob; bad.push_back(0);
        BOOST_CHECK(!DeserializeCkdProof(bad, p2));
    }

    // Determinism.
    {
        std::vector<unsigned char> il2, ir2;
        const auto blob2 = ProveMasterDerivation(seed, bind, il2, ir2);
        BOOST_CHECK(blob2 == blob);
    }
}

// ---------------------------------------------------------------------------
// The 62-byte (non-word-aligned) seed proves and verifies end to end, and its
// mixed-word padding is enforced: the same proof against a journal claiming a
// different seed_len fails.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(mixed_word_seed_roundtrip)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeed62);
    BOOST_REQUIRE_EQUAL(seed.size(), 62u);

    // Independent CKD child ground truth for the 62-byte seed.
    std::vector<unsigned char> gki, gir;
    BOOST_REQUIRE(GroundTruthChildKey(seed, kHardIndex, gki, gir));

    std::vector<unsigned char> il, ir;
    const auto blob = ProveMasterDerivation(seed, bind, il, ir);
    BOOST_REQUIRE(!blob.empty());
    BOOST_CHECK_EQUAL(ToHex(il), ToHex(gki));
    BOOST_CHECK_EQUAL(ToHex(ir), ToHex(gir));

    CkdStarkProof proof;
    BOOST_REQUIRE(DeserializeCkdProof(blob, proof));
    BOOST_CHECK_EQUAL(proof.seed_len, 62u);
    BOOST_CHECK(VerifyMasterDerivationProofCore(proof, bind));

    // Claiming the 62-byte witness as a 64-byte seed changes the enforced padding
    // (and the mixed-word pins) -> reject.
    {
        std::vector<unsigned char> bad = blob;
        bad[4 + 1 + 4 * 5 + 8] = 64;
        CkdStarkProof p2;
        BOOST_REQUIRE(DeserializeCkdProof(bad, p2));
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p2, bind));
    }
}

// ---------------------------------------------------------------------------
// The mod-n gadget ARITHMETIC, isolated. ModNCheck_TESTONLY runs the same
// borrow-subtraction + nonzero logic that fills the in-circuit columns. This is
// the crisp "I_L >= n" and "I_L = 0" rejection, independent of the SHA core.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(modn_gadget_arithmetic_lock)
{
    // Valid master (the fixture I_L): < n and != 0.
    {
        const auto r = ModNCheck_TESTONLY(Hex(kMasterIL));
        BOOST_CHECK(r.lt_n);
        BOOST_CHECK(r.nonzero);
    }
    // n exactly: NOT < n (n is out of range for a BIP32 scalar).
    {
        const auto r = ModNCheck_TESTONLY(Hex(kN));
        BOOST_CHECK(!r.lt_n);
        BOOST_CHECK(r.nonzero);
    }
    // n-1: the largest valid scalar, < n.
    {
        const auto r = ModNCheck_TESTONLY(Hex(kNm1));
        BOOST_CHECK(r.lt_n);
        BOOST_CHECK(r.nonzero);
    }
    // n+1: >= n, rejected.
    {
        const auto r = ModNCheck_TESTONLY(Hex(kNp1));
        BOOST_CHECK(!r.lt_n);
    }
    // 2^256-1 (all ones): >= n, rejected.
    {
        const auto r = ModNCheck_TESTONLY(Hex(kMax));
        BOOST_CHECK(!r.lt_n);
    }
    // Zero: fails the nonzero check.
    {
        const auto r = ModNCheck_TESTONLY(Hex(kZero));
        BOOST_CHECK(!r.nonzero);
        BOOST_CHECK(r.lt_n); // 0 < n, but the nonzero gate rejects it
    }
}

// ---------------------------------------------------------------------------
// End-to-end: an adversarial prover forges the journal child node to a
// WRONG (k_i, I_R') and skips the self-check. The verifier rejects — a forced k_i
// contradicts the add-with-reduce constraint (s - ge*n - k_i = 0); a forced I_R'
// contradicts the b7 Davies-Meyer feed-forward binding. A control that forges the
// REAL (k_i, I_R') reproduces a verifying proof, isolating the rejection.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(forged_child_output_rejected_in_circuit)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);
    std::vector<unsigned char> il, ir; // il = k_i, ir = I_R'
    {
        const auto honest = ProveMasterDerivation(seed, bind, il, ir);
        BOOST_REQUIRE(!honest.empty());
    }

    // Forced WRONG k_i (flip a byte): the reduce constraint at ROW_CHILD rejects.
    {
        auto bad = il; bad[0] ^= 0x01;
        const auto forced = ProveMasterDerivationForged_TESTONLY(seed, bad, ir, bind);
        BOOST_REQUIRE(!forced.empty());
        BOOST_CHECK_EQUAL(forced.size(), CkdProofExactLength());
        CkdStarkProof p;
        BOOST_REQUIRE(DeserializeCkdProof(forced, p));
        BOOST_CHECK_EQUAL(ToHex(p.il), ToHex(bad)); // journal claims the wrong k_i
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p, bind));
    }
    // Forced WRONG I_R' (b7 feed-forward binding) -> reject.
    {
        auto bad = ir; bad[0] ^= 0x01;
        const auto forced = ProveMasterDerivationForged_TESTONLY(seed, il, bad, bind);
        BOOST_REQUIRE(!forced.empty());
        CkdStarkProof p;
        BOOST_REQUIRE(DeserializeCkdProof(forced, p));
        BOOST_CHECK(!VerifyMasterDerivationProofCore(p, bind));
    }
    // Control: forging the REAL (k_i, I_R') (a no-op override) still verifies.
    {
        const auto self = ProveMasterDerivationForged_TESTONLY(seed, il, ir, bind);
        BOOST_REQUIRE(!self.empty());
        CkdStarkProof p;
        BOOST_REQUIRE(DeserializeCkdProof(self, p));
        BOOST_CHECK(VerifyMasterDerivationProofCore(p, bind));
    }
}

// ---------------------------------------------------------------------------
// The mod-n final-borrow column is live in-circuit. Flip NBOR[0] (1 -> 0)
// in a well-formed proof and skip the self-check: the pinned bor==1 boundary now
// fails. A zero-delta control reproduces an accepting proof.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(modn_final_borrow_pin_enforced)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);
    const auto lay = CkdMasterLayout_TESTONLY();
    const uint64_t P = 0xFFFFFFFF00000001ULL; // add p-1 == subtract 1 in Fp: 1 -> 0

    const auto mutated = ProveMasterDerivation_CellMutate_TESTONLY(seed, bind, lay.row_master, lay.col_nbor0, P - 1);
    BOOST_REQUIRE(!mutated.empty());
    CkdStarkProof pm;
    BOOST_REQUIRE(DeserializeCkdProof(mutated, pm));
    BOOST_CHECK(!VerifyMasterDerivationProofCore(pm, bind));

    const auto noop = ProveMasterDerivation_CellMutate_TESTONLY(seed, bind, lay.row_master, lay.col_nbor0, 0);
    BOOST_REQUIRE(!noop.empty());
    CkdStarkProof pn;
    BOOST_REQUIRE(DeserializeCkdProof(noop, pn));
    BOOST_CHECK(VerifyMasterDerivationProofCore(pn, bind));
}

// ---------------------------------------------------------------------------
// Gap-cell malleability. A non-zero value injected into an inert
// cross-section gap cell (IS word 0 at b1 row 100) is rejected in-circuit; a
// zero-delta control still verifies.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(gap_cell_malleability_rejected)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    const uint32_t gap_row = 1 * 128 + 100; // t = 100 is inside the b1 gap 80..127
    const uint32_t is_col = 0;              // COL_IS, word 0, limb 0
    const auto mutated = ProveMasterDerivation_CellMutate_TESTONLY(seed, bind, gap_row, is_col, 1);
    BOOST_REQUIRE(!mutated.empty());
    CkdStarkProof pm;
    BOOST_REQUIRE(DeserializeCkdProof(mutated, pm));
    BOOST_CHECK(!VerifyMasterDerivationProofCore(pm, bind));

    const auto noop = ProveMasterDerivation_CellMutate_TESTONLY(seed, bind, gap_row, is_col, 0);
    BOOST_REQUIRE(!noop.empty());
    CkdStarkProof pn;
    BOOST_REQUIRE(DeserializeCkdProof(noop, pn));
    BOOST_CHECK(VerifyMasterDerivationProofCore(pn, bind));
}

// ---------------------------------------------------------------------------
// The blind-mask key binds the FULL statement (binding, seed_len, I_L,
// I_R) plus the secret seed. Flipping any one changes the key; identical inputs
// reproduce it (blinding stays deterministic).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(fix_e_mask_key_binds_full_statement)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);
    const auto il = Hex(kMasterIL);
    const auto ir = Hex(kMasterIR);
    const uint32_t sl = 16;

    const auto base = DeriveBlindKey_TESTONLY(seed, bind, sl, il, ir);
    BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl, il, ir) == base);

    { auto v = il;   v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl, v, ir) != base); }
    { auto v = ir;   v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl, il, v) != base); }
    BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, bind, sl + 1, il, ir) != base);
    { auto v = seed; v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(v, bind, sl, il, ir) != base); }
    { auto v = bind; v[0] ^= 0x01; BOOST_CHECK(DeriveBlindKey_TESTONLY(seed, v, sl, il, ir) != base); }
}

// ---------------------------------------------------------------------------
// Zero-knowledge — general hiding. The 29 x (B+1) masking matrix
// diag(x_i^N - 1) * Vandermonde(x_i) over the 2 OOD + 27 query openings has full
// row rank 29, so for uniform blinding coefficients the openings of ANY column
// (incl. the private WIN seed lanes) are a uniform, witness-independent vector.
// ---------------------------------------------------------------------------
namespace {
using QSAVE::stark::Fp;

size_t GaussRank(std::vector<std::vector<Fp>> M)
{
    const size_t rows = M.size(), cols = M.empty() ? 0 : M[0].size();
    size_t rank = 0;
    for (size_t c = 0; c < cols && rank < rows; ++c) {
        size_t piv = rows;
        for (size_t r = rank; r < rows; ++r) if (!M[r][c].IsZero()) { piv = r; break; }
        if (piv == rows) continue;
        std::swap(M[piv], M[rank]);
        const Fp inv = M[rank][c].Inv();
        for (size_t j = c; j < cols; ++j) M[rank][j] = M[rank][j] * inv;
        for (size_t r = 0; r < rows; ++r) {
            if (r == rank || M[r][c].IsZero()) continue;
            const Fp f = M[r][c];
            for (size_t j = c; j < cols; ++j) M[r][j] = M[r][j] - f * M[rank][j];
        }
        ++rank;
    }
    return rank;
}
} // namespace

BOOST_AUTO_TEST_CASE(zk_witness_hiding_full_rank)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    // Same public master under both the blinded and unblinded pipelines.
    std::vector<unsigned char> ilb, irb, ilu, iru;
    const auto blinded = ProveMasterDerivation(seed, bind, ilb, irb);
    const auto unblinded = ProveMasterDerivationUnblinded_TESTONLY(seed, bind, ilu, iru);
    BOOST_REQUIRE(!blinded.empty());
    BOOST_REQUIRE(!unblinded.empty());
    BOOST_CHECK(ilb == ilu && irb == iru);

    CkdStarkProof proof;
    BOOST_REQUIRE(DeserializeCkdProof(blinded, proof));
    // The enlarged private set (master I_L/I_R private
    // via KPAR/CPAR, the b5/b7 message lanes, the digest bus, the LO8/LO8CR
    // byte-shift witnesses) is committed among these 992 columns. The masking
    // matrix M below is COLUMN-INDEPENDENT (diag(x^N-1)*Vandermonde(x) over the 2
    // OOD + 27 query points), so rank 29 proves the 29 openings of EVERY column,
    // new private lanes included, are an information-theoretically uniform vector.
    BOOST_CHECK_EQUAL(proof.num_columns, CKD_NUM_COLUMNS); // 1441 (992 + 449 for the child key)
    CkdOodQueryPoints pts;
    BOOST_REQUIRE(ComputeOodAndQueryPoints_TESTONLY(proof, bind, pts));

    std::vector<Fp> xs;
    xs.push_back(pts.z); xs.push_back(pts.z_g);
    for (const auto& qx : pts.query_x) xs.push_back(qx);
    const uint32_t B = CKD_BLIND_DEGREE;
    const uint32_t Ntrace = CKD_TRACE_LENGTH;
    std::vector<std::vector<Fp>> M(xs.size(), std::vector<Fp>(B + 1));
    for (size_t i = 0; i < xs.size(); ++i) {
        const Fp zh = xs[i].Pow(Ntrace) - Fp::One();
        Fp xk = Fp::One();
        for (uint32_t k = 0; k <= B; ++k) { M[i][k] = zh * xk; xk = xk * xs[i]; }
    }
    BOOST_CHECK_EQUAL(GaussRank(M), xs.size()); // 29 openings, full row rank
}

// ---------------------------------------------------------------------------
// Env-gated measurement.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(measurement)
{
    if (std::getenv("QSAVE_CKD_AIR_MEASURE") == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_CKD_AIR_MEASURE not set; skipping measurement");
        return;
    }
    using Clock = std::chrono::steady_clock;
    const auto bind = Bind();
    const auto ms = [](auto a, auto b) { return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count(); };
    const auto seed = Hex(kSeedV1);
    const CkdAirStats st = GetCkdAirStats();

    long best_prove = -1, verify_ms = 0;
    size_t proof_bytes = 0;
    uint32_t Nrows = 0;
    for (int rep = 0; rep < 3; ++rep) {
        std::vector<unsigned char> il, ir;
        const auto t0 = Clock::now();
        const auto blob = ProveMasterDerivation(seed, bind, il, ir);
        const auto t1 = Clock::now();
        BOOST_REQUIRE(!blob.empty());
        proof_bytes = blob.size();
        CkdStarkProof proof;
        BOOST_REQUIRE(DeserializeCkdProof(blob, proof));
        Nrows = proof.trace_length;
        const auto t2 = Clock::now();
        const bool ok = VerifyMasterDerivationProofCore(proof, bind);
        const auto t3 = Clock::now();
        BOOST_REQUIRE(ok);
        const long pt = ms(t0, t1);
        if (best_prove < 0 || pt < best_prove) best_prove = pt;
        verify_ms = ms(t2, t3);
    }
    BOOST_TEST_MESSAGE("ckd-air measure: hardened CKD child key (private master -> I' -> k_i = (I_L' + k_par) mod n, I_R')"
        << " cols=" << st.num_columns
        << " trace_rows=" << Nrows
        << " trace_cells=" << (static_cast<uint64_t>(Nrows) * st.num_columns)
        << " transition_constraints=" << st.transition_constraints
        << " boundary=" << st.boundary_constraints
        << " max_degree=" << st.max_constraint_degree
        << " proof_bytes=" << proof_bytes
        << " prove_ms_best=" << best_prove
        << " verify_ms=" << verify_ms);
}

// ---------------------------------------------------------------------------
// The seg-2 NON-HARDENED CKD/HMAC AIR (native-green, no STARK).
// Fixture m/0'/1 (BIP32 TV1, seed 000102..0f): parent m/0' =
// (edb2e14f..., 47fdacbd...); the non-hardened child at index 1 is
// (3c6cb8d0..., 2a785763...). Locked against NonHardenedChild + DeriveBip32Path
// + libsecp, with the k_par<->C_k binding via the C_k gadget.
// ---------------------------------------------------------------------------
namespace {
constexpr const char* kSeg2Kpar = "edb2e14f9ee77d26dd93b4ecede8d16ed408ce149b6cd80b0715a2d911a0afea"; // m/0'
constexpr const char* kSeg2Cpar = "47fdacbd0f1097043b78c63c20c34ef4ed9a111d980047ad16282c7ae6236141"; // m/0' chain
constexpr const char* kSeg2ChildPriv  = "3c6cb8d0f6a264c91ea8b5030fadaa8e538b020f0a387421a12de9319dc93368"; // m/0'/1
constexpr const char* kSeg2ChildChain = "2a7857631386ba23dacac34180dd1983734e444fdbf774041578e9b6adb37c19";
} // namespace

BOOST_AUTO_TEST_CASE(seg2_nonhardened_native_green_and_bindings)
{
    const auto kpar = Hex(kSeg2Kpar);
    const auto cpar = Hex(kSeg2Cpar);

    // Ground truth: DeriveBip32Path(seed, [{0,hardened},{1,non-hardened}]) + libsecp.
    {
        const auto seed = Hex(kSeedV1);
        QSAVE::seedproof::Bip32Node node;
        std::vector<QSAVE::seedproof::PathElement> path{{0u, true}, {1u, false}};
        BOOST_REQUIRE(DeriveBip32Path(seed, path, node));
        BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(node.private_key, node.private_key + 32)), kSeg2ChildPriv);
        BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(node.chain_code, node.chain_code + 32)), kSeg2ChildChain);
    }

    const Seg2NativeResult r = SelfCheckSeg2NonHardened_TESTONLY(kpar, cpar, 1);
    BOOST_REQUIRE(r.built);
    // native CheckTrace + every binding green == seg-2 native-green.
    BOOST_CHECK(r.sha_check_passed); // 4-block CKD SHA-512 + add-with-reduce + mod-n
    BOOST_CHECK(r.serp_msg_bound);   // b1 message == serP(P) || ser32(index) || SHA pad
    BOOST_CHECK(r.ck_rounds_ok);     // in-circuit Poseidon C_k rounds hold
    BOOST_CHECK(r.ck_input_bound);   // C_k input lanes == pack8_BE(KPAR register)
    BOOST_CHECK(r.ck_output_bound);  // C_k output == journal C_k (Poseidon OUTPUT)
    BOOST_CHECK(r.child_locked);     // k_i/I_R' == NonHardenedChild(k_par,c_par,index)
    BOOST_CHECK(r.ck_matches_ref);   // journal C_k == ComputeCk(k_par) == AuthorityCommitment

    // journal locks against the fixture.
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.child_priv.begin(), r.child_priv.end())), kSeg2ChildPriv);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.child_chain.begin(), r.child_chain.end())), kSeg2ChildChain);
    // serP(parent pubkey): 33-byte SEC compressed, 0x03 prefix (odd-y), x=5a784662..cc56.
    const std::string serp = ToHex(std::vector<unsigned char>(r.serp.begin(), r.serp.end()));
    BOOST_CHECK_EQUAL(serp.size(), 66u);
    BOOST_CHECK_EQUAL(serp.substr(0, 8), "035a7846");
    BOOST_CHECK_EQUAL(serp.substr(62), "cc56");
    // C_k == AuthorityCommitment(k_par).
    const std::array<unsigned char, 32> ckref = QSAVE::seedproof::eccomplete::ComputeCk(kpar);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck.begin(), r.ck.end())),
                      ToHex(std::vector<unsigned char>(ckref.begin(), ckref.end())));
}

BOOST_AUTO_TEST_CASE(seg2_nonhardened_negatives)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto kpar = Hex(kSeg2Kpar);
    const auto cpar = Hex(kSeg2Cpar);

    const Seg2NativeResult ok = SelfCheckSeg2NonHardened_TESTONLY(kpar, cpar, 1);
    BOOST_REQUIRE(ok.built && ok.sha_check_passed);

    // (1) WRONG index -> a DIFFERENT child (index 2 != index 1); both self-consistent.
    const Seg2NativeResult idx2 = SelfCheckSeg2NonHardened_TESTONLY(kpar, cpar, 2);
    BOOST_REQUIRE(idx2.built && idx2.sha_check_passed && idx2.child_locked);
    BOOST_CHECK(idx2.child_priv != ok.child_priv);
    BOOST_CHECK(idx2.child_chain != ok.child_chain);

    // (2) FOREIGN parent (a k_par not matching the fixture P/serP) -> DIFFERENT child
    //     AND a DIFFERENT C_k, so the segment-verifier C_k-equality link fails.
    const auto kfar = Hex(kMasterIL); // a foreign valid < n scalar (TV1 master I_L)
    const Seg2NativeResult far = SelfCheckSeg2NonHardened_TESTONLY(kfar, cpar, 1);
    BOOST_REQUIRE(far.built);
    BOOST_CHECK(far.child_priv != ok.child_priv);
    BOOST_CHECK(far.ck != ok.ck);

    // (3) WRONG k_par (recomposition slack): the C_k gadget commits a scalar
    //     != the register-bound k_par -> the input-binding REJECTS.
    const ScalarCkGadget slack = CkGadgetOverScalar(/*commit=*/kfar, /*bind=*/kpar);
    BOOST_REQUIRE(slack.built);
    BOOST_CHECK(!slack.input_bound);
    const ScalarCkGadget honest = CkGadgetOverScalar(kpar, kpar);
    BOOST_CHECK(honest.input_bound); // control: the matching commit binds

    // (4) TAMPERED child k_i in-circuit -> the add-with-reduce/mod-n + boundary REJECT.
    const Seg2Layout L = Seg2Layout_TESTONLY();
    BOOST_CHECK(Seg2CellMutateRejected_TESTONLY(kpar, cpar, 1, L.row_child, L.col_ki, 1));
    // (5) TAMPERED message word (s1 M0) -> the SHA schedule/output REJECT.
    BOOST_CHECK(Seg2CellMutateRejected_TESTONLY(kpar, cpar, 1, L.row_msg, L.col_win0, 1));

    // (6) INVALID-CHILD arithmetic (I_L' >= n rejected; k_i == 0 rejected), isolated
    //     from the SHA core via the shared reduce logic.
    BOOST_CHECK(!ReduceCheck_TESTONLY(Hex(kN), kpar).ilp_lt_n); // I_L' = n -> rejected
    {
        auto nb = Hex(kN); // craft I_L' = n - k_par so k_i = (I_L' + k_par) mod n == 0.
        std::vector<unsigned char> ilp0(32);
        int borrow = 0;
        for (int i = 31; i >= 0; --i) {
            int d = static_cast<int>(nb[i]) - static_cast<int>(kpar[i]) - borrow;
            borrow = (d < 0) ? 1 : 0;
            ilp0[i] = static_cast<unsigned char>(d + (borrow ? 256 : 0));
        }
        const auto rr = ReduceCheck_TESTONLY(ilp0, kpar);
        BOOST_CHECK(rr.ilp_lt_n);    // I_L' = n - k_par < n
        BOOST_CHECK(!rr.ki_nonzero); // k_i == 0 -> invalid child
    }

    // (7) a HARDENED index (>= 2^31) is out of scope for the non-hardened AIR.
    BOOST_CHECK(!SelfCheckSeg2NonHardened_TESTONLY(kpar, cpar, 0x80000000u).built);
}

// ---------------------------------------------------------------------------
// The seg-2 NON-HARDENED BOTH-ENDS C_k variant: the CHILD C_k is
// materialized IN-CIRCUIT over COL_C2_KI via the C_k gadget (the non-hardened
// analog of seg-2H's child end), in addition to seg-2's PARENT C_k over COL_KPAR.
// The parent-only recompute path (SelfCheckSeg2NonHardened_TESTONLY) is left
// byte-identical; this is a separate variant. CHILD end == ComputeCk(m/0'/1 3c6cb8d0..).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(seg2_both_ends_native_green_and_bindings)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto kpar = Hex(kSeg2Kpar);
    const auto cpar = Hex(kSeg2Cpar);

    const Seg2BothEndsResult r = SelfCheckSeg2BothEnds_TESTONLY(kpar, cpar, 1);
    BOOST_REQUIRE(r.built);
    BOOST_CHECK(r.sha_check_passed); // 4-block CKD SHA-512 + add-with-reduce + mod-n
    BOOST_CHECK(r.serp_msg_bound);   // b1 message == serP(P) || ser32(index) || SHA pad
    // PARENT end (UNCHANGED from seg-2): C_k over COL_KPAR == ComputeCk(k_par).
    BOOST_CHECK(r.p_rounds_ok);
    BOOST_CHECK(r.p_input_bound);
    BOOST_CHECK(r.p_output_bound);
    BOOST_CHECK(r.p_matches_ref);
    // CHILD end: C_k over the child OUTPUT COL_C2_KI == ComputeCk(k_i).
    BOOST_CHECK(r.c_rounds_ok);
    BOOST_CHECK(r.c_input_bound);    // row-0 rate lanes == pack8_BE(COL_C2_KI @ ROW_CHILD)
    BOOST_CHECK(r.c_output_bound);
    BOOST_CHECK(r.c_matches_ref);    // journal C_k_child == ComputeCk(k_i)
    BOOST_CHECK(r.child_locked);     // k_i/I_R' == NonHardenedChild(k_par,c_par,index)

    // journal locks to the seg-2 fixture (m/0'/1).
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.child_priv.begin(), r.child_priv.end())), kSeg2ChildPriv);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.child_chain.begin(), r.child_chain.end())), kSeg2ChildChain);

    // BOTH ends == AuthorityCommitment(k_par)/(k_i); the two commit DIFFERENT
    // scalars -> DIFFERENT C_k (distinct chain endpoints).
    const auto ckpar = ComputeCk(kpar);
    const auto ckchild = ComputeCk(Hex(kSeg2ChildPriv));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_parent.begin(), r.ck_parent.end())),
                      ToHex(std::vector<unsigned char>(ckpar.begin(), ckpar.end())));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_child.begin(), r.ck_child.end())),
                      ToHex(std::vector<unsigned char>(ckchild.begin(), ckchild.end())));
    BOOST_CHECK(r.ck_parent != r.ck_child);

    // BYTE-STABILITY vs the parent-only recompute path: the both-ends PARENT C_k and the
    // child key are byte-identical to SelfCheckSeg2NonHardened_TESTONLY (same trace,
    // same gadget, same live wire — the additive child end does not perturb them).
    const Seg2NativeResult par_only = SelfCheckSeg2NonHardened_TESTONLY(kpar, cpar, 1);
    BOOST_REQUIRE(par_only.built && par_only.sha_check_passed);
    BOOST_CHECK(r.ck_parent == par_only.ck);
    BOOST_CHECK(r.child_priv == par_only.child_priv);
    BOOST_CHECK(r.child_chain == par_only.child_chain);

    // CHILD-end negatives (isolated):
    // (a) DECOUPLED child C_k (self-consistent, its own input_bound TRUE) caught by the
    //     LIVE-WIRE binding to COL_C2_KI. wrong_child = a foreign < n scalar != k_i.
    const auto wrong = Hex(kMasterIL);
    BOOST_CHECK(Seg2DecoupledChildRejected_TESTONLY(kpar, cpar, 1, wrong));
    // (b) TAMPERED k_i output (COL_C2_KI) -> CheckTrace REJECTS (child C_k would change).
    const Seg2Layout L = Seg2Layout_TESTONLY();
    BOOST_CHECK(Seg2CellMutateRejected_TESTONLY(kpar, cpar, 1, L.row_child, L.col_ki, 1));
    // (c) a HARDENED index (>= 2^31) is out of scope for the non-hardened both-ends AIR.
    BOOST_CHECK(!SelfCheckSeg2BothEnds_TESTONLY(kpar, cpar, 0x80000000u).built);
}

// ---------------------------------------------------------------------------
// The seg-2H WITNESSED-PARENT HARDENED CKD/HMAC AIR (native-green).
// The MIDDLE hardened step m/84' -> m/84'/0' from a WITNESSED parent priv (NO seed
// in scope): k_par = priv(m/84'), c_par = chaincode(m/84'); the AIR's child k_i /
// I_R' lock to priv(m/84'/0') / chaincode(m/84'/0') via DeriveBip32Path (libsecp).
// This is the deeper-hardened step the chain verifier chains for m/84' -> m/84'/0' -> m/84'/0'/0'.
// ---------------------------------------------------------------------------
namespace {
// DeriveBip32Path node at a (possibly hardened) path over the BIP32 TV1 seed.
bool DerivePath(const std::vector<unsigned char>& seed,
                const std::vector<QSAVE::seedproof::PathElement>& path,
                std::vector<unsigned char>& priv, std::vector<unsigned char>& chain)
{
    QSAVE::seedproof::Bip32Node node;
    if (!DeriveBip32Path(seed, path, node)) return false;
    priv.assign(node.private_key, node.private_key + 32);
    chain.assign(node.chain_code, node.chain_code + 32);
    return true;
}
} // namespace

BOOST_AUTO_TEST_CASE(seg2h_hardened_witnessed_parent_native_green_and_bindings)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto seed = Hex(kSeedV1);
    const uint32_t H = 0x80000000u; // 0'

    // Fixture (libsecp / DeriveBip32Path): parent m/84', child m/84'/0'.
    std::vector<unsigned char> kpar, cpar, gki, gir;
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, kpar, cpar));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}}, gki, gir));

    const Seg2hNativeResult r = SelfCheckSeg2hHardened_TESTONLY(kpar, cpar, H);
    BOOST_REQUIRE(r.built);
    BOOST_CHECK(r.sha_check_passed); // 4-block hardened CKD SHA + byte-shift + add-with-reduce + mod-n
    BOOST_CHECK(r.hard_msg_bound);   // s1 message == 0x00||k_par||ser32(index)||pad
    BOOST_CHECK(r.child_derived);    // HMAC oracle + invalid-child rule held
    // PARENT-end C_k (chains BACK): input-bound to COL_KPAR, == ComputeCk(k_par).
    BOOST_CHECK(r.p_rounds_ok);
    BOOST_CHECK(r.p_input_bound);
    BOOST_CHECK(r.p_output_bound);
    BOOST_CHECK(r.p_matches_ref);
    // CHILD-end C_k (chains FORWARD): input-bound to COL_C2_KI, == ComputeCk(k_i).
    BOOST_CHECK(r.c_rounds_ok);
    BOOST_CHECK(r.c_input_bound);
    BOOST_CHECK(r.c_output_bound);
    BOOST_CHECK(r.c_matches_ref);

    // Journal locks to the DeriveBip32Path fixture (m/84'/0').
    BOOST_TEST_MESSAGE("seg2h m/84'->m/84'/0'  k_i=" << ToHex(gki) << "  I_R'=" << ToHex(gir));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.child_priv.begin(), r.child_priv.end())), ToHex(gki));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.child_chain.begin(), r.child_chain.end())), ToHex(gir));

    // C_k both ends == AuthorityCommitment(k_par) / (k_i).
    const auto ckpar = ComputeCk(kpar);
    const auto ckchild = ComputeCk(gki);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_parent.begin(), r.ck_parent.end())),
                      ToHex(std::vector<unsigned char>(ckpar.begin(), ckpar.end())));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_child.begin(), r.ck_child.end())),
                      ToHex(std::vector<unsigned char>(ckchild.begin(), ckchild.end())));

    // SANITY: the wallet leaf m/84'/0'/0'/0/0 priv (confirms the full-path 5-step chain
    // reaches the wallet's leaf 8d98d2f7..).
    std::vector<unsigned char> leafpriv, leafchain;
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}, {0u, true}, {0u, false}, {0u, false}},
                             leafpriv, leafchain));
    BOOST_TEST_MESSAGE("seg2h leaf m/84'/0'/0'/0/0 priv=" << ToHex(leafpriv));
    BOOST_CHECK_EQUAL(ToHex(leafpriv), "8d98d2f794f9935b7fb57e18dfe8d9ae34149a58835c299f219ac5fa0bac739a");
}

BOOST_AUTO_TEST_CASE(seg2h_hardened_negatives)
{
    const auto seed = Hex(kSeedV1);
    const uint32_t H = 0x80000000u;
    std::vector<unsigned char> kpar, cpar;
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, kpar, cpar));

    // control: the honest step is native-green.
    BOOST_REQUIRE(SelfCheckSeg2hHardened_TESTONLY(kpar, cpar, H).sha_check_passed);
    const Seg2hLayout L = Seg2hLayout_TESTONLY();

    // (a) DECOUPLED PARENT — a k_par register cell mutated so the byte-shift /
    //     register-hold breaks -> CheckTrace rejects...
    BOOST_CHECK(Seg2hCellMutateRejected_TESTONLY(kpar, cpar, H, L.row_child, L.col_kpar, 1));
    //     ... and the decoupled-parent C_k binding (a wrong scalar, self-consistent)
    //     is caught by the LIVE-WIRE binding to COL_KPAR.
    const auto wrong = Hex(kMasterIL); // a foreign valid < n scalar != k_par(m/84')
    BOOST_CHECK(Seg2hDecoupledParentRejected_TESTONLY(kpar, cpar, H, wrong));

    // (b) WRONG INDEX — the message encodes 0' but the controls claim 1' -> the
    //     byte-shift M4 constraint rejects.
    BOOST_CHECK(Seg2hWrongIndexRejected_TESTONLY(kpar, cpar, H, 0x80000001u));

    // (c) TAMPERED k_i OUTPUT — the add-with-reduce / mod-n / boundary reject.
    BOOST_CHECK(Seg2hCellMutateRejected_TESTONLY(kpar, cpar, H, L.row_child, L.col_ki, 1));
    //     ... and a tampered byte-shift low-byte witness rejects.
    BOOST_CHECK(Seg2hCellMutateRejected_TESTONLY(kpar, cpar, H, L.row_bshift, L.col_lo8, 1));

    // (d) a NON-hardened index is out of scope for the hardened AIR.
    BOOST_CHECK(!SelfCheckSeg2hHardened_TESTONLY(kpar, cpar, 1u).built);
}

// ---------------------------------------------------------------------------
// The MONOLITHIC 2-STEP COMPOSITE (native-green). Folds the two adjacent
// DeeperHardened steps
//   step1  m/84'    -> m/84'/0'      (seg-2H)     child  == priv(m/84'/0')
//   step2  m/84'/0' -> m/84'/0'/0'   (seg-2H)     parent == priv(m/84'/0')
// into ONE composite and enforces the inter-step C_k boundary as an IN-CIRCUIT
// register-equality — step1.COL_C2_KI == step2.COL_KPAR — REPLACING the SEGMENT
// public-journal byte compare (a4d VerifyChain [2]: steps[i].ck_child ==
// steps[i+1].ck_parent). PURE COMPOSITION: both registers are already exposed by the
// existing both-ends C_k live-wire bindings; NO constraint is added to the per-step AIRs.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m1_small_monolithic_2step_native_green_and_splice_reject)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto seed = Hex(kSeedV1);
    const uint32_t H = 0x80000000u; // 0'

    // Fixture (libsecp / DeriveBip32Path): the two DeeperHardened boundary steps.
    std::vector<unsigned char> kpar1, cpar1; // parent of step1 = m/84'
    std::vector<unsigned char> kpar2, cpar2; // parent of step2 = m/84'/0' (== step1's child)
    std::vector<unsigned char> gki2, gir2;   // child of step2 = m/84'/0'/0'
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, kpar1, cpar1));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}}, kpar2, cpar2));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}, {0u, true}}, gki2, gir2));

    // ---- POSITIVE: the honest 2-step composite is NATIVE-GREEN with the boundary
    //      enforced IN-CIRCUIT (register-equality), not by a public byte compare. ----
    const Monolithic2StepResult r =
        SelfCheckMonolithic2StepHardened_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H);
    BOOST_REQUIRE(r.built);
    BOOST_CHECK(r.s1_trace_ok);        // step1 sub-trace CheckTrace
    BOOST_CHECK(r.s2_trace_ok);        // step2 sub-trace CheckTrace
    BOOST_CHECK(r.s1_child_bound);     // step1 child C_k live-wire bound to COL_C2_KI
    BOOST_CHECK(r.s2_parent_bound);    // step2 parent C_k live-wire bound to COL_KPAR
    BOOST_CHECK(r.boundary_reg_equal); // THE MONOLITHIC BOUNDARY: COL_C2_KI == COL_KPAR
    BOOST_CHECK(r.composite_ok);       // AND of all five -> composite NATIVE GREEN

    // The shared boundary key is step1's child == step2's parent == priv(m/84'/0').
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.boundary_key.begin(), r.boundary_key.end())),
                      ToHex(kpar2));

    // MEASUREMENT-ONLY: the boundary C_k values (the SEGMENT public-compare value)
    // both == ComputeCk(priv(m/84'/0')) and are EQUAL — but they are NOT the enforcer;
    // the register-equality is. BYTE-STABLE: unchanged from the SEGMENT ck_child/ck_parent.
    const auto ck_shared = ComputeCk(kpar2);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_boundary_child.begin(), r.ck_boundary_child.end())),
                      ToHex(std::vector<unsigned char>(ck_shared.begin(), ck_shared.end())));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_boundary_parent.begin(), r.ck_boundary_parent.end())),
                      ToHex(std::vector<unsigned char>(ck_shared.begin(), ck_shared.end())));
    BOOST_CHECK(r.ck_boundary_child == r.ck_boundary_parent);
    BOOST_TEST_MESSAGE("2-step monolithic boundary C_k (measurement-only) = "
                       << ToHex(std::vector<unsigned char>(ck_shared.begin(), ck_shared.end())));

    // ---- SOUNDNESS-CRITICAL SPLICE NEGATIVE: tamper the boundary so step1's child_C_k
    //      register != step2's parent_C_k register -> native CheckTrace MUST FAIL. The
    //      wrong step2 parent is m/84' (kpar1) — a real, self-consistent derivation != the
    //      honest step2 parent m/84'/0'. Isolates the register-equality: sub-traces stay
    //      valid; ONLY the boundary rejects. (analog of Seg2DecoupledChildRejected.) ----
    BOOST_CHECK(Monolithic2StepSpliceRejected_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H, kpar1, cpar1));

    // Direct isolation: rebuild step2 from the decoupled parent and confirm ONLY the
    // boundary (hence the composite) fails while both sub-traces remain individually valid.
    const Monolithic2StepResult spliced =
        SelfCheckMonolithic2StepHardened_TESTONLY(kpar1, cpar1, H, kpar1, cpar1, H);
    BOOST_REQUIRE(spliced.built);
    BOOST_CHECK(spliced.s1_trace_ok);       // step1 sub-trace still valid
    BOOST_CHECK(spliced.s2_trace_ok);       // spliced step2 sub-trace still individually valid
    BOOST_CHECK(spliced.s1_child_bound);    // step1 child still live-wire bound
    BOOST_CHECK(spliced.s2_parent_bound);   // spliced step2 parent still self-bound
    BOOST_CHECK(!spliced.boundary_reg_equal);// THE BOUNDARY REJECTS: COL_C2_KI != COL_KPAR
    BOOST_CHECK(!spliced.composite_ok);      // -> composite NOT green

    // Guard: a NON-hardened index is out of scope for the DeeperHardened composite.
    BOOST_CHECK(!SelfCheckMonolithic2StepHardened_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, 1u).built);
    BOOST_CHECK(!SelfCheckMonolithic2StepHardened_TESTONLY(kpar1, cpar1, 1u, kpar2, cpar2, H).built);
}

// ---------------------------------------------------------------------------
// The 2-STEP COMPOSITE STARK (monolithic composite; correctness only,
// no blinding). Turns the 2-step NATIVE composite above into a REAL STARK: the two
// DeeperHardened seg-2H segment traces are FOLDED side-by-side into ONE committed
// composite trace (W = 2*CKD_NUM_COLUMNS columns x S2_N rows), the same boundary
// register-equality (step1.COL_C2_KI == step2.COL_KPAR @ S2_ROW_CHILD) is expressed
// as an AIR PAIRED-COLUMN boundary constraint IN the committed trace, and the whole
// thing is PROVEN + VERIFIED with FRI. PURE COMPOSITION: each band reuses its
// segment's EmitConstraints VERBATIM (independent FS coefficient blocks); the
// boundary is a composite-layer constraint (no edit to the per-step AIRs).
//   POSITIVE: the honest composite proves and VERIFIES.
//   SPLICE NEGATIVE (STARK-LEVEL): a decoupled step2 (parent != step1's child) folds
//   two individually-valid sub-traces whose boundary registers DIFFER, so the paired
//   -column quotient does not vanish and the composite STARK VERIFICATION FAILS (OOD
//   constraint mismatch on the committed trace, NOT a native pre-check).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m2a_composite_2step_stark_prove_verify_and_splice_reject)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto seed = Hex(kSeedV1);
    const auto bind = Bind();
    const uint32_t H = 0x80000000u; // 0'

    // Fixture (libsecp / DerivePath): the two DeeperHardened boundary steps, exactly the
    // 2-step native composite's fixture. step1 parent = m/84'; step2 parent = m/84'/0' (== step1's child).
    std::vector<unsigned char> kpar1, cpar1; // parent of step1 = m/84'
    std::vector<unsigned char> kpar2, cpar2; // parent of step2 = m/84'/0'
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, kpar1, cpar1));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}}, kpar2, cpar2));

    // ---- POSITIVE: prove the honest 2-step composite STARK; it must VERIFY. ----
    const auto t0 = std::chrono::steady_clock::now();
    const MonoComposite2StepStark honest =
        MonoComposite2StepStarkProve_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H, bind);
    const auto t1 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(honest.built);
    BOOST_CHECK(honest.honest_self_check);          // both bands valid + boundary register-equal
    BOOST_CHECK_EQUAL(honest.columns, 2u * QSAVE::seedproof::ckdair::CKD_NUM_COLUMNS); // W = 2882
    BOOST_CHECK_EQUAL(honest.rows, 512u);           // S2_N
    BOOST_REQUIRE(!honest.proof.empty());

    const auto tv0 = std::chrono::steady_clock::now();
    const bool honest_verifies = MonoComposite2StepStarkVerify_TESTONLY(honest.proof, bind);
    const auto tv1 = std::chrono::steady_clock::now();
    BOOST_CHECK(honest_verifies);                   // THE FIRST COMPOSITE STARK proves + verifies

    const double prove_s = std::chrono::duration<double>(t1 - t0).count();
    const double verify_ms = std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    BOOST_TEST_MESSAGE("2-step composite STARK: W(columns)=" << honest.columns << " rows=" << honest.rows
                       << " proof_bytes=" << honest.proof_bytes
                       << " prove=" << prove_s << "s verify=" << verify_ms << "ms");

    // ---- BYTE-STABILITY: the boundary key == step1 child == step2 parent == priv(m/84'/0'),
    //      and its C_k unchanged from the native composite (the equality is between registers, not a value). ----
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(honest.boundary_key.begin(), honest.boundary_key.end())),
                      ToHex(kpar2));
    const auto ck_shared = ComputeCk(kpar2);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(honest.ck_boundary.begin(), honest.ck_boundary.end())),
                      ToHex(std::vector<unsigned char>(ck_shared.begin(), ck_shared.end())));
    BOOST_TEST_MESSAGE("2-step composite boundary key (priv m/84'/0') = " << ToHex(kpar2)
                       << "  boundary C_k (measurement-only) = "
                       << ToHex(std::vector<unsigned char>(ck_shared.begin(), ck_shared.end())));

    // A tampered binding must reject (transcript binding).
    BOOST_CHECK(!MonoComposite2StepStarkVerify_TESTONLY(honest.proof, std::vector<unsigned char>(32, 0x11)));

    // ---- SPLICE NEGATIVE (STARK-LEVEL, SOUNDNESS-CRITICAL): rebuild step2 from a DECOUPLED
    //      parent (m/84' = kpar1, a real self-consistent derivation != the honest step2 parent
    //      m/84'/0'). Both sub-traces stay individually valid, but step1.COL_C2_KI (honest child)
    //      != step2.COL_KPAR (decoupled parent), so the AIR paired-column boundary quotient does
    //      NOT vanish -> the composite STARK VERIFICATION FAILS. NOT a native pre-check. ----
    const MonoComposite2StepStark spliced =
        MonoComposite2StepStarkProve_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H, bind, kpar1, cpar1);
    BOOST_REQUIRE(spliced.built);                   // the spliced proof IS produced (both bands valid)
    BOOST_CHECK(!spliced.honest_self_check);        // the boundary register-equality is FALSE
    BOOST_REQUIRE(!spliced.proof.empty());
    // THE LOAD-BEARING NEGATIVE: the spliced composite proof FAILS STARK verification.
    BOOST_CHECK(!MonoComposite2StepStarkVerify_TESTONLY(spliced.proof, bind));

    // Guard: a non-hardened index is out of scope for the DeeperHardened composite.
    BOOST_CHECK(!MonoComposite2StepStarkProve_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, 1u, bind).built);
}

// ===========================================================================
// ZERO-KNOWLEDGE TRACE BLINDING on the 2-step composite STARK. The commit-layer
// mask r_c(x)*(x^COMP_N - 1) (per-column PRF, degree CKD_BLIND_DEGREE) is applied to
// EVERY committed composite column after INTT / before LDE. It vanishes on the trace
// domain H, so completeness (the honest round-trip) and the verifier are unchanged;
// off-domain the 29 openings of every column become uniform, defeating the degree-<N
// recovery that succeeds on the unblinded proof.
// ===========================================================================
namespace {

using QSAVE::stark::Fp;

// Solve a small dense Fp system (mirrors qsave_ec_complete_air_tests GaussSolve).
bool CompGaussSolve(std::vector<std::vector<Fp>> A, std::vector<Fp> b, std::vector<Fp>& out)
{
    const size_t n = b.size();
    for (size_t c = 0; c < n; ++c) {
        size_t piv = n;
        for (size_t r = c; r < n; ++r) if (!A[r][c].IsZero()) { piv = r; break; }
        if (piv == n) return false;
        std::swap(A[piv], A[c]); std::swap(b[piv], b[c]);
        const Fp inv = A[c][c].Inv();
        for (size_t j = c; j < n; ++j) A[c][j] = A[c][j] * inv;
        b[c] = b[c] * inv;
        for (size_t r = 0; r < n; ++r) {
            if (r == c || A[r][c].IsZero()) continue;
            const Fp f = A[r][c];
            for (size_t j = c; j < n; ++j) A[r][j] = A[r][j] - f * A[c][j];
            b[r] = b[r] - f * b[c];
        }
    }
    out = b;
    return true;
}

// Lagrange basis L_r(x) on the COMP_N-point trace domain (generator g): the SAME
// diag(x^N-1)*Vandermonde form the hiding matrix uses, per row.
Fp CompLagrangeAt(Fp gr, Fp xn_minus_1, Fp n_inv, Fp x) { return gr * xn_minus_1 * n_inv * (x - gr).Inv(); }

constexpr uint32_t COMP_N_ROWS = 512;      // COMP_N (seg-2 trace length)
constexpr uint32_t COMP_W = 2u * CKD_NUM_COLUMNS; // 2882 folded width

// A big-endian u32 of blob[off..off+3] as an Fp (the committed limb ground truth).
Fp Be32Fp(const std::vector<unsigned char>& v, size_t off)
{
    const uint32_t x = (static_cast<uint32_t>(v[off]) << 24) | (static_cast<uint32_t>(v[off + 1]) << 16) |
                       (static_cast<uint32_t>(v[off + 2]) << 8) | static_cast<uint32_t>(v[off + 3]);
    return Fp(static_cast<uint64_t>(x));
}

// The differential recovery on ONE composite proof, mirroring RecoverKgBits. Fits a
// degree-<COMP_N consistency model to the (x_i, column-opening) pairs for column
// `col`, reads the lane value at trace `row`, and reports whether the OVER-determined
// system (29 openings) is consistent. Two model shapes:
//   * active_rows NON-EMPTY: the SPARSE Lagrange model P(x) = sum_{r in A} v_r L_r(x)
//     (a degree-<COMP_N poly supported on A). Used for single-active-row lanes
//     (COL_C2_KI @ 464). Reads v_row.
//   * active_rows EMPTY: the CONSTANT (degree-0) sub-model P(x) = a0. Used for the
//     held-constant register lanes (COL_KPAR / COL_CPAR, identical on every row).
bool RecoverCompositeLane(const QSAVE::seedproof::ckdair::CompOodQueryPoints& pts,
                          uint32_t col, uint32_t row, const std::vector<uint32_t>& active_rows,
                          Fp& out_value, bool& out_consistent)
{
    std::vector<Fp> xs, ys;
    xs.push_back(pts.z);   ys.push_back(pts.ood0[col]);
    xs.push_back(pts.z_g); ys.push_back(pts.ood1[col]);
    for (size_t q = 0; q < pts.query_x.size(); ++q) { xs.push_back(pts.query_x[q]); ys.push_back(pts.query_vals[q][col]); }

    if (active_rows.empty()) {
        // Constant model: solve a0 from opening 0, check the rest are equal.
        out_value = ys[0];
        out_consistent = true;
        for (size_t i = 1; i < xs.size(); ++i) if (ys[i] != ys[0]) out_consistent = false;
        return true;
    }

    const uint32_t N = COMP_N_ROWS;
    const Fp g = Fp::RootOfUnity(N);
    const Fp n_inv = Fp(static_cast<uint64_t>(N)).Inv();
    const size_t m = active_rows.size();
    if (xs.size() < m + 1) return false; // need the system OVER-determined
    std::vector<Fp> grow(m);
    for (size_t j = 0; j < m; ++j) grow[j] = g.Pow(static_cast<uint64_t>(active_rows[j]));
    std::vector<Fp> xn1(xs.size());
    for (size_t i = 0; i < xs.size(); ++i) xn1[i] = xs[i].Pow(N) - Fp::One();
    std::vector<std::vector<Fp>> A(m, std::vector<Fp>(m));
    std::vector<Fp> b(m);
    for (size_t i = 0; i < m; ++i) { for (size_t j = 0; j < m; ++j) A[i][j] = CompLagrangeAt(grow[j], xn1[i], n_inv, xs[i]); b[i] = ys[i]; }
    std::vector<Fp> u;
    if (!CompGaussSolve(A, b, u)) return false;
    out_consistent = true;
    for (size_t i = m; i < xs.size(); ++i) {
        Fp acc = Fp::Zero();
        for (size_t j = 0; j < m; ++j) acc = acc + u[j] * CompLagrangeAt(grow[j], xn1[i], n_inv, xs[i]);
        if (acc != ys[i]) out_consistent = false;
    }
    out_value = Fp::Zero();
    for (size_t j = 0; j < m; ++j) if (active_rows[j] == row) out_value = u[j];
    return true;
}

// Named committed-column offsets (private in ckd_air.cpp; mirrored here for the
// hiding harness). Left band = step1 [0, CKD_NUM_COLUMNS); right band = step2 offset
// by CKD_NUM_COLUMNS. Values match the ckd_air.cpp column map.
constexpr uint32_t CKD_COL_HOUT   = 628;  // b3.Hout digest bus (SHA-512 output; NONLINEAR)
constexpr uint32_t CKD_COL_KPAR   = 956;  // held-constant private k_par register
constexpr uint32_t CKD_COL_CPAR   = 964;  // held-constant private c_par register
constexpr uint32_t CKD_COL_C2_KI  = 1281; // child key k_i limbs, active only on S2_ROW_CHILD
constexpr uint32_t CKD_S2_ROW_CHILD = 464;

} // namespace

// ---------------------------------------------------------------------------
// Completeness — the honest BLINDED composite proves and VERIFIES, the honest
// UNBLINDED proof still verifies, the two serialized proofs are the
// SAME size (the mask adds no bytes), and the blinded-column set is EXACTLY every
// index in [0, 2882) with ZERO skips (structural completeness of the blinding).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m2b_composite_blinded_roundtrip_and_blind_set)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto seed = Hex(kSeedV1);
    const auto bind = Bind();
    const uint32_t H = 0x80000000u; // 0'

    std::vector<unsigned char> kpar1, cpar1, kpar2, cpar2;
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, kpar1, cpar1));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}}, kpar2, cpar2));

    // Honest BLINDED (default/shipping path) — must build + verify.
    std::vector<uint32_t> blind_set;
    const MonoComposite2StepStark bl =
        MonoComposite2StepStarkProve_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H, bind, {}, {}, /*blind=*/true, &blind_set);
    BOOST_REQUIRE(bl.built);
    BOOST_CHECK(bl.honest_self_check);
    BOOST_CHECK_EQUAL(bl.columns, COMP_W); // 2882
    BOOST_CHECK_EQUAL(bl.rows, COMP_N_ROWS);
    BOOST_REQUIRE(!bl.proof.empty());
    const bool blinded_verifies = MonoComposite2StepStarkVerify_TESTONLY(bl.proof, bind);
    BOOST_CHECK(blinded_verifies); // GREEN BLINDED ROUND-TRIP (completeness survives masking)

    // Honest UNBLINDED — must still build + verify.
    const MonoComposite2StepStark unb =
        MonoComposite2StepStarkProve_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H, bind, {}, {}, /*blind=*/false);
    BOOST_REQUIRE(unb.built);
    BOOST_REQUIRE(!unb.proof.empty());
    BOOST_CHECK(MonoComposite2StepStarkVerify_TESTONLY(unb.proof, bind));

    // The mask adds NO serialized bytes: blinded and unblinded proofs are the same size.
    BOOST_CHECK_EQUAL(bl.proof.size(), unb.proof.size());
    BOOST_CHECK_EQUAL(bl.proof_bytes, unb.proof_bytes);

    // |blind_set| == COMP_COLUMNS (2882) AND it contains EVERY index in [0, 2882),
    // zero skips: the blinding mask is applied to the WHOLE committed composite trace.
    BOOST_CHECK_EQUAL(blind_set.size(), static_cast<size_t>(COMP_W));
    std::sort(blind_set.begin(), blind_set.end());
    bool all_present = (blind_set.size() == COMP_W);
    for (uint32_t c = 0; c < COMP_W && all_present; ++c) if (blind_set[c] != c) all_present = false;
    BOOST_CHECK_MESSAGE(all_present, "blind set must be exactly [0, 2882) with zero skips");

    BOOST_TEST_MESSAGE("blinded 2-step composite completeness: blinded round-trip verify=" << blinded_verifies
                       << " |blind_set|=" << blind_set.size() << " (== " << COMP_W << ", zero skips=" << all_present << ")"
                       << " blinded_proof_bytes=" << bl.proof_bytes << " unblinded_proof_bytes=" << unb.proof_bytes
                       << " (equal=" << (bl.proof_bytes == unb.proof_bytes) << ")");
}

// ---------------------------------------------------------------------------
// Hiding — (1) the 29 x (B+1) masking matrix diag(x_i^N-1)*Vandermonde over
// the 2 OOD + 27 query openings has full row rank 29 (column-AGNOSTIC: proves the
// mask can drive EVERY column's 29 openings — including the nonlinear SHA-digest
// COL_HOUT lane — to a uniform, witness-independent vector). (2) Per secret lane:
// the UNBLINDED degree-<N recovery is consistent and reproduces the true committed
// limb; the BLINDED proof defeats the SAME attack (inconsistent + wrong limb).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m2b_composite_zk_hiding_rank_and_krecovery)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto seed = Hex(kSeedV1);
    const auto bind = Bind();
    const uint32_t H = 0x80000000u; // 0'

    // Fixtures. band0 parent = m/84'; band1 parent = m/84'/0' (== band0 child, honest);
    // band0 child k_i == m/84'/0' = kpar2; band1 child k_i == m/84'/0'/0' = kpar3.
    std::vector<unsigned char> kpar1, cpar1, kpar2, cpar2, kpar3, cpar3;
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, kpar1, cpar1));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}}, kpar2, cpar2));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}, {0u, true}}, kpar3, cpar3));

    const MonoComposite2StepStark bl =
        MonoComposite2StepStarkProve_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H, bind); // blinded (default)
    const MonoComposite2StepStark unb =
        MonoComposite2StepStarkProve_TESTONLY(kpar1, cpar1, H, kpar2, cpar2, H, bind, {}, {}, /*blind=*/false);
    BOOST_REQUIRE(bl.built && unb.built);
    BOOST_REQUIRE(MonoComposite2StepStarkVerify_TESTONLY(bl.proof, bind));
    BOOST_REQUIRE(MonoComposite2StepStarkVerify_TESTONLY(unb.proof, bind));

    QSAVE::seedproof::ckdair::CompOodQueryPoints pb, pu;
    BOOST_REQUIRE(CompOodQueryPoints_TESTONLY(bl.proof, bind, pb));
    BOOST_REQUIRE(CompOodQueryPoints_TESTONLY(unb.proof, bind, pu));

    // ---- (1) RANK: the 29 x (B+1)=29 x 65 masking matrix has full row rank 29. ----
    {
        std::vector<Fp> xs; xs.push_back(pb.z); xs.push_back(pb.z_g);
        for (const auto& qx : pb.query_x) xs.push_back(qx);
        BOOST_REQUIRE_EQUAL(xs.size(), static_cast<size_t>(2 + CKD_NUM_QUERIES)); // 29
        const uint32_t B = CKD_BLIND_DEGREE, N = COMP_N_ROWS;
        std::vector<std::vector<Fp>> M(xs.size(), std::vector<Fp>(B + 1));
        for (size_t i = 0; i < xs.size(); ++i) {
            const Fp zh = xs[i].Pow(N) - Fp::One();
            BOOST_REQUIRE_MESSAGE(!zh.IsZero(), "opening point must be OFF the trace domain (x^N != 1)");
            Fp xk = Fp::One();
            for (uint32_t k = 0; k <= B; ++k) { M[i][k] = zh * xk; xk = xk * xs[i]; }
        }
        BOOST_CHECK_EQUAL(GaussRank(M), xs.size()); // 29
        BOOST_TEST_MESSAGE("blinded 2-step composite hiding rank: 29 x " << (B + 1) << " diag(x^N-1)*Vandermonde has row rank "
                           << GaussRank(M) << " / " << xs.size()
                           << " (column-agnostic: covers every committed column incl. the nonlinear SHA-digest COL_HOUT=628)");
    }

    // ---- (2) PER-LANE DIFFERENTIAL: unblinded recovers the true limb; blinded fails. ----
    struct Lane { const char* name; uint32_t col; uint32_t row; std::vector<uint32_t> active; Fp truth; };
    const std::vector<Lane> lanes = {
        {"band0 COL_C2_KI (child k_i MSB limb)", CKD_COL_C2_KI, CKD_S2_ROW_CHILD, {CKD_S2_ROW_CHILD}, Be32Fp(kpar2, 0)},
        {"band0 COL_KPAR (k_par low limb)",      CKD_COL_KPAR,  0,                {},                  Be32Fp(kpar1, 4)},
        {"band0 COL_CPAR (c_par low limb)",      CKD_COL_CPAR,  0,                {},                  Be32Fp(cpar1, 4)},
        {"band1 COL_C2_KI (child k_i MSB limb)", CKD_NUM_COLUMNS + CKD_COL_C2_KI, CKD_S2_ROW_CHILD, {CKD_S2_ROW_CHILD}, Be32Fp(kpar3, 0)},
        {"band1 COL_KPAR (k_par low limb)",      CKD_NUM_COLUMNS + CKD_COL_KPAR,  0,                {},                  Be32Fp(kpar2, 4)},
        {"band1 COL_CPAR (c_par low limb)",      CKD_NUM_COLUMNS + CKD_COL_CPAR,  0,                {},                  Be32Fp(cpar2, 4)},
    };
    for (const auto& L : lanes) {
        Fp vu, vb; bool cu = false, cb = true;
        BOOST_REQUIRE(RecoverCompositeLane(pu, L.col, L.row, L.active, vu, cu)); // UNBLINDED
        BOOST_REQUIRE(RecoverCompositeLane(pb, L.col, L.row, L.active, vb, cb)); // BLINDED
        // MANDATORY: unblinded recovery succeeds (consistent + reproduces the true limb).
        BOOST_CHECK_MESSAGE(cu, "unblinded lane must be consistent: " << L.name);
        BOOST_CHECK_MESSAGE(vu == L.truth, "unblinded recovery must reproduce the true limb: " << L.name);
        // Blinded defeats the SAME attack (inconsistent AND wrong limb).
        BOOST_CHECK_MESSAGE(!cb, "blinded lane must be inconsistent: " << L.name);
        BOOST_CHECK_MESSAGE(vb != L.truth, "blinded recovery must not reproduce the limb: " << L.name);
        BOOST_TEST_MESSAGE("  lane " << L.name << ": unblinded consistent=" << cu << " recovered==secret=" << (vu == L.truth)
                           << " | blinded consistent=" << cb << " recovered!=secret=" << (vb != L.truth));
    }

    // ---- COL_HOUT (nonlinear SHA-512 digest lane): dense across ~196 rows, so it is
    // NOT point-recoverable from 29 openings by any tractable model (unblinded or
    // blinded); its hiding is the column-AGNOSTIC rank=29 result above. As a direct
    // witness that the mask reaches this nonlinear lane too, the blinded openings of
    // COL_HOUT are NOT constant (the degree-0 model is inconsistent). ----
    {
        Fp v0b, v1b; bool c0b = true, c1b = true;
        BOOST_REQUIRE(RecoverCompositeLane(pb, CKD_COL_HOUT, 0, {}, v0b, c0b));
        BOOST_REQUIRE(RecoverCompositeLane(pb, CKD_NUM_COLUMNS + CKD_COL_HOUT, 0, {}, v1b, c1b));
        BOOST_CHECK_MESSAGE(!c0b && !c1b, "blinded COL_HOUT openings must be non-constant (mask reaches the nonlinear lane)");
        BOOST_TEST_MESSAGE("  COL_HOUT=628 (nonlinear SHA digest): covered by column-agnostic rank=29; blinded openings non-constant="
                           << (!c0b && !c1b) << " (dense lane -> hiding rests on the rank argument, not point-recovery)");
    }
}

// ===========================================================================
// The FULL 5-STEP DERIVATION-CHAIN COMPOSITE STARK (CORRECTNESS half).
// Extends the 2-band composite to ALL FIVE chain steps of m/84'/0'/0'/0/0
// folded side-by-side at N_CHAIN=1024 (master native length; seg bands zero-padded,
// COL_KPAR held through padding) x W_CHAIN=7205, with the FOUR inter-step boundary
// register-equalities as AIR paired-column boundary constraints + trace
// blinding over all 7205 columns. NO composition-hiding mask columns (those are
// tested with the perfect-hiding cases below), working journal. Tests: the honest blinded round-trip, the
// padding-tamper negative (booleanity padding cell rejected / inert padding cell
// inert), and the 4-boundary splice negative (each boundary individually catches a
// decoupled parent at STARK-verification level).
// ===========================================================================
namespace {
// The 5-step wallet-path fixtures (libsecp / DeriveBip32Path), the full wallet path.
struct Chain5Fixture {
    std::vector<unsigned char> seed, bind;
    std::vector<unsigned char> k1, c1, k2, c2, k3, c3, k4, c4; // witnessed parents m/84'.. m/84'/0'/0'/0
    std::vector<unsigned char> leaf, leafchain;                // m/84'/0'/0'/0/0 endpoint
    uint32_t i0, i1, i2, i3, i4;
};
bool BuildChain5Fixture(Chain5Fixture& f)
{
    f.seed = Hex(kSeedV1);
    f.bind = Bind();
    f.i0 = 0x80000000u | 84u; // 84' (master -> m/84')
    f.i1 = 0x80000000u;       // 0'  (m/84' -> m/84'/0')
    f.i2 = 0x80000000u;       // 0'  (m/84'/0' -> m/84'/0'/0')
    f.i3 = 0u;                // 0   (m/84'/0'/0' -> .../0)
    f.i4 = 0u;                // 0   (.../0 -> .../0/0)
    return DerivePath(f.seed, {{84u, true}}, f.k1, f.c1) &&
           DerivePath(f.seed, {{84u, true}, {0u, true}}, f.k2, f.c2) &&
           DerivePath(f.seed, {{84u, true}, {0u, true}, {0u, true}}, f.k3, f.c3) &&
           DerivePath(f.seed, {{84u, true}, {0u, true}, {0u, true}, {0u, false}}, f.k4, f.c4) &&
           DerivePath(f.seed, {{84u, true}, {0u, true}, {0u, true}, {0u, false}, {0u, false}}, f.leaf, f.leafchain);
}
} // namespace

// ---------------------------------------------------------------------------
// (1) HONEST BLINDED (and unblinded) 5-band fold PROVES + VERIFIES. The padded
// blinded round-trip is the completeness proof: the blinding mask over all 7205
// columns vanishes on the trace domain, so the four boundary register-equalities
// and every band's constraints still hold. Reports proof size + prove/verify timing.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m2c1a_chain5_fold_blinded_roundtrip)
{
    using namespace QSAVE::seedproof::eccomplete;
    Chain5Fixture f;
    BOOST_REQUIRE(BuildChain5Fixture(f));

    // ---- POSITIVE: honest BLINDED (default/shipping path) — must build + verify. ----
    std::vector<uint32_t> blind_set;
    const auto t0 = std::chrono::steady_clock::now();
    const MonoComposite5StepChainStark bl = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        /*splice_boundary=*/-1, {}, {}, /*blind=*/true, &blind_set);
    const auto t1 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(bl.built);
    BOOST_CHECK(bl.honest_self_check);      // all 5 bands valid + all 4 boundaries register-equal
    BOOST_CHECK_EQUAL(bl.columns, CKD_CHAIN_WIDTH);  // W_CHAIN = 7205
    BOOST_CHECK_EQUAL(bl.rows, CKD_CHAIN_LENGTH);    // N_CHAIN = 1024
    BOOST_REQUIRE(!bl.proof.empty());

    const auto tv0 = std::chrono::steady_clock::now();
    const bool blinded_verifies = MonoComposite5StepChainStarkVerify_TESTONLY(bl.proof, f.bind);
    const auto tv1 = std::chrono::steady_clock::now();
    BOOST_CHECK(blinded_verifies);          // THE 5-STEP CHAIN COMPOSITE STARK proves + verifies (blinded)

    const double prove_s = std::chrono::duration<double>(t1 - t0).count();
    const double verify_ms = std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    BOOST_TEST_MESSAGE("chain5 composite STARK: W(columns)=" << bl.columns << " rows=" << bl.rows
                       << " proof_bytes=" << bl.proof_bytes
                       << " prove=" << prove_s << "s verify=" << verify_ms << "ms");

    // The blinding masks EVERY committed column: |blind_set| == W_CHAIN with zero skips.
    BOOST_CHECK_EQUAL(blind_set.size(), static_cast<size_t>(CKD_CHAIN_WIDTH));
    std::sort(blind_set.begin(), blind_set.end());
    bool all_present = (blind_set.size() == CKD_CHAIN_WIDTH);
    for (uint32_t c = 0; c < CKD_CHAIN_WIDTH && all_present; ++c) if (blind_set[c] != c) all_present = false;
    BOOST_CHECK_MESSAGE(all_present, "chain blind set must be exactly [0, 7205) with zero skips");

    // Boundary keys byte-stable == the derived path intermediates; leaf == m/84'/0'/0'/0/0.
    auto A2V = [](const std::array<unsigned char, 32>& a) { return std::vector<unsigned char>(a.begin(), a.end()); };
    BOOST_CHECK_EQUAL(ToHex(A2V(bl.boundary_key_b0)), ToHex(f.k1));
    BOOST_CHECK_EQUAL(ToHex(A2V(bl.boundary_key_b1)), ToHex(f.k2));
    BOOST_CHECK_EQUAL(ToHex(A2V(bl.boundary_key_b2)), ToHex(f.k3));
    BOOST_CHECK_EQUAL(ToHex(A2V(bl.boundary_key_b3)), ToHex(f.k4));
    BOOST_CHECK_EQUAL(ToHex(A2V(bl.leaf_priv)), ToHex(f.leaf)); // m/84'/0'/0'/0/0

    // ---- UNBLINDED (correctness preserved) — must still build + verify, same size. ----
    const MonoComposite5StepChainStark unb = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        /*splice_boundary=*/-1, {}, {}, /*blind=*/false);
    BOOST_REQUIRE(unb.built);
    BOOST_REQUIRE(!unb.proof.empty());
    BOOST_CHECK(MonoComposite5StepChainStarkVerify_TESTONLY(unb.proof, f.bind));
    BOOST_CHECK_EQUAL(bl.proof.size(), unb.proof.size()); // the mask adds no serialized bytes

    // A tampered binding must reject (transcript binding).
    BOOST_CHECK(!MonoComposite5StepChainStarkVerify_TESTONLY(bl.proof, std::vector<unsigned char>(32, 0x11)));
}

// ---------------------------------------------------------------------------
// (2) PADDING-TAMPER NEGATIVE. The seg bands' rows 512..1023 are the zero-pad
// region. (a) tampering a booleanity-checked column there (COL_BITS, the SHA word
// bits — an UNCONDITIONAL c*(c-1)=0 constraint) makes that band's residual non-
// vanishing on the trace domain, so the committed constraint quotient is not the
// true low-degree polynomial and the verifier REJECTS (FRI). (b) tampering a NON-
// constrained padding cell (COL_T1, a SHA temporary constrained only under
// selActive/selGapZero — both off on padding) is INERT: the proof still VERIFIES
// and the public journal is byte-identical (padding feeds nothing the boundaries /
// journal read). Demonstrates BOTH arms.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m2c1a_chain5_padding_tamper_reject)
{
    Chain5Fixture f;
    BOOST_REQUIRE(BuildChain5Fixture(f));

    constexpr uint32_t COL_BITS = 32;   // SHA word bits, bank 0 bit 0 — UNCONDITIONAL booleanity
    constexpr uint32_t COL_T1   = 544;  // SHA temporary T1 — constrained only under selActive/selGapZero
    constexpr uint32_t kPadRow  = 600;  // in [512, 1024): the seg-band zero-pad region
    constexpr int      kBand    = 1;    // a seg band (step1, hardened)

    // Honest baseline (blinded) — the reference proof + journal.
    const MonoComposite5StepChainStark honest = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4);
    BOOST_REQUIRE(honest.built);
    BOOST_REQUIRE(MonoComposite5StepChainStarkVerify_TESTONLY(honest.proof, f.bind));

    // ---- ARM (a): booleanity-checked padding cell tampered (+2 -> value 2, 2*(2-1)=2!=0). ----
    const MonoComposite5StepChainStark tampered_bool = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        /*splice_boundary=*/-1, {}, {}, /*blind=*/true, nullptr,
        /*tamper_band=*/kBand, /*tamper_row=*/kPadRow, /*tamper_col=*/COL_BITS, /*tamper_delta=*/2u);
    BOOST_REQUIRE(tampered_bool.built);   // the proof IS produced (self-check is on the unpadded rows only)
    BOOST_CHECK(!MonoComposite5StepChainStarkVerify_TESTONLY(tampered_bool.proof, f.bind)); // VERIFIER REJECTS

    // ---- ARM (b): non-constrained padding cell tampered (+5) is INERT — still verifies. ----
    const MonoComposite5StepChainStark tampered_inert = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        /*splice_boundary=*/-1, {}, {}, /*blind=*/true, nullptr,
        /*tamper_band=*/kBand, /*tamper_row=*/kPadRow, /*tamper_col=*/COL_T1, /*tamper_delta=*/5u);
    BOOST_REQUIRE(tampered_inert.built);
    BOOST_CHECK(MonoComposite5StepChainStarkVerify_TESTONLY(tampered_inert.proof, f.bind)); // STILL VERIFIES

    // The 4 boundary values are byte-identical (the inert cell feeds no boundary register).
    auto A2V = [](const std::array<unsigned char, 32>& a) { return std::vector<unsigned char>(a.begin(), a.end()); };
    BOOST_CHECK_EQUAL(ToHex(A2V(tampered_inert.boundary_key_b0)), ToHex(A2V(honest.boundary_key_b0)));
    BOOST_CHECK_EQUAL(ToHex(A2V(tampered_inert.boundary_key_b1)), ToHex(A2V(honest.boundary_key_b1)));
    BOOST_CHECK_EQUAL(ToHex(A2V(tampered_inert.boundary_key_b2)), ToHex(A2V(honest.boundary_key_b2)));
    BOOST_CHECK_EQUAL(ToHex(A2V(tampered_inert.boundary_key_b3)), ToHex(A2V(honest.boundary_key_b3)));

    // The serialized PUBLIC JOURNAL is byte-identical (header offset 33, length 598 =
    // seed_len[2]+index0[4]+il0[32]+ir0[32] + 4*(index[4]+kpar[32]+cpar[32]+ki[32]+ir[32])).
    constexpr size_t kJournalOff = 4 + 1 + 4 + 4 + 4 + 4 + 4 + 8; // 33
    constexpr size_t kJournalLen = 2 + 4 + 32 + 32 + 4 * (4 + 32 + 32 + 32 + 32); // 598
    BOOST_REQUIRE(honest.proof.size() >= kJournalOff + kJournalLen);
    BOOST_REQUIRE(tampered_inert.proof.size() >= kJournalOff + kJournalLen);
    const bool journal_identical = std::equal(
        honest.proof.begin() + kJournalOff, honest.proof.begin() + kJournalOff + kJournalLen,
        tampered_inert.proof.begin() + kJournalOff);
    BOOST_CHECK_MESSAGE(journal_identical, "inert-padding-tamper journal must be byte-identical to the honest proof");

    // ---- ARM (c): the b0-SOUNDNESS arm. COL_KPAR is CONSTRAINED across the padding by the
    //      extended selRegHold hold, so tampering it in the padding REJECTS via the
    //      HOLD constraint. Row 700 is NOT a boundary row (b0 reads KPAR@976), so the rejection is
    //      the HOLD ALONE — not a collateral boundary failure. This proves the padding KPAR is not
    //      a free cell: a malicious prover cannot set KPAR@976 independently of the
    //      real parent (KPAR@511). ----
    constexpr uint32_t COL_KPAR_LANE = 956;  // COL_KPAR lane 0 — held constant across padding by selRegHold
    constexpr uint32_t kHeldPadRow   = 700;  // padding row, held, NOT a boundary row
    const MonoComposite5StepChainStark tampered_held = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        /*splice_boundary=*/-1, {}, {}, /*blind=*/true, nullptr,
        /*tamper_band=*/kBand, /*tamper_row=*/kHeldPadRow, /*tamper_col=*/COL_KPAR_LANE, /*tamper_delta=*/7u);
    BOOST_REQUIRE(tampered_held.built);
    BOOST_CHECK(!MonoComposite5StepChainStarkVerify_TESTONLY(tampered_held.proof, f.bind)); // REJECTS via the HOLD

    BOOST_TEST_MESSAGE("chain5 padding tamper: booleanity-cell rejected="
                       << !MonoComposite5StepChainStarkVerify_TESTONLY(tampered_bool.proof, f.bind)
                       << " inert-cell verifies=" << MonoComposite5StepChainStarkVerify_TESTONLY(tampered_inert.proof, f.bind)
                       << " journal byte-identical=" << journal_identical
                       << " held-KPAR-cell rejected (b0 hold)="
                       << !MonoComposite5StepChainStarkVerify_TESTONLY(tampered_held.proof, f.bind));
}

// ---------------------------------------------------------------------------
// (3) BOUNDARY-SPLICE NEGATIVE. For EACH of the four boundaries, rebuild that
// boundary's PARENT-side step from a DECOUPLED (but self-consistent) parent: both
// sub-traces stay individually valid, the journal reflects the committed parent, but
// the child register (band k-1) != the decoupled parent register (band k), so that
// boundary's paired-column quotient does NOT vanish and the composite STARK
// VERIFICATION FAILS (at the OOD/FRI level, not a native pre-check). Confirms all
// four boundaries are load-bearing.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m2c1a_chain5_boundary_splice_reject)
{
    Chain5Fixture f;
    BOOST_REQUIRE(BuildChain5Fixture(f));

    // Honest baseline verifies.
    const MonoComposite5StepChainStark honest = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4);
    BOOST_REQUIRE(honest.built);
    BOOST_REQUIRE(MonoComposite5StepChainStarkVerify_TESTONLY(honest.proof, f.bind));

    // Per-boundary decoupled parent (a real, self-consistent key != the honest parent of
    // that boundary's parent-side step): b0's parent is m/84' (k1) -> use k2; the others
    // use k1 (which differs from their honest parents k2/k3/k4). c-values paired to match.
    struct Splice { int boundary; const std::vector<unsigned char>* wp; const std::vector<unsigned char>* wc; };
    const Splice splices[4] = {
        {0, &f.k2, &f.c2},  // decouple step1's parent (honest = k1) -> b0 fails
        {1, &f.k1, &f.c1},  // decouple step2's parent (honest = k2) -> b1 fails
        {2, &f.k1, &f.c1},  // decouple step3's parent (honest = k3) -> b2 fails
        {3, &f.k1, &f.c1},  // decouple step4's parent (honest = k4) -> b3 fails
    };
    for (const auto& s : splices) {
        const MonoComposite5StepChainStark spliced = MonoComposite5StepChainStarkProve_TESTONLY(
            f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
            /*splice_boundary=*/s.boundary, *s.wp, *s.wc);
        BOOST_REQUIRE(spliced.built);            // the spliced proof IS produced (all bands valid)
        BOOST_CHECK(!spliced.honest_self_check); // the target boundary register-equality is FALSE
        BOOST_REQUIRE(!spliced.proof.empty());
        // THE LOAD-BEARING NEGATIVE: the spliced composite FAILS STARK verification.
        const bool rejected = !MonoComposite5StepChainStarkVerify_TESTONLY(spliced.proof, f.bind);
        BOOST_CHECK_MESSAGE(rejected, "boundary " << s.boundary << " splice must be rejected by the verifier");
        BOOST_TEST_MESSAGE("chain5 boundary " << s.boundary << " decoupled-parent splice rejected=" << rejected);
    }
}

// ===========================================================================
// PERFECT ZERO-KNOWLEDGE HIDING on the 5-band chain composite STARK.
//
// Two-part perfect hiding construction (exact statistical distance = 0 in ROM,
// computational under HMAC-SHA512 PRF; zero AIR constraints modified):
//   (A) Trace + OOD + Nonlinear Constraint Queries: trace blinding covers every committed
//       column c in [0, 7205) with r_c(x)*Z_H(x), deg(r_c) = B = 64 (65 random
//       coeffs). All trace openings (z, zg, x_1..x_27) AND all shifted points
//       (g*x_1..g*x_27) entering the nonlinear constraints Q(x_i) live in the union
//       set S with |S| <= 2 + 27 + 27 = 56 <= 65 = B + 1 and Z_H(p) != 0 on S.
//       Hence (M_c(p))_{p in S} is EXACTLY uniform and witness-independent, so
//       EVERY deterministic function of it — including arbitrary nonlinear
//       constraints Q(z) and Q(x_i) — is perfectly witness-independent.
//   (B) FRI Layers + Final Polynomial + Randomizer: a uniform random polynomial
//       R(X) of degree < D_FRI = 8192 (independent PRF key) is committed alongside
//       Q(X) in constraint_tree (leaf = Poseidon(Q, R)) and added as delta*R(X)
//       into the DEEP polynomial f_0(X) = DEEP_real(X) + delta*R(X). Since
//       deg(DEEP_real) < 8192 and delta != 0, f_0(X) is a one-time pad over the
//       entire 8192-dim space F_p[X]_{<8192}, completely independent of (P_c, r_c).
// ===========================================================================

BOOST_AUTO_TEST_CASE(m2c1b_chain5_perfect_zk_roundtrip)
{
    Chain5Fixture f;
    BOOST_REQUIRE(BuildChain5Fixture(f));

    std::vector<uint32_t> blind_set;
    const auto t0 = std::chrono::steady_clock::now();
    const MonoComposite5StepChainStark bl = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        /*splice_boundary=*/-1, {}, {}, /*blind=*/true, &blind_set);
    const auto t1 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(bl.built);
    BOOST_CHECK(bl.honest_self_check);
    BOOST_CHECK_EQUAL(bl.columns, CKD_CHAIN_WIDTH);  // 7205 (no extra trace column needed)
    BOOST_CHECK_EQUAL(bl.rows, CKD_CHAIN_LENGTH);    // 1024
    BOOST_CHECK_LT(bl.constraint_poly_degree, CKD_CHAIN_FRI_DEGREE_BOUND); // deg(Q) < 8192
    BOOST_REQUIRE(!bl.proof.empty());

    const auto tv0 = std::chrono::steady_clock::now();
    const bool blinded_verifies = MonoComposite5StepChainStarkVerify_TESTONLY(bl.proof, f.bind);
    const auto tv1 = std::chrono::steady_clock::now();
    BOOST_CHECK(blinded_verifies);

    // The blinding masks EVERY committed column [0, 7205) with zero skips.
    BOOST_CHECK_EQUAL(blind_set.size(), static_cast<size_t>(CKD_CHAIN_WIDTH));
    std::sort(blind_set.begin(), blind_set.end());
    bool all_present = (blind_set.size() == CKD_CHAIN_WIDTH);
    for (uint32_t c = 0; c < CKD_CHAIN_WIDTH && all_present; ++c) if (blind_set[c] != c) all_present = false;
    BOOST_CHECK_MESSAGE(all_present, "blind set must be exactly [0, 7205) with zero skips");

    // Unblinded baseline (R == 0, r_c == 0) must still verify with identical proof size.
    const MonoComposite5StepChainStark unb = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        /*splice_boundary=*/-1, {}, {}, /*blind=*/false);
    BOOST_REQUIRE(unb.built);
    BOOST_CHECK(MonoComposite5StepChainStarkVerify_TESTONLY(unb.proof, f.bind));
    BOOST_CHECK_EQUAL(bl.proof.size(), unb.proof.size());

    const double prove_s = std::chrono::duration<double>(t1 - t0).count();
    const double verify_ms = std::chrono::duration<double, std::milli>(tv1 - tv0).count();
    BOOST_TEST_MESSAGE("chain5 perfect-ZK round-trip: W=" << bl.columns << " N=" << bl.rows
                       << " deg(Q)=" << bl.constraint_poly_degree << " (<" << CKD_CHAIN_FRI_DEGREE_BOUND << ")"
                       << " proof_bytes=" << bl.proof_bytes
                       << " prove=" << prove_s << "s verify=" << verify_ms << "ms");
}

BOOST_AUTO_TEST_CASE(m2c1b_chain5_perfect_zk_algebraic_proof)
{
    using QSAVE::stark::Fp;
    using QSAVE::seedproof::ckdair::CompChainOodQueryPoints;
    Chain5Fixture f;
    BOOST_REQUIRE(BuildChain5Fixture(f));

    const MonoComposite5StepChainStark bl = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        -1, {}, {}, /*blind=*/true);
    const MonoComposite5StepChainStark unb = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        -1, {}, {}, /*blind=*/false);
    BOOST_REQUIRE(bl.built && unb.built);
    BOOST_REQUIRE(MonoComposite5StepChainStarkVerify_TESTONLY(bl.proof, f.bind));
    BOOST_REQUIRE(MonoComposite5StepChainStarkVerify_TESTONLY(unb.proof, f.bind));

    CompChainOodQueryPoints bp, up;
    BOOST_REQUIRE(CompChainOodQueryPoints_TESTONLY(bl.proof, f.bind, bp));
    BOOST_REQUIRE(CompChainOodQueryPoints_TESTONLY(unb.proof, f.bind, up));
    BOOST_REQUIRE_EQUAL(bp.query_indices.size(), static_cast<size_t>(CKD_NUM_QUERIES)); // 27
    BOOST_REQUIRE_EQUAL(bp.fri_layers, 9u);
    BOOST_REQUIRE_EQUAL(bp.final_len, 16u);

    // ---- PART A: Perfect algebraic absorption of Trace + OOD + Nonlinear Constraint Q(x_i). ----
    // Construct S = {z, z_g} U {x_i} U {g * x_i} (deduplicated).
    const uint32_t B = CKD_BLIND_DEGREE; // 64
    const uint32_t Bp1 = B + 1;          // 65
    const uint32_t N = CKD_CHAIN_LENGTH; // 1024
    auto ZH = [&](const Fp& x) { return x.Pow(N) - Fp::One(); };
    std::vector<Fp> S;
    auto add_unique = [&](const Fp& p) {
        for (const Fp& existing : S) if (existing == p) return;
        S.push_back(p);
    };
    add_unique(bp.z);
    add_unique(bp.z_g);
    for (uint64_t idx : bp.query_indices) {
        const Fp x = bp.coset_shift * bp.g_lde.Pow(idx);
        add_unique(x);
        add_unique(x * bp.omega_trace); // shifted point g*x_i read by transition constraints in Q(x_i)
    }
    BOOST_CHECK_LE(S.size(), static_cast<size_t>(Bp1)); // |S| <= 56 <= 65
    bool zh_nonzero = true;
    for (const Fp& p : S) if (ZH(p).IsZero()) zh_nonzero = false;
    BOOST_CHECK_MESSAGE(zh_nonzero, "Z_H(p) must be nonzero for every point in S");

    // Build the |S| x (B+1) masking matrix M[j][k] = Z_H(p_j) * p_j^k and verify FULL ROW RANK == |S|.
    std::vector<std::vector<Fp>> M(S.size(), std::vector<Fp>(Bp1));
    for (size_t j = 0; j < S.size(); ++j) {
        const Fp zh = ZH(S[j]);
        Fp pow = Fp::One();
        for (uint32_t k = 0; k < Bp1; ++k) {
            M[j][k] = zh * pow;
            pow = pow * S[j];
        }
    }
    const size_t rank_S = GaussRank(M);
    BOOST_CHECK_EQUAL(rank_S, S.size()); // EXACT FULL ROW RANK -> (M_c(p))_{p in S} is perfectly uniform

    // ---- PART B: Perfect algebraic absorption of FRI + Final Poly via R(X) of degree < 8192. ----
    // 1. Measured deg(Q) < 8192 => deg(DEEP_real) = max(N+B-1, deg(Q)-1) < 8192 = deg_bound(R).
    const uint32_t deep_real_deg_bound = std::max(N + B - 1, bl.constraint_poly_degree > 0 ? bl.constraint_poly_degree - 1 : 0u);
    BOOST_CHECK_LT(deep_real_deg_bound, CKD_CHAIN_FRI_DEGREE_BOUND);
    BOOST_CHECK(!bp.delta.IsZero());

    // 2. Contrast with unblinded baseline: unblinded R(x_i) == 0 everywhere; blinded R(x_i) nonzero.
    size_t unb_zero_rand = 0, bl_nonzero_rand = 0;
    for (size_t q = 0; q < bp.rand_vals.size(); ++q) {
        if (up.rand_vals[q].IsZero()) ++unb_zero_rand;
        if (!bp.rand_vals[q].IsZero()) ++bl_nonzero_rand;
    }
    BOOST_CHECK_EQUAL(unb_zero_rand, bp.rand_vals.size());
    BOOST_CHECK_EQUAL(bl_nonzero_rand, bp.rand_vals.size());

    // 3. Blinded fri_final_coeffs differ completely from unblinded fri_final_coeffs (masked by delta*R^(9)).
    size_t final_diff = 0;
    for (size_t i = 0; i < bp.fri_final_coeffs.size(); ++i) {
        if (bp.fri_final_coeffs[i] != up.fri_final_coeffs[i]) ++final_diff;
    }
    BOOST_CHECK_EQUAL(final_diff, bp.fri_final_coeffs.size());

    // 4. Verify FRI-fold consistency holds on real openings of the blinded proof.
    const Fp two_inv = Fp::FromRaw(Fp::TWO_INV_RAW);
    bool fold_ok = true;
    for (size_t q = 0; q < bp.query_indices.size(); ++q) {
        uint64_t fri_idx = bp.query_indices[q], fri_domain = bp.lde_size;
        Fp cur_shift = bp.coset_shift, cur_g = bp.g_lde;
        for (uint32_t layer = 0; layer < bp.fri_layers; ++layer) {
            const uint64_t half = fri_domain / 2;
            const Fp v = bp.fri_vals[q][layer], s = bp.fri_sibs[q][layer];
            const Fp fx = (fri_idx < half) ? v : s;
            const Fp fnx = (fri_idx < half) ? s : v;
            const uint64_t small_idx = fri_idx % half;
            const Fp x = cur_shift * cur_g.Pow(small_idx);
            const Fp folded = (fx + fnx) * two_inv + bp.fri_alphas[layer] * ((fx - fnx) * two_inv * x.Inv());
            Fp expect_next;
            if (layer + 1 < bp.fri_layers) {
                expect_next = bp.fri_vals[q][layer + 1];
            } else {
                const Fp xf = (cur_g * cur_g).Pow(small_idx);
                Fp acc = Fp::Zero();
                for (size_t i = bp.fri_final_coeffs.size(); i-- > 0;) acc = acc * xf + bp.fri_final_coeffs[i];
                expect_next = acc;
            }
            if (folded != expect_next) fold_ok = false;
            fri_idx = small_idx; fri_domain = half; cur_shift = cur_shift * cur_shift; cur_g = cur_g * cur_g;
        }
    }
    BOOST_CHECK(fold_ok);

    BOOST_TEST_MESSAGE("chain5 perfect-ZK algebraic proof: |S|=" << S.size() << " <= B+1=" << Bp1
                       << ", rank(M_S)=" << rank_S << "/" << S.size() << " (FULL)"
                       << ", deg(DEEP_real)<=" << deep_real_deg_bound << " < D_FRI=" << CKD_CHAIN_FRI_DEGREE_BOUND
                       << ", blinded R(x_i) nonzero=" << bl_nonzero_rand << "/27"
                       << ", fri_final masked=" << final_diff << "/16, fold_ok=" << fold_ok);
}

BOOST_AUTO_TEST_CASE(m2c1b_chain5_rand_tamper_reject)
{
    Chain5Fixture f;
    BOOST_REQUIRE(BuildChain5Fixture(f));

    // Negative 1 (Soundness of FRI randomizer): inject X^8192 into R(X) so deg(R) == 8192 >= D_FRI.
    // The honest prover builds the proof, and FRI MUST reject the non-low-degree randomizer.
    const MonoComposite5StepChainStark bad_deg = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4,
        -1, {}, {}, /*blind=*/true, nullptr, -1, 0, 0, 0, /*tamper_rand_degree=*/true);
    BOOST_REQUIRE(bad_deg.built);
    const bool bad_deg_rejected = !MonoComposite5StepChainStarkVerify_TESTONLY(bad_deg.proof, f.bind);
    BOOST_CHECK_MESSAGE(bad_deg_rejected, "high-degree FRI randomizer (deg == 8192) must be rejected by FRI");

    // Honest baseline for serialized-byte tamper negatives.
    const MonoComposite5StepChainStark good = MonoComposite5StepChainStarkProve_TESTONLY(
        f.seed, f.bind, f.i0, f.k1, f.c1, f.i1, f.k2, f.c2, f.i2, f.k3, f.c3, f.i3, f.k4, f.c4, f.i4);
    BOOST_REQUIRE(good.built);
    BOOST_REQUIRE(MonoComposite5StepChainStarkVerify_TESTONLY(good.proof, f.bind));

    // Compute exact byte offsets inside the serialized v2 proof:
    // header: 4(magic)+1(ver)+5*4+8(grinding)+2(seed_len)+4(idx0)+64(il0/ir0)+4*(4+128)(bands1..4) = 631
    // commitments: 2*32(trace+constraint) = 64
    // ood: (2*7205 + 1)*8 = 115288
    // fri_roots: 9*32 = 288
    // fri_final: 16*8 = 128
    // query 0: 7205*8(trace_vals) + 17*32(trace_path) + 8(constraint_val) + 8(rand_val) + ...
    const size_t off_fri_final = 631 + 64 + (2 * CKD_CHAIN_WIDTH + 1) * 8 + 9 * 32;
    const size_t off_q0_constraint = off_fri_final + 16 * 8 + CKD_CHAIN_WIDTH * 8 + 17 * 32;
    const size_t off_q0_rand = off_q0_constraint + 8;
    BOOST_REQUIRE_LT(off_q0_rand + 8, good.proof.size());

    // Negative 2: flip a bit in query 0's rand_value -> constraint_tree Merkle check rejects.
    {
        std::vector<unsigned char> p = good.proof;
        p[off_q0_rand] ^= 0x01;
        BOOST_CHECK_MESSAGE(!MonoComposite5StepChainStarkVerify_TESTONLY(p, f.bind),
                            "tampered query rand_value must be rejected");
    }
    // Negative 3: flip a bit in query 0's constraint_value -> constraint_tree Merkle check rejects.
    {
        std::vector<unsigned char> p = good.proof;
        p[off_q0_constraint] ^= 0x01;
        BOOST_CHECK_MESSAGE(!MonoComposite5StepChainStarkVerify_TESTONLY(p, f.bind),
                            "tampered query constraint_value must be rejected");
    }
    // Negative 4: flip a bit in fri_final_coeffs -> FRI final-poly / transcript check rejects.
    {
        std::vector<unsigned char> p = good.proof;
        p[off_fri_final] ^= 0x01;
        BOOST_CHECK_MESSAGE(!MonoComposite5StepChainStarkVerify_TESTONLY(p, f.bind),
                            "tampered fri_final_coeffs must be rejected");
    }

    BOOST_TEST_MESSAGE("chain5 perfect-ZK tamper negatives: high_deg_rand_rejected=" << bad_deg_rejected
                       << ", rand_val/constraint_val/fri_final byte-flips all rejected");
}

// ---------------------------------------------------------------------------
// The MONOLITHIC 5-STEP COMPOSITE (native-green). Folds the whole wallet
// path m/84'/0'/0'/0/0 into ONE composite and enforces ALL FOUR inter-step C_k
// boundaries as IN-CIRCUIT register-equalities + the step0 C_seed anti-splice
// IN-CIRCUIT — across the three step-type transitions (Hardened->DeeperHardened,
// DeeperHardened->NonHardened, NonHardened->NonHardened). PURE COMPOSITION per
// boundary: every register is already exposed by an existing both-ends live-wire; NO
// constraint is added to the per-step AIRs. Endpoint reaches the wallet leaf 8d98d2f7.. /
// leaf C_k 58ffae3f.. (byte-stable). The leaf-handoff register-equality into the
// leaf-binding is DEFERRED (honest-stop): the leaf's k*G key register is not exposed
// at the composition layer.
// ---------------------------------------------------------------------------
namespace {
// Independent clean-room leaf + leaf C_k (mirrors the a4d chain-verifier fixture).
constexpr const char* kM1FullLeafPriv = "8d98d2f794f9935b7fb57e18dfe8d9ae34149a58835c299f219ac5fa0bac739a";
constexpr const char* kM1FullLeafCk   = "58ffae3f32806b856c720731e9f828a69d7aeadbba6ede44746e25dc29adf7bc";
constexpr const char* kM1FullCseedTV1 = "bf9f6543bf0eb41d2aaf681b9b6d47238706f82101e2cd19afd26f59d02981f2";
} // namespace

BOOST_AUTO_TEST_CASE(m1_full_monolithic_5step_native_green)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto seed = Hex(kSeedV1);
    const auto bind = Bind();
    const uint32_t H  = 0x80000000u;        // 0'
    const uint32_t H84 = 0x80000000u | 84u; // 84'
    const uint32_t S  = 0u;                  // 0

    // Fixture (libsecp / DeriveBip32Path): the WITNESSED parent of each deeper step.
    std::vector<unsigned char> k1, c1; // m/84'
    std::vector<unsigned char> k2, c2; // m/84'/0'
    std::vector<unsigned char> k3, c3; // m/84'/0'/0'
    std::vector<unsigned char> k4, c4; // m/84'/0'/0'/0
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, k1, c1));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}}, k2, c2));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}, {0u, true}}, k3, c3));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}, {0u, true}, {0u, false}}, k4, c4));

    // ---- POSITIVE: the honest 5-step composite is NATIVE-GREEN with ALL FOUR
    //      boundaries enforced IN-CIRCUIT (register-equality) + the C_seed anti-splice. ----
    const Monolithic5StepResult r = SelfCheckMonolithic5StepFull_TESTONLY(
        seed, bind, H84, k1, c1, H, k2, c2, H, k3, c3, S, k4, c4, S);
    BOOST_REQUIRE(r.built);
    // per-step OWN validity
    BOOST_CHECK(r.s0_trace_ok); BOOST_CHECK(r.s1_trace_ok); BOOST_CHECK(r.s2_trace_ok);
    BOOST_CHECK(r.s3_trace_ok); BOOST_CHECK(r.s4_trace_ok);
    // every participating C_k end live-wire bound
    BOOST_CHECK(r.s0_parent_bound); BOOST_CHECK(r.s0_child_bound);
    BOOST_CHECK(r.s1_parent_bound); BOOST_CHECK(r.s1_child_bound);
    BOOST_CHECK(r.s2_parent_bound); BOOST_CHECK(r.s2_child_bound);
    BOOST_CHECK(r.s3_parent_bound); BOOST_CHECK(r.s3_child_bound);
    BOOST_CHECK(r.s4_parent_bound); BOOST_CHECK(r.s4_child_bound);
    // the step0 C_seed anti-splice (in-circuit live-wire to the b1 seed words)
    BOOST_CHECK(r.cseed_ok);
    // THE FOUR IN-CIRCUIT BOUNDARIES
    BOOST_CHECK(r.boundary_b0); // step0.COL_C2_KI == step1.COL_KPAR (Hardened->DeeperHardened, cross-row)
    BOOST_CHECK(r.boundary_b1); // step1.COL_C2_KI == step2.COL_KPAR (the 2-step composite's pattern)
    BOOST_CHECK(r.boundary_b2); // step2.COL_C2_KI == step3.COL_KPAR (DeeperHardened->NonHardened)
    BOOST_CHECK(r.boundary_b3); // step3.COL_C2_KI == step4.COL_KPAR (NonHardened->NonHardened)
    BOOST_CHECK(r.composite_ok); // AND of all -> composite NATIVE GREEN

    // Boundary shared keys == the derived intermediates (each parent-side step's own key).
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.boundary_key_b0.begin(), r.boundary_key_b0.end())), ToHex(k1));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.boundary_key_b1.begin(), r.boundary_key_b1.end())), ToHex(k2));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.boundary_key_b2.begin(), r.boundary_key_b2.end())), ToHex(k3));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.boundary_key_b3.begin(), r.boundary_key_b3.end())), ToHex(k4));

    // MEASUREMENT-ONLY journals — BYTE-STABLE against the segment values.
    auto A2V = [](const std::array<unsigned char, 32>& a) {
        return std::vector<unsigned char>(a.begin(), a.end());
    };
    //  seed anchor C_k(master) == ComputeCk(e8f32e72..)
    const auto ck_master = ComputeCk(Hex(kMasterIL));
    BOOST_CHECK_EQUAL(ToHex(A2V(r.seed_ck)), ToHex(A2V(ck_master)));
    //  C_seed(TV1) == bf9f6543..
    BOOST_CHECK_EQUAL(ToHex(A2V(r.c_seed)), std::string(kM1FullCseedTV1));
    BOOST_CHECK_EQUAL(r.seed_len, 16U);
    //  ENDPOINT: the wallet leaf m/84'/0'/0'/0/0 == 8d98d2f7.. and its C_k == 58ffae3f..
    const auto ck_leaf = ComputeCk(Hex(kM1FullLeafPriv));
    BOOST_CHECK_EQUAL(ToHex(A2V(r.leaf_priv)), std::string(kM1FullLeafPriv));
    BOOST_CHECK_EQUAL(ToHex(A2V(r.leaf_ck)), std::string(kM1FullLeafCk));
    BOOST_CHECK_EQUAL(ToHex(A2V(r.leaf_ck)), ToHex(A2V(ck_leaf)));

    // LEAF-HANDOFF register-equality is DEFERRED (honest-stop; flagged, not a failure).
    BOOST_CHECK(!r.leaf_handoff_in_circuit);

    // Dispatch guards: wrong top-bit on any index -> not built (fail-closed).
    BOOST_CHECK(!SelfCheckMonolithic5StepFull_TESTONLY(seed, bind, 1u, k1, c1, H, k2, c2, H, k3, c3, S, k4, c4, S).built); // step0 not hardened
    BOOST_CHECK(!SelfCheckMonolithic5StepFull_TESTONLY(seed, bind, H84, k1, c1, H, k2, c2, H, k3, c3, H, k4, c4, S).built); // step3 hardened

    BOOST_TEST_MESSAGE("5-step monolithic composite: composite_ok=" << r.composite_ok
                       << " b0=" << r.boundary_b0 << " b1=" << r.boundary_b1
                       << " b2=" << r.boundary_b2 << " b3=" << r.boundary_b3
                       << " cseed=" << r.cseed_ok
                       << " leaf=" << ToHex(std::vector<unsigned char>(r.leaf_priv.begin(), r.leaf_priv.end()))
                       << " leaf_ck=" << ToHex(std::vector<unsigned char>(r.leaf_ck.begin(), r.leaf_ck.end())));
}

// ---------------------------------------------------------------------------
// 5-STEP COMPOSITE SPLICE COVERAGE — each of the FOUR boundaries' decoupled splice REJECTS,
// isolated, PLUS the MINIMAL-DIFFERENCE splice (single-lane delta + high-low-half
// swap) rejects at every boundary. This proves each in-circuit register-equality is
// ENFORCED (the positive alone cannot) AND that the cross-LAYOUT lane mapping catches
// 1-lane differences, not only wholly-different scalars.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m1_full_monolithic_5step_splice_and_minimal_diff_reject)
{
    const auto seed = Hex(kSeedV1);
    const auto bind = Bind();
    const uint32_t H  = 0x80000000u;
    const uint32_t H84 = 0x80000000u | 84u;
    const uint32_t S  = 0u;

    std::vector<unsigned char> k1, c1, k2, c2, k3, c3, k4, c4;
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}}, k1, c1));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}}, k2, c2));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}, {0u, true}}, k3, c3));
    BOOST_REQUIRE(DerivePath(seed, {{84u, true}, {0u, true}, {0u, true}, {0u, false}}, k4, c4));

    // For each boundary, a DECOUPLED parent = a DIFFERENT valid derived (k,c) pair
    // (self-consistent, != the honest parent of that boundary's parent-side step).
    //   b0 parent-side step1 (honest m/84')      -> wrong = m/84'/0'
    //   b1 parent-side step2 (honest m/84'/0')    -> wrong = m/84'
    //   b2 parent-side step3 (honest m/84'/0'/0')  -> wrong = m/84'/0'
    //   b3 parent-side step4 (honest m/84'/0'/0'/0) -> wrong = m/84'/0'/0'
    const std::vector<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> wrong{
        {k2, c2}, {k1, c1}, {k2, c2}, {k3, c3}};

    for (uint32_t bi = 0; bi < 4; ++bi) {
        // DECOUPLED-PARENT splice: boundary bi rejects in isolation.
        BOOST_CHECK_MESSAGE(
            Monolithic5StepBoundarySpliceRejected_TESTONLY(
                seed, bind, H84, k1, c1, H, k2, c2, H, k3, c3, S, k4, c4, S,
                bi, wrong[bi].first, wrong[bi].second),
            "boundary " << bi << " decoupled-parent splice must reject in isolation");

        // MINIMAL-DIFFERENCE splice: single-lane delta (both layouts) + high-low-half swap reject.
        BOOST_CHECK_MESSAGE(
            Monolithic5StepMinimalDiffSpliceRejected_TESTONLY(
                seed, bind, H84, k1, c1, H, k2, c2, H, k3, c3, S, k4, c4, S, bi),
            "boundary " << bi << " minimal-difference splice must reject");
    }

    BOOST_TEST_MESSAGE("5-step composite splice coverage: all 4 boundaries reject decoupled + minimal-difference splices");
}

// ---------------------------------------------------------------------------
// The HARDENED-path BOTH-ENDS C_k journal over the hardened step (master -> m/0').
// PARENT end: C_k over the hardened k_par register (master I_L = e8f32e72..) —
// chains the step BACK to the master / the HKDF derivation. CHILD end: C_k over COL_C2_KI (the m/0'
// child k_i = edb2e14f..) — chains the step FORWARD into the non-hardened step; C_k_child is the
// seg-1/seg-2 chain link cb58b41a.. Reuses CkGadgetOverScalar
// verbatim, input-bound to the LIVE derivation wires at BOTH ends.
// ---------------------------------------------------------------------------
namespace {
// ComputeCk(m/0' k_i) — byte-identical to the seg-1/seg-2 C_k (a4c2_verifier kCk).
constexpr const char* kCkChild = "cb58b41a2541b6d4033973a7982d7d391ea577406e0bc7a8211c1fe9419dcf6e";
} // namespace

BOOST_AUTO_TEST_CASE(a4d_hardened_ck_both_ends_native_green)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    const HardenedCkEndsResult r = SelfCheckHardenedCkEnds_TESTONLY(seed, bind, kHardIndex);
    BOOST_REQUIRE(r.built);
    // the hardened derivation is STILL native-green (the C_k gadgets are decoupled
    // sub-traces bound to the live wires; no existing constraint changed).
    BOOST_CHECK(r.sha_check_passed);

    // PARENT end: C_k over the LIVE k_par (master I_L) register COL_KPAR.
    BOOST_CHECK(r.p_rounds_ok);
    BOOST_CHECK(r.p_input_bound);   // row-0 rate lanes == pack8_BE(COL_KPAR @ ROW_CHILD)
    BOOST_CHECK(r.p_output_bound);
    BOOST_CHECK(r.p_matches_ref);   // journal C_k_parent == ComputeCk(k_par)
    // CHILD end: C_k over the LIVE child OUTPUT register COL_C2_KI (k_i).
    BOOST_CHECK(r.c_rounds_ok);
    BOOST_CHECK(r.c_input_bound);   // row-0 rate lanes == pack8_BE(COL_C2_KI @ ROW_CHILD)
    BOOST_CHECK(r.c_output_bound);
    BOOST_CHECK(r.c_matches_ref);   // journal C_k_child == ComputeCk(k_i)

    // the in-trace registers are the BIP32 TV1 master and its m/0' child.
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.k_par.begin(), r.k_par.end())), kMasterIL);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.child_ki.begin(), r.child_ki.end())), kChildKi);

    // CHILD C_k == cb58b41a.. == the seg-1/seg-2 chain link == ComputeCk(m/0' key).
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_child.begin(), r.ck_child.end())), kCkChild);
    const std::array<unsigned char, 32> ckc = ComputeCk(Hex(kChildKi));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_child.begin(), r.ck_child.end())),
                      ToHex(std::vector<unsigned char>(ckc.begin(), ckc.end())));
    // PARENT C_k == ComputeCk(master I_L) (also == what the HKDF derivation's master output commits).
    const std::array<unsigned char, 32> ckp = ComputeCk(Hex(kMasterIL));
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.ck_parent.begin(), r.ck_parent.end())),
                      ToHex(std::vector<unsigned char>(ckp.begin(), ckp.end())));
    // the two ends commit DIFFERENT scalars -> DIFFERENT C_k (distinct chain endpoints).
    BOOST_CHECK(r.ck_parent != r.ck_child);
}

BOOST_AUTO_TEST_CASE(a4d_hardened_ck_both_ends_negatives)
{
    using namespace QSAVE::seedproof::eccomplete;
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    const HardenedCkEndsResult r = SelfCheckHardenedCkEnds_TESTONLY(seed, bind, kHardIndex);
    BOOST_REQUIRE(r.built && r.sha_check_passed);
    const auto kpar = Hex(kMasterIL);  // the hardened parent (master I_L)
    const auto kchild = Hex(kChildKi); // the hardened child output k_i

    // (1) RECOMPOSITION-SLACK, PARENT end: a C_k committing a scalar != the bound
    //     k_par register (here the CHILD key) -> the gadget's input-binding
    //     REJECTS the commit != bind mismatch.
    BOOST_CHECK(!CkGadgetOverScalar(/*commit=*/kchild, /*bind=*/kpar).input_bound);
    BOOST_CHECK(CkGadgetOverScalar(kpar, kpar).input_bound); // honest control
    // (2) RECOMPOSITION-SLACK, CHILD end: commit the PARENT key against COL_C2_KI.
    BOOST_CHECK(!CkGadgetOverScalar(/*commit=*/kpar, /*bind=*/kchild).input_bound);
    BOOST_CHECK(CkGadgetOverScalar(kchild, kchild).input_bound); // honest control

    // (3) LIVE-WIRE (the #1 attack): a wrong scalar that is INTERNALLY consistent
    //     (commit == bind, so the gadget's own input_bound is TRUE — a "free
    //     parallel input") is REJECTED by the LIVE-WIRE binding to BOTH derivation
    //     registers (COL_KPAR and COL_C2_KI). kSeg2Cpar differs from both k_par/k_i.
    BOOST_CHECK(HardenedCkWrongScalarRejected_TESTONLY(seed, bind, kHardIndex, Hex(kSeg2Cpar)));

    // (4) TAMPERED journal C_k (either end): a flipped C_k != ComputeCk(register
    //     scalar) -> ck_matches_ref / the Poseidon-output binding REJECT.
    auto tampered_c = r.ck_child;  tampered_c[0] ^= 0x01;
    BOOST_CHECK(tampered_c != ComputeCk(kchild));
    auto tampered_p = r.ck_parent; tampered_p[0] ^= 0x01;
    BOOST_CHECK(tampered_p != ComputeCk(kpar));
}

// ---------------------------------------------------------------------------
// SEED<->AUTHORITY BINDING (clause-2 half) — the in-circuit C_seed gadget over
// ckd_air's b1 PRIVATE wallet-seed block. Reproduces the standalone reference
// ComputeCseed(TV1 000102..0f, 16B) == bf9f6543.., over a Poseidon sponge
// architected as the FIRST BLOCK (single permutation for TV1), bound to the LIVE b1
// seed message words the master HMAC consumes. Additive: the hardened derivation is
// STILL native-green; the C_seed sub-trace is a decoupled block.
// ---------------------------------------------------------------------------
namespace {
// ComputeCseed(TV1 16-byte seed) — locked in qsave_cseed_tests.cpp.
constexpr const char* kCseedTV1 = "bf9f6543bf0eb41d2aaf681b9b6d47238706f82101e2cd19afd26f59d02981f2";
} // namespace

BOOST_AUTO_TEST_CASE(a4e_cseed_over_b1_native_green)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1); // 16-byte BIP32 TV1 seed

    const CseedB1Result r = SelfCheckCseedOverB1_TESTONLY(seed, bind, kHardIndex);
    BOOST_REQUIRE(r.built);
    // the hardened derivation is STILL native-green (C_seed is a decoupled sub-trace
    // bound to the live b1 wires; no existing constraint changed).
    BOOST_CHECK(r.sha_check_passed);

    // SINGLE-BLOCK for the 16B fixture: input = [tag, Fp(16), 4 lanes] = 6 elements,
    // one Poseidon permutation.
    BOOST_CHECK_EQUAL(r.seed_len, 16U);
    BOOST_CHECK_EQUAL(r.num_input_elems, 6U);
    BOOST_CHECK_EQUAL(r.num_blocks, 1U);

    // the C_seed gadget: rounds, sponge absorption, output boundary, live-wire seed
    // binding, length tie, and ground-truth reference all hold.
    BOOST_CHECK(r.rounds_ok);        // in-circuit Poseidon rounds + inter-block absorption
    BOOST_CHECK(r.input_bound);      // seed lanes == the LIVE b1 message words (bytes [0..16))
    BOOST_CHECK(r.length_tie);       // Fp(seed_len) lane == b1's sha-pad length word M15
    BOOST_CHECK(r.output_bound);     // output STATE[0..3] == fp4(journal C_seed)
    BOOST_CHECK(r.cseed_matches_ref);// journal C_seed == ComputeCseed(wallet_seed)

    // journal C_seed == bf9f6543.. == ComputeCseed(TV1) (the shared clause-1/clause-2
    // commitment).
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.cseed.begin(), r.cseed.end())), kCseedTV1);
    unsigned char ref[32];
    QSAVE::seedproof::ComputeCseed(seed, ref);
    BOOST_CHECK_EQUAL(ToHex(std::vector<unsigned char>(r.cseed.begin(), r.cseed.end())),
                      ToHex(std::vector<unsigned char>(ref, ref + 32)));
}

BOOST_AUTO_TEST_CASE(a4e_cseed_negatives)
{
    const auto bind = Bind();
    const auto seed = Hex(kSeedV1);

    const CseedB1Result r = SelfCheckCseedOverB1_TESTONLY(seed, bind, kHardIndex);
    BOOST_REQUIRE(r.built && r.sha_check_passed);

    // (1) LIVE-WIRE (the #1 attack): a C_seed input over a WRONG seed of the SAME
    //     length is INTERNALLY consistent (its own sub-trace + PoseidonHash cross-lock
    //     pass, and the length tie still holds), yet the LIVE-WIRE binding to the b1
    //     seed message words REJECTS it — the seed lanes are the discriminator.
    std::vector<unsigned char> wrong = seed;
    wrong[0] ^= 0x01; // still 16 bytes, differs from the derived seed
    BOOST_CHECK(CseedWrongSeedRejected_TESTONLY(seed, bind, kHardIndex, wrong));

    // (2) ZERO-PAD != SHA-PAD: copying b1's 0x80 sha-pad byte into a seed lane makes
    //     C_seed DIVERGE from ComputeCseed, at BOTH an extra-lane leak (TV1) and a
    //     contaminated final PARTIAL lane (a non-word-aligned seed). The gadget reads
    //     b1 bytes [0..seed_len) ONLY, so the honest path never triggers this.
    BOOST_CHECK(CseedPadLeakCaught_TESTONLY());

    // (3) TAMPERED journal C_seed: a flipped C_seed != ComputeCseed(seed) -> the
    //     output-boundary / ck_matches_ref checks REJECT.
    auto tampered = r.cseed; tampered[0] ^= 0x01;
    unsigned char ref[32];
    QSAVE::seedproof::ComputeCseed(seed, ref);
    BOOST_CHECK(std::memcmp(tampered.data(), ref, 32) != 0);
}

BOOST_AUTO_TEST_SUITE_END()
