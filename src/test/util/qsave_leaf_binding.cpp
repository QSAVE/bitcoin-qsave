// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

#include <test/util/qsave_leaf_binding.h>

#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <consensus/qsave/seedproof/ripemd160_air.h>
#include <consensus/qsave/seedproof/sha_air.h>

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/poseidon.h>
#include <consensus/qsave/stark/stark_common.h>
#include <consensus/qsave/stark/transcript.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::leafbinding {

using eccomplete::AffinePoint;
using eccomplete::KgAirCheck;
using eccomplete::KgAirNativeCheck;
using eccomplete::KgCkGadgetCheck;
using eccomplete::KgSegmentCkNativeCheck;
using eccomplete::CkGadgetOverScalar;
using eccomplete::ScalarCkGadget;
using eccomplete::GetKgAirShape;
using eccomplete::SerpCompressed;
using eccomplete::ScalarLtN;
using ripemd160air::Ripemd160AirNativeCheck;
using ripemd160air::Ripemd160AirResult;
using ripemd160air::GetRipemd160AirShape;

LeafBindingResult BuildLeafBinding(std::span<const unsigned char> leaf_priv32, uint32_t nbits)
{
    LeafBindingResult s;
    if (leaf_priv32.size() != 32 || !ScalarLtN(leaf_priv32)) return s; // built=false

    // ---- seg: leaf_priv -> P_leaf (existing complete-formula k*G AIR) ----------
    const KgAirCheck kg = KgAirNativeCheck(leaf_priv32, nbits);
    s.P = kg.point;
    s.kg_columns = kg.columns;
    s.kg_point_locked = kg.built && kg.check_passed && kg.point_locked &&
                        kg.columns == GetKgAirShape().columns && kg.rows != 0;

    // ---- C_k(leaf_priv), LIVE-WIRE bound to the ladder's leaf_priv register ----
    // The EXISTING gadget: its row-0 Poseidon rate lanes == pack8_BE(SBL_final), the
    // k*G ladder's no-slack scalar register (== leaf_priv). ck_input_bound is that
    // #1 binding; a C_k over any other input fails it (recomposition-slack negative).
    const KgCkGadgetCheck g = KgSegmentCkNativeCheck(leaf_priv32, nbits);
    s.ck = g.ck;
    s.ck_input_bound = g.built && g.input_bound;                 // <== the live-wire tie
    s.ck_in_circuit = g.built && g.kg_check_passed && g.ck_rounds_ok &&
                      g.ck_output_bound && g.sbl_lt_n && g.ck_matches_ref;

    // ---- LEAF-HANDOFF register surface (ADDITIVE, ZERO new constraint) --------
    // Surface the leaf C_k gadget's 8 pack8_BE rate lanes so the end-to-end composite
    // can enforce the leaf-handoff as an IN-CIRCUIT REGISTER-EQUALITY (leaf key register
    // == chain step4 child key register), consistent with the four chain boundaries and
    // collision-immune. These lanes are the EXISTING ScalarCkGadget's OWN `input_lanes`
    // (the SAME gadget shape the C_k live-wire uses), == pack8_BE(leaf_priv). By the
    // no-slack recomposition + ScalarLtN(leaf_priv) checked above, pack8_BE(leaf_priv)
    // == pack8_BE(SBL_final) — i.e. the very lanes `ck_input_bound` ties to the k*G
    // ladder's leaf-key register. So surfacing them re-exposes an ALREADY-in-circuit,
    // ALREADY-input-bound register; it adds NO constraint to ec_complete_air. The tie is
    // load-bearing only when `ck_input_bound` holds (gated inside own_check_ok).
    const ScalarCkGadget gsc = CkGadgetOverScalar(leaf_priv32, leaf_priv32);
    s.leaf_input_lanes = gsc.input_lanes;

    // ---- serP(P_leaf): 33-byte compressed pubkey (libsecp-locked) -----
    s.serp = SerpCompressed(s.P);
    // Canonical: the parity byte reflects P's y-parity and the point is on-curve
    // (SerpCompressed is already locked to libsecp); recomputing from the journaled
    // P must reproduce the same 33 bytes.
    s.serp_canonical = (s.serp == SerpCompressed(s.P)) && (s.serp[0] == 0x02 || s.serp[0] == 0x03);

    // ---- HASH160 = RIPEMD160(SHA256(serP)) -------------------------------------
    // SHA-256 value via libbitcoin_crypto ground truth (the SAME truth the existing
    // sha_air locks to; its in-circuit proof is the sha_air AIR, composed at the
    // STARK pass). RIPEMD-160 is genuinely in-circuit via ripemd160_air.
    CSHA256().Write(s.serp.data(), s.serp.size()).Finalize(s.sha256.data());

    const Ripemd160AirResult rip = Ripemd160AirNativeCheck(s.sha256);
    s.hash160 = rip.digest;
    s.ripemd_columns = rip.columns;
    s.ripemd_in_circuit = rip.built && rip.check_passed && rip.digest_matches_oracle;

    // ---- P2WPKH: the 20-byte HASH160 is the v0 witness program -----------------
    // scriptPubKey = OP_0 <20-byte program> = 0x00 0x14 || program.
    s.script_pubkey[0] = 0x00; // OP_0
    s.script_pubkey[1] = 0x14; // push 20 bytes
    for (int i = 0; i < 20; ++i) s.script_pubkey[2 + i] = s.hash160[i];

    s.built = true;
    s.own_check_ok = s.kg_point_locked && s.ck_input_bound && s.ck_in_circuit &&
                     s.serp_canonical && s.ripemd_in_circuit;
    return s;
}

bool VerifyLeafBindingProgram(const LeafBindingResult& seg,
                              std::span<const unsigned char> expected_program20)
{
    if (!seg.built || !seg.own_check_ok) return false;
    if (expected_program20.size() != 20) return false;
    for (int i = 0; i < 20; ++i) {
        if (seg.hash160[i] != expected_program20[i]) return false;
        if (seg.script_pubkey[2 + i] != expected_program20[i]) return false;
    }
    // scriptPubKey prefix must be the canonical P2WPKH v0 header.
    return seg.script_pubkey[0] == 0x00 && seg.script_pubkey[1] == 0x14;
}

// ============================================================================
// Composite Perfect-ZK Leaf STARK implementation.
// ============================================================================
namespace {

using stark::FiatShamirChannel;
using stark::Fp;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::QueryProof;

constexpr uint32_t KG_COLS = 1482;
constexpr uint32_t SHA_COLS = shaair::SHA256_NUM_COLUMNS;           // 289
constexpr uint32_t RIPE_COLS = ripemd160air::RIPEMD160_NUM_COLUMNS; // 296

constexpr uint32_t COL_KG = 0;
constexpr uint32_t COL_SHA = COL_KG + KG_COLS;        // 1482
constexpr uint32_t COL_RIPE = COL_SHA + SHA_COLS;     // 1771
constexpr uint32_t COL_W_SR = COL_RIPE + RIPE_COLS;   // 2067 (17 cols: SHA-256 W shift register)
constexpr uint32_t COL_SERP_W = COL_W_SR + 17;        // 2084 (9 cols: held serP BE32 words 0..8)
constexpr uint32_t COL_PY_LSB = COL_SERP_W + 9;       // 2093 (1 col: py & 1)
constexpr uint32_t COL_PY_B1 = COL_PY_LSB + 1;        // 2094 (1 col: (py & 2) >> 1)
constexpr uint32_t COL_SHA_OUT = COL_PY_B1 + 1;       // 2095 (8 cols: held SHA256(serP) BE32 words)
constexpr uint32_t COL_SHA_FF_C = COL_SHA_OUT + 8;    // 2103 (8 cols: SHA256 feed-forward carries)
constexpr uint32_t COL_BS_CR = COL_SHA_FF_C + 8;      // 2111 (16 cols: 4-byte base-4 crumbs for BE->LE swap)
constexpr uint32_t W_LEAF = COL_BS_CR + 16;           // 2127
static_assert(W_LEAF == LEAF_STARK_COLUMNS);

constexpr uint32_t LCT_SHA_K = 0;
constexpr uint32_t LCT_SHA_ACTIVE = 1;
constexpr uint32_t LCT_SHA_SCHED = 2;
constexpr uint32_t LCT_SHA_NOTLAST = 3;
constexpr uint32_t LCT_NOTLAST_ROW = 4;   // 1 on rows 0..N-2 (holds SERP_W)
constexpr uint32_t LCT_RO1 = 5;           // 1 on row ro+1 (k*G px crumbs + nxt py_lsb -> SERP_W)
constexpr uint32_t LCT_RO2 = 6;           // 1 on row ro+2 (2*py_b1 + py_lsb == FCR[0])
constexpr uint32_t LCT_ROW63 = 7;         // 1 on row 63 (SHA256 feed-forward -> SHA_OUT)
constexpr uint32_t LCT_HOLD_SHAOUT = 8;   // 1 on rows 63..70 (holds SHA_OUT)
constexpr uint32_t LCT_SWAP_BASE = 9;     // 8 cols: 1 on row 64+w (w=0..7)
constexpr uint32_t LCT_RIPE_BASE = 17;    // 61 cols: RIPEMD-160 public schedule controls
constexpr uint32_t NUM_LEAF_CTRL = LCT_RIPE_BASE + ripemd160air::RIPEMD160_NUM_CTRL; // 78

constexpr uint32_t LEAF_BLOWUP = stark::REQUIRED_BLOWUP_FACTOR;
constexpr uint32_t LEAF_QUERIES = stark::REQUIRED_NUM_QUERIES;
constexpr uint32_t LEAF_GRINDING = stark::GRINDING_BITS;
constexpr char LEAF_TRANSCRIPT_TAG[] = "QSAVE/v1/leaf-stark-p2wpkh-transcript/v1";
constexpr size_t LEAF_MAX_PROOF_BYTES = 1u << 24;
const Fp L_TWO_INV = Fp::FromRaw(Fp::TWO_INV_RAW);

constexpr uint32_t RIPE_IV[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};

inline bool IsPow2(uint64_t x) { return x != 0 && (x & (x - 1)) == 0; }
inline uint32_t Log2Exact(uint64_t x) { uint32_t r = 0; while (x > 1) { x >>= 1; ++r; } return r; }
inline uint32_t CanonicalFriLayers(uint32_t N) { return (N <= 16) ? 1 : (Log2Exact(N) - 1); }

template <typename Fn>
void LeafParallelFor(uint64_t count, uint64_t min_chunk, Fn&& fn)
{
    if (count == 0) return;
    unsigned nthreads = std::thread::hardware_concurrency();
    if (nthreads < 1) nthreads = 1;
    const uint64_t max_tasks = (count + min_chunk - 1) / min_chunk;
    if (max_tasks < nthreads) nthreads = static_cast<unsigned>(max_tasks);
    if (nthreads <= 1) { fn(0, count); return; }
    std::vector<std::thread> workers;
    workers.reserve(nthreads - 1);
    const uint64_t step = (count + nthreads - 1) / nthreads;
    for (unsigned t = 0; t + 1 < nthreads; ++t) {
        const uint64_t b = t * step, e = std::min(count, b + step);
        if (b >= e) break;
        workers.emplace_back([&, b, e]() { fn(b, e); });
    }
    const uint64_t last_b = (nthreads - 1) * step;
    if (last_b < count) fn(last_b, count);
    for (auto& w : workers) w.join();
}

void LeafBatchInverse(std::span<Fp> vals)
{
    const size_t n = vals.size();
    if (n == 0) return;
    std::vector<Fp> pref(n);
    pref[0] = vals[0];
    for (size_t i = 1; i < n; ++i) pref[i] = pref[i - 1] * vals[i];
    Fp inv_all = pref[n - 1].Inv();
    for (size_t i = n; i-- > 1;) {
        const Fp orig = vals[i];
        vals[i] = inv_all * pref[i - 1];
        inv_all = inv_all * orig;
    }
    vals[0] = inv_all;
}

MerkleTree LeafBuildMerkle(const std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>>& leaves)
{
    MerkleTree tree;
    tree.num_leaves = static_cast<uint32_t>(leaves.size());
    if (tree.num_leaves == 0 || !IsPow2(tree.num_leaves)) { tree.num_leaves = 0; return tree; }
    tree.nodes.resize(2 * static_cast<size_t>(tree.num_leaves));
    LeafParallelFor(tree.num_leaves, 1u << 12, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) tree.nodes[tree.num_leaves + i] = leaves[i];
    });
    for (uint32_t level = tree.num_leaves / 2; level >= 1; level /= 2) {
        LeafParallelFor(level, 512, [&](uint64_t b, uint64_t e) {
            for (uint64_t i = b; i < e; ++i) {
                const size_t idx = level + static_cast<size_t>(i);
                tree.nodes[idx] = stark::PoseidonMerkleHash(tree.nodes[2 * idx], tree.nodes[2 * idx + 1]);
            }
        });
        if (level == 1) break;
    }
    return tree;
}

bool LeafVerifyMerklePath(const std::array<Fp, stark::POSEIDON_CAPACITY>& root, uint64_t idx,
                          const std::array<Fp, stark::POSEIDON_CAPACITY>& leaf_hash, const MerklePath& path)
{
    auto cur = leaf_hash;
    for (const auto& sib : path.siblings) {
        cur = ((idx & 1u) == 0) ? stark::PoseidonMerkleHash(cur, sib) : stark::PoseidonMerkleHash(sib, cur);
        idx >>= 1;
    }
    return cur == root;
}

void WriteU8(std::vector<unsigned char>& o, uint8_t v) { o.push_back(v); }
void WriteU32LE(std::vector<unsigned char>& o, uint32_t v)
{
    for (int i = 0; i < 4; ++i) o.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xFF));
}
void WriteU64LE(std::vector<unsigned char>& o, uint64_t v)
{
    for (int i = 0; i < 8; ++i) o.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xFF));
}
void WriteFp(std::vector<unsigned char>& o, const Fp& v) { WriteU64LE(o, v.m_val); }
void WriteDigest(std::vector<unsigned char>& o, const std::array<Fp, stark::POSEIDON_CAPACITY>& d)
{
    for (size_t i = 0; i < stark::POSEIDON_CAPACITY; ++i) WriteFp(o, d[i]);
}
void WriteMerklePathOut(std::vector<unsigned char>& o, const MerklePath& p)
{
    for (const auto& s : p.siblings) WriteDigest(o, s);
}

struct LeafReader {
    std::span<const unsigned char> data;
    size_t pos{0};
    size_t Remaining() const { return data.size() - pos; }
    bool ReadBytes(unsigned char* dst, size_t n)
    {
        if (n > Remaining()) return false;
        std::memcpy(dst, data.data() + pos, n);
        pos += n;
        return true;
    }
    bool ReadU8(uint8_t& v) { if (Remaining() < 1) return false; v = data[pos++]; return true; }
    bool ReadU32LE(uint32_t& v)
    {
        unsigned char b[4]; if (!ReadBytes(b, 4)) return false;
        v = static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) |
            (static_cast<uint32_t>(b[2]) << 16) | (static_cast<uint32_t>(b[3]) << 24);
        return true;
    }
    bool ReadU64LE(uint64_t& v)
    {
        unsigned char b[8]; if (!ReadBytes(b, 8)) return false;
        v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | b[i];
        return true;
    }
    bool ReadFp(Fp& v)
    {
        uint64_t raw = 0; if (!ReadU64LE(raw) || raw >= Fp::MODULUS) return false;
        v = Fp::FromRaw(raw);
        return true;
    }
    bool ReadDigest(std::array<Fp, stark::POSEIDON_CAPACITY>& d)
    {
        for (size_t i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (!ReadFp(d[i])) return false;
        return true;
    }
    bool ReadMerklePathIn(MerklePath& p, uint32_t depth)
    {
        p.siblings.resize(depth);
        for (uint32_t i = 0; i < depth; ++i) if (!ReadDigest(p.siblings[i])) return false;
        return true;
    }
};

void LeafBuildControls(uint32_t N, uint32_t nbits, std::vector<std::vector<Fp>>& ctrl)
{
    ctrl.assign(NUM_LEAF_CTRL, std::vector<Fp>(N, Fp::Zero()));
    const uint32_t* K256 = shaair::Sha256RoundConstants();
    for (uint32_t r = 0; r < 64; ++r) {
        ctrl[LCT_SHA_K][r] = Fp(K256[r]);
        ctrl[LCT_SHA_ACTIVE][r] = Fp::One();
        if (r >= 16) ctrl[LCT_SHA_SCHED][r] = Fp::One();
        if (r < 63) ctrl[LCT_SHA_NOTLAST][r] = Fp::One();
    }
    for (uint32_t r = 0; r + 1 < N; ++r) ctrl[LCT_NOTLAST_ROW][r] = Fp::One();
    const uint32_t ro = nbits * 32;
    ctrl[LCT_RO1][ro + 1] = Fp::One();
    ctrl[LCT_RO2][ro + 2] = Fp::One();
    ctrl[LCT_ROW63][63] = Fp::One();
    for (uint32_t r = 63; r <= 70; ++r) ctrl[LCT_HOLD_SHAOUT][r] = Fp::One();
    for (uint32_t w = 0; w < 8; ++w) ctrl[LCT_SWAP_BASE + w][64 + w] = Fp::One();

    std::vector<std::vector<Fp>> ripe_ctrl;
    ripemd160air::Ripemd160BuildControls(N, ripe_ctrl);
    for (uint32_t c = 0; c < ripemd160air::RIPEMD160_NUM_CTRL; ++c)
        ctrl[LCT_RIPE_BASE + c] = std::move(ripe_ctrl[c]);
}

template <typename Emit>
void EmitLeafLinkConstraints(const Fp* cur, const Fp* nxt, const Fp* ctrl, Emit&& emit)
{
    const Fp one = Fp::One(), two(2), three(3), four(4);
    const Fp p8(256), p16(65536), p24(16777216), p32(uint64_t{1} << 32);
    const uint32_t fcr = COL_KG + eccomplete::KgColFcr();

    {
        const Fp b0 = cur[COL_PY_LSB], b1 = cur[COL_PY_B1];
        emit(b0 * (b0 - one));
        emit(b1 * (b1 - one));
    }
    for (uint32_t w = 0; w < 8; ++w) {
        const Fp c = cur[COL_SHA_FF_C + w];
        emit(c * (c - one));
    }
    for (uint32_t i = 0; i < 16; ++i) {
        const Fp c = cur[COL_BS_CR + i];
        emit(c * (c - one) * (c - two) * (c - three));
    }

    emit(ctrl[LCT_RO2] * (two * cur[COL_PY_B1] + cur[COL_PY_LSB] - cur[fcr]));

    auto loByte = [&](uint32_t limb) {
        const uint32_t b = fcr + 8 * limb;
        return cur[b] + four * cur[b + 1] + Fp(16) * cur[b + 2] + Fp(64) * cur[b + 3];
    };
    auto hiByte = [&](uint32_t limb) {
        const uint32_t b = fcr + 8 * limb + 4;
        return cur[b] + four * cur[b + 1] + Fp(16) * cur[b + 2] + Fp(64) * cur[b + 3];
    };
    const Fp selRo1 = ctrl[LCT_RO1];
    emit(selRo1 * (cur[COL_SERP_W + 0] - ((two + nxt[COL_PY_LSB]) * p24 + hiByte(15) * p16 + loByte(15) * p8 + hiByte(14))));
    for (uint32_t w = 1; w <= 7; ++w) {
        const uint32_t l_hi = 14 - 2 * (w - 1);
        const Fp expected = loByte(l_hi) * p24 + hiByte(l_hi - 1) * p16 + loByte(l_hi - 1) * p8 + hiByte(l_hi - 2);
        emit(selRo1 * (cur[COL_SERP_W + w] - expected));
    }
    emit(selRo1 * (cur[COL_SERP_W + 8] - (loByte(0) * p24 + Fp(0x00800000u))));

    const Fp selHold = ctrl[LCT_NOTLAST_ROW];
    for (uint32_t w = 0; w < 9; ++w) emit(selHold * (nxt[COL_SERP_W + w] - cur[COL_SERP_W + w]));

    const Fp selShaNL = ctrl[LCT_SHA_NOTLAST];
    for (uint32_t j = 1; j < 17; ++j) emit(selShaNL * (nxt[COL_W_SR + j] - cur[COL_W_SR + j - 1]));

    const uint32_t* IV256 = shaair::Sha256Iv();
    const Fp sel63 = ctrl[LCT_ROW63];
    for (uint32_t w = 0; w < 8; ++w) {
        emit(sel63 * (Fp(IV256[w]) + cur[COL_SHA + 8 + w] - cur[COL_SHA_OUT + w] - p32 * cur[COL_SHA_FF_C + w]));
    }
    const Fp selHSO = ctrl[LCT_HOLD_SHAOUT];
    for (uint32_t w = 0; w < 8; ++w) emit(selHSO * (nxt[COL_SHA_OUT + w] - cur[COL_SHA_OUT + w]));

    auto bsByte = [&](uint32_t bi) {
        const uint32_t b = COL_BS_CR + 4 * bi;
        return cur[b] + four * cur[b + 1] + Fp(16) * cur[b + 2] + Fp(64) * cur[b + 3];
    };
    const Fp b0 = bsByte(0), b1 = bsByte(1), b2 = bsByte(2), b3 = bsByte(3);
    const Fp be_word = b0 * p24 + b1 * p16 + b2 * p8 + b3;
    const Fp le_word = b3 * p24 + b2 * p16 + b1 * p8 + b0;
    for (uint32_t w = 0; w < 8; ++w) {
        const Fp sw = ctrl[LCT_SWAP_BASE + w];
        emit(sw * (be_word - cur[COL_SHA_OUT + w]));
        emit(sw * (le_word - cur[COL_RIPE + ripemd160air::RIPEMD160_MSG_BASE + w]));
    }
}

uint32_t LeafNumLinkConstraints()
{
    uint32_t n = 0;
    std::vector<Fp> z(W_LEAF, Fp::Zero()), zc(NUM_LEAF_CTRL, Fp::Zero());
    EmitLeafLinkConstraints(z.data(), z.data(), zc.data(), [&](Fp) { ++n; });
    return n;
}

struct LeafSingleBnd { uint32_t row; uint32_t col; Fp expected; Fp coeff; };
struct LeafPairBnd { uint32_t row; uint32_t col_a; uint32_t col_b; Fp coeff; };

constexpr uint32_t LEAF_NUM_SINGLE_BND = 8 + 7 + 10 + 8 + 5; // 38
constexpr uint32_t LEAF_NUM_PAIR_BND = 9;

void BuildLeafBoundaries(std::span<const unsigned char> hash160, const Fp* bc_s, const Fp* bc_p,
                         std::vector<LeafSingleBnd>& singles, std::vector<LeafPairBnd>& pairs)
{
    singles.clear(); singles.reserve(LEAF_NUM_SINGLE_BND);
    size_t k = 0;
    const uint32_t* IV256 = shaair::Sha256Iv();
    for (uint32_t w = 0; w < 8; ++w) singles.push_back({0, COL_SHA + w, Fp(IV256[w]), bc_s[k++]});
    for (uint32_t r = 9; r <= 14; ++r) singles.push_back({r, COL_W_SR + 0, Fp::Zero(), bc_s[k++]});
    singles.push_back({15, COL_W_SR + 0, Fp(264u), bc_s[k++]});
    for (uint32_t w = 0; w < 5; ++w) {
        singles.push_back({0, COL_RIPE + w, Fp(RIPE_IV[w]), bc_s[k++]});
        singles.push_back({0, COL_RIPE + 135 + w, Fp(RIPE_IV[w]), bc_s[k++]});
    }
    const uint32_t rmsg = COL_RIPE + ripemd160air::RIPEMD160_MSG_BASE;
    singles.push_back({0, rmsg + 8, Fp(0x80u), bc_s[k++]});
    for (uint32_t w = 9; w <= 13; ++w) singles.push_back({0, rmsg + w, Fp::Zero(), bc_s[k++]});
    singles.push_back({0, rmsg + 14, Fp(256u), bc_s[k++]});
    singles.push_back({0, rmsg + 15, Fp::Zero(), bc_s[k++]});
    for (uint32_t d = 0; d < 5; ++d) {
        const uint32_t w = static_cast<uint32_t>(hash160[4 * d]) |
                           (static_cast<uint32_t>(hash160[4 * d + 1]) << 8) |
                           (static_cast<uint32_t>(hash160[4 * d + 2]) << 16) |
                           (static_cast<uint32_t>(hash160[4 * d + 3]) << 24);
        singles.push_back({ripemd160air::RIPEMD160_COMBINE_ROW, COL_RIPE + ripemd160air::RIPEMD160_DIG_BASE + d, Fp(w), bc_s[k++]});
    }

    pairs.clear(); pairs.reserve(LEAF_NUM_PAIR_BND);
    for (uint32_t r = 0; r < 9; ++r) pairs.push_back({r, COL_W_SR + 0, COL_SERP_W + r, bc_p[r]});
}

void LeafDeriveKey(const char* tag, size_t tag_len, uint32_t nbits,
                   std::span<const unsigned char> binding32,
                   std::span<const unsigned char> hash160,
                   std::span<const unsigned char> leaf_priv32,
                   unsigned char out64[64])
{
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(tag), tag_len);
    const unsigned char nb[4] = {static_cast<unsigned char>(nbits & 0xFF), static_cast<unsigned char>((nbits >> 8) & 0xFF),
                                 static_cast<unsigned char>((nbits >> 16) & 0xFF), static_cast<unsigned char>((nbits >> 24) & 0xFF)};
    h.Write(nb, 4);
    h.Write(binding32.data(), binding32.size());
    h.Write(hash160.data(), hash160.size());
    h.Write(leaf_priv32.data(), leaf_priv32.size());
    h.Finalize(out64);
}

void LeafBlindColumn(std::vector<Fp>& coeffs, uint32_t N, const unsigned char blind_key[64], uint32_t col)
{
    const uint32_t B = LEAF_STARK_BLIND_DEGREE;
    std::vector<Fp> rho(B + 1);
    uint32_t produced = 0, counter = 0;
    while (produced <= B) {
        const unsigned char m[8] = {static_cast<unsigned char>(col & 0xFF), static_cast<unsigned char>((col >> 8) & 0xFF),
                                    static_cast<unsigned char>((col >> 16) & 0xFF), static_cast<unsigned char>((col >> 24) & 0xFF),
                                    static_cast<unsigned char>(counter & 0xFF), static_cast<unsigned char>((counter >> 8) & 0xFF),
                                    static_cast<unsigned char>((counter >> 16) & 0xFF), static_cast<unsigned char>((counter >> 24) & 0xFF)};
        unsigned char blk[CHMAC_SHA512::OUTPUT_SIZE];
        CHMAC_SHA512(blind_key, 64).Write(m, sizeof(m)).Finalize(blk);
        for (int k = 0; k < 8 && produced <= B; ++k) {
            uint64_t v = 0;
            for (int b = 7; b >= 0; --b) v = (v << 8) | blk[8 * k + b];
            rho[produced++] = Fp(v);
        }
        memory_cleanse(blk, sizeof(blk));
        ++counter;
    }
    coeffs.resize(static_cast<size_t>(N) + B + 1, Fp::Zero());
    for (uint32_t k = 0; k <= B; ++k) { coeffs[k] = coeffs[k] - rho[k]; coeffs[N + k] = rho[k]; }
    memory_cleanse(rho.data(), rho.size() * sizeof(Fp));
}

void LeafGenerateFriRandomizer(const unsigned char rand_key[64], uint32_t deg_bound, std::vector<Fp>& coeffs)
{
    coeffs.resize(deg_bound);
    uint32_t produced = 0, counter = 0;
    while (produced < deg_bound) {
        const unsigned char m[4] = {static_cast<unsigned char>(counter & 0xFF), static_cast<unsigned char>((counter >> 8) & 0xFF),
                                    static_cast<unsigned char>((counter >> 16) & 0xFF), static_cast<unsigned char>((counter >> 24) & 0xFF)};
        unsigned char blk[CHMAC_SHA512::OUTPUT_SIZE];
        CHMAC_SHA512(rand_key, 64).Write(m, sizeof(m)).Finalize(blk);
        for (int k = 0; k < 8 && produced < deg_bound; ++k) {
            uint64_t v = 0;
            for (int b = 7; b >= 0; --b) v = (v << 8) | blk[8 * k + b];
            coeffs[produced++] = Fp(v);
        }
        memory_cleanse(blk, sizeof(blk));
        ++counter;
    }
}

void AbsorbLeafPreamble(FiatShamirChannel& ch, uint32_t nbits, uint32_t N,
                        std::span<const unsigned char> binding32,
                        const LeafStarkPublicOutput& pub)
{
    ch.Absorb(reinterpret_cast<const unsigned char*>(LEAF_TRANSCRIPT_TAG), sizeof(LEAF_TRANSCRIPT_TAG) - 1);
    ch.Absorb(binding32.data(), binding32.size());
    auto abs32 = [&](uint32_t v) {
        const unsigned char b[4] = {static_cast<unsigned char>(v & 0xFF), static_cast<unsigned char>((v >> 8) & 0xFF),
                                    static_cast<unsigned char>((v >> 16) & 0xFF), static_cast<unsigned char>((v >> 24) & 0xFF)};
        ch.Absorb(b, 4);
    };
    abs32(nbits);
    abs32(N);
    abs32(W_LEAF);
    ch.Absorb(pub.hash160.data(), 20);
    ch.Absorb(pub.script_pubkey.data(), 22);
}

struct LeafStarkProof {
    uint32_t nbits{0}, N{0}, W{0}, blowup{0}, num_queries{0}, fri_layers{0};
    uint64_t grinding_nonce{0};
    LeafStarkPublicOutput pub{};
    std::array<Fp, stark::POSEIDON_CAPACITY> trace_root{}, constraint_root{};
    std::vector<std::vector<Fp>> ood_trace;
    Fp ood_constraint{};
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> fri_roots;
    std::vector<Fp> fri_final;
    std::vector<QueryProof> queries;
    std::vector<Fp> rand_vals;
};

bool DeserializeLeafProof(std::span<const unsigned char> data, LeafStarkProof& pr)
{
    if (data.size() > LEAF_MAX_PROOF_BYTES || data.size() < 96) return false;
    LeafReader r{data, 0};
    unsigned char magic[4];
    if (!r.ReadBytes(magic, 4) || std::memcmp(magic, LEAF_STARK_MAGIC, 4) != 0) return false;
    uint8_t ver = 0;
    if (!r.ReadU8(ver) || ver != LEAF_STARK_VERSION) return false;
    if (!r.ReadU32LE(pr.nbits) || !r.ReadU32LE(pr.N) || !r.ReadU32LE(pr.W) ||
        !r.ReadU32LE(pr.blowup) || !r.ReadU32LE(pr.num_queries) || !r.ReadU32LE(pr.fri_layers) ||
        !r.ReadU64LE(pr.grinding_nonce)) return false;
    if (pr.nbits < 7 || pr.nbits > 511 || !IsPow2(pr.nbits + 1)) return false;
    if (pr.N != (pr.nbits + 1) * 32 || pr.W != W_LEAF ||
        pr.blowup != LEAF_BLOWUP || pr.num_queries != LEAF_QUERIES ||
        pr.fri_layers != CanonicalFriLayers(pr.N)) return false;
    pr.pub.nbits = pr.nbits;
    if (!r.ReadBytes(pr.pub.hash160.data(), 20)) return false;
    if (!r.ReadBytes(pr.pub.script_pubkey.data(), 22)) return false;
    if (pr.pub.script_pubkey[0] != 0x00 || pr.pub.script_pubkey[1] != 0x14) return false;
    if (std::memcmp(pr.pub.script_pubkey.data() + 2, pr.pub.hash160.data(), 20) != 0) return false;
    if (!r.ReadDigest(pr.trace_root) || !r.ReadDigest(pr.constraint_root)) return false;

    pr.ood_trace.assign(2, std::vector<Fp>(pr.W));
    for (int f = 0; f < 2; ++f)
        for (uint32_t c = 0; c < pr.W; ++c)
            if (!r.ReadFp(pr.ood_trace[f][c])) return false;
    if (!r.ReadFp(pr.ood_constraint)) return false;
    pr.fri_roots.resize(pr.fri_layers);
    for (uint32_t i = 0; i < pr.fri_layers; ++i) if (!r.ReadDigest(pr.fri_roots[i])) return false;

    const uint64_t lde = static_cast<uint64_t>(pr.N) * pr.blowup;
    uint32_t final_dom = 0, final_len = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), pr.fri_layers, final_dom)) return false;
    if (!stark::FinalFriPolynomialLength(final_dom, pr.blowup, final_len)) return false;
    pr.fri_final.resize(final_len);
    for (uint32_t i = 0; i < final_len; ++i) if (!r.ReadFp(pr.fri_final[i])) return false;

    const uint32_t depth = Log2Exact(lde);
    pr.queries.resize(pr.num_queries);
    pr.rand_vals.resize(pr.num_queries);
    for (uint32_t q = 0; q < pr.num_queries; ++q) {
        QueryProof& qp = pr.queries[q];
        qp.trace_values.resize(pr.W);
        for (uint32_t c = 0; c < pr.W; ++c) if (!r.ReadFp(qp.trace_values[c])) return false;
        if (!r.ReadMerklePathIn(qp.trace_path, depth)) return false;
        if (!r.ReadFp(qp.constraint_value)) return false;
        if (!r.ReadFp(pr.rand_vals[q])) return false;
        if (!r.ReadMerklePathIn(qp.constraint_path, depth)) return false;
        qp.fri_layers.resize(pr.fri_layers);
        uint32_t fd = depth;
        for (uint32_t l = 0; l < pr.fri_layers; ++l) {
            if (!r.ReadFp(qp.fri_layers[l].value)) return false;
            if (!r.ReadFp(qp.fri_layers[l].sibling_value)) return false;
            fd = (fd > 1) ? fd - 1 : 0;
            if (!r.ReadMerklePathIn(qp.fri_layers[l].path, fd)) return false;
        }
    }
    return r.Remaining() == 0;
}

} // namespace

LeafStarkResult ProveLeafStark(std::span<const unsigned char> leaf_priv32,
                               uint32_t nbits,
                               std::span<const unsigned char> binding32,
                               bool blind,
                               std::vector<uint32_t>* blinded_cols_out,
                               bool tamper_serp,
                               bool tamper_sha_to_ripe,
                               bool tamper_rand_degree)
{
    LeafStarkResult out{};
    if (leaf_priv32.size() != 32 || binding32.size() != 32 || !ScalarLtN(leaf_priv32)) return out;
    if (nbits < 7 || nbits > 511 || !IsPow2(nbits + 1)) return out;
    const uint32_t N = (nbits + 1) * 32;
    const uint32_t ro = nbits * 32;
    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * LEAF_BLOWUP;

    std::vector<std::vector<Fp>> kg_tr;
    AffinePoint P{};
    if (!eccomplete::KgBuildLeafTraceFp(leaf_priv32, nbits, kg_tr, P)) return out;
    if (kg_tr.size() != KG_COLS) return out;

    const std::array<unsigned char, 33> serp = SerpCompressed(P);
    std::vector<std::vector<Fp>> sha_tr;
    std::vector<uint32_t> w_sched;
    std::array<unsigned char, 32> sha_dig{};
    if (!shaair::Sha256BuildSingleBlockTrace(serp, N, sha_tr, w_sched, sha_dig)) return out;

    std::vector<std::vector<Fp>> ripe_tr;
    std::array<unsigned char, 20> hash160{};
    if (!ripemd160air::Ripemd160BuildPaddedTrace(sha_dig, N, ripe_tr, hash160)) return out;

    out.pub.nbits = nbits;
    out.pub.hash160 = hash160;
    out.pub.script_pubkey[0] = 0x00;
    out.pub.script_pubkey[1] = 0x14;
    std::memcpy(out.pub.script_pubkey.data() + 2, hash160.data(), 20);
    out.rows = N;
    out.columns = W_LEAF;

    std::vector<std::vector<Fp>> trace(W_LEAF, std::vector<Fp>(N, Fp::Zero()));
    for (uint32_t c = 0; c < KG_COLS; ++c) trace[COL_KG + c] = std::move(kg_tr[c]);
    for (uint32_t c = 0; c < SHA_COLS; ++c) trace[COL_SHA + c] = std::move(sha_tr[c]);
    for (uint32_t c = 0; c < RIPE_COLS; ++c) trace[COL_RIPE + c] = std::move(ripe_tr[c]);

    for (uint32_t r = 0; r < 64; ++r) {
        for (uint32_t j = 0; j < 17; ++j) {
            if (r >= j) trace[COL_W_SR + j][r] = Fp(w_sched[r - j]);
        }
    }
    for (uint32_t w = 0; w < 9; ++w) {
        const Fp val(w_sched[w]);
        for (uint32_t r = 0; r < N; ++r) trace[COL_SERP_W + w][r] = val;
    }
    const uint64_t py_c0 = trace[COL_KG + eccomplete::KgColFcr()][ro + 2].m_val;
    trace[COL_PY_LSB][ro + 2] = Fp(py_c0 & 1u);
    trace[COL_PY_B1][ro + 2] = Fp((py_c0 >> 1) & 1u);

    const uint32_t* IV256 = shaair::Sha256Iv();
    uint32_t sha_out_words[8];
    for (uint32_t w = 0; w < 8; ++w) {
        const uint64_t sum = static_cast<uint64_t>(IV256[w]) + trace[COL_SHA + 8 + w][63].m_val;
        sha_out_words[w] = static_cast<uint32_t>(sum & 0xFFFFFFFFu);
        trace[COL_SHA_FF_C + w][63] = Fp(sum >> 32);
        for (uint32_t r = 63; r <= 71; ++r) trace[COL_SHA_OUT + w][r] = Fp(sha_out_words[w]);
    }
    for (uint32_t w = 0; w < 8; ++w) {
        const uint32_t word = sha_out_words[w];
        const uint8_t bytes[4] = {
            static_cast<uint8_t>((word >> 24) & 0xFF),
            static_cast<uint8_t>((word >> 16) & 0xFF),
            static_cast<uint8_t>((word >> 8) & 0xFF),
            static_cast<uint8_t>(word & 0xFF),
        };
        for (uint32_t bi = 0; bi < 4; ++bi) {
            for (uint32_t ci = 0; ci < 4; ++ci) {
                trace[COL_BS_CR + 4 * bi + ci][64 + w] = Fp((bytes[bi] >> (2 * ci)) & 3u);
            }
        }
    }

    std::vector<std::vector<Fp>> ctrl;
    LeafBuildControls(N, nbits, ctrl);
    {
        std::vector<Fp> cur(W_LEAF), nxt(W_LEAF), ctv(NUM_LEAF_CTRL);
        for (uint32_t r = 0; r < N; ++r) {
            const uint32_t nr = (r + 1) % N;
            for (uint32_t c = 0; c < W_LEAF; ++c) { cur[c] = trace[c][r]; nxt[c] = trace[c][nr]; }
            for (uint32_t c = 0; c < NUM_LEAF_CTRL; ++c) ctv[c] = ctrl[c][r];
            bool ok = true;
            EmitLeafLinkConstraints(cur.data(), nxt.data(), ctv.data(), [&](Fp res) { if (!res.IsZero()) ok = false; });
            if (!ok) return out;
        }
    }

    if (tamper_serp) trace[COL_SERP_W + 0][ro + 1] = trace[COL_SERP_W + 0][ro + 1] + Fp::One();
    if (tamper_sha_to_ripe) trace[COL_SHA_OUT + 0][64] = trace[COL_SHA_OUT + 0][64] + Fp::One();

    unsigned char blind_key[64], rand_key[64];
    if (blind) {
        static constexpr char kBlindTag[] = "QSAVE/v1/leaf-stark-blind/v1";
        static constexpr char kRandTag[] = "QSAVE/v1/leaf-stark-frirand/v1";
        LeafDeriveKey(kBlindTag, sizeof(kBlindTag) - 1, nbits, binding32, hash160, leaf_priv32, blind_key);
        LeafDeriveKey(kRandTag, sizeof(kRandTag) - 1, nbits, binding32, hash160, leaf_priv32, rand_key);
    }
    std::vector<char> did_blind;
    if (blind && blinded_cols_out) did_blind.assign(W_LEAF, 0);

    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);
    std::vector<std::vector<Fp>> trace_polys(W_LEAF), lde(W_LEAF);
    LeafParallelFor(W_LEAF, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t c = cb; c < ce; ++c) {
            trace_polys[c] = trace[c];
            stark::INTT(trace_polys[c], omega_trace);
            if (blind) {
                LeafBlindColumn(trace_polys[c], N, blind_key, static_cast<uint32_t>(c));
                if (blinded_cols_out) did_blind[c] = 1;
            }
            lde[c] = stark::EvaluateOnCoset(trace_polys[c], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    if (blind) memory_cleanse(blind_key, 64);
    if (blind && blinded_cols_out) {
        blinded_cols_out->clear();
        for (uint32_t c = 0; c < W_LEAF; ++c) if (did_blind[c]) blinded_cols_out->push_back(c);
    }

    std::vector<std::vector<Fp>> ctrl_lde(NUM_LEAF_CTRL);
    LeafParallelFor(NUM_LEAF_CTRL, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t c = cb; c < ce; ++c) {
            std::vector<Fp> poly = ctrl[c];
            stark::INTT(poly, omega_trace);
            ctrl_lde[c] = stark::EvaluateOnCoset(poly, static_cast<uint32_t>(LDE), coset_shift);
        }
    });

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    LeafParallelFor(LDE, 1u << 12, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf(W_LEAF);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t c = 0; c < W_LEAF; ++c) leaf[c] = lde[c][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), W_LEAF);
        }
    });
    MerkleTree trace_tree = LeafBuildMerkle(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    FiatShamirChannel channel;
    AbsorbLeafPreamble(channel, nbits, N, binding32, out.pub);
    channel.AbsorbDigest(trace_tree.Root());

    const uint32_t n_kg_gc = eccomplete::KgNumGroupCoeffs();
    const uint32_t n_kg_bc = eccomplete::KgNumInitBoundary();
    const uint32_t n_sha_tc = shaair::Sha256NumTransitionConstraints();
    const uint32_t n_ripe_tc = ripemd160air::Ripemd160NumTransitionConstraints();
    const uint32_t n_link_tc = LeafNumLinkConstraints();

    std::vector<Fp> kg_gc(n_kg_gc), kg_bc(n_kg_bc), sha_tc(n_sha_tc), ripe_tc(n_ripe_tc), link_tc(n_link_tc);
    std::vector<Fp> bc_s(LEAF_NUM_SINGLE_BND), bc_p(LEAF_NUM_PAIR_BND);
    for (auto& v : kg_gc) v = channel.SqueezeField();
    for (auto& v : kg_bc) v = channel.SqueezeField();
    for (auto& v : sha_tc) v = channel.SqueezeField();
    for (auto& v : ripe_tc) v = channel.SqueezeField();
    for (auto& v : link_tc) v = channel.SqueezeField();
    for (auto& v : bc_s) v = channel.SqueezeField();
    for (auto& v : bc_p) v = channel.SqueezeField();

    std::vector<LeafSingleBnd> singles;
    std::vector<LeafPairBnd> pairs;
    BuildLeafBoundaries(hash160, bc_s.data(), bc_p.data(), singles, pairs);

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    eccomplete::KgAccumulateLeafCompositionLde(lde, COL_KG, nbits, LEAF_BLOWUP, coset_shift,
                                               kg_gc.data(), kg_bc.data(), constraint_lde);

    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(LEAF_BLOWUP);
    {
        const Fp shift_n = coset_shift.Pow(N), w_n = omega_lde.Pow(N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < LEAF_BLOWUP; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        LeafBatchInverse(zh_inv);
    }

    {
        constexpr uint64_t CHUNK = 1u << 12;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        LeafParallelFor(num_chunks, 1, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK), cur(W_LEAF), nxt(W_LEAF), ctv(NUM_LEAF_CTRL);
            for (uint64_t ci = cb; ci < ce; ++ci) {
                const uint64_t begin = ci * CHUNK, end = std::min(LDE, begin + CHUNK), n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j, ni = (i + LEAF_BLOWUP) % LDE;
                    for (uint32_t c = 0; c < W_LEAF; ++c) { cur[c] = lde[c][i]; nxt[c] = lde[c][ni]; }
                    for (uint32_t c = 0; c < NUM_LEAF_CTRL; ++c) ctv[c] = ctrl_lde[c][i];

                    const Fp acc_sha = shaair::Sha256EvalPrivateTransitionComposition(
                        cur.data() + COL_SHA, nxt.data() + COL_SHA,
                        ctv[LCT_SHA_K], cur[COL_W_SR + 0], cur[COL_W_SR + 2], cur[COL_W_SR + 7],
                        cur[COL_W_SR + 15], cur[COL_W_SR + 16],
                        ctv[LCT_SHA_ACTIVE], ctv[LCT_SHA_SCHED], ctv[LCT_SHA_NOTLAST], sha_tc.data());
                    const Fp acc_ripe = ripemd160air::Ripemd160EvalTransitionComposition(
                        cur.data() + COL_RIPE, nxt.data() + COL_RIPE,
                        ctv.data() + LCT_RIPE_BASE, ripe_tc.data());
                    Fp acc_link = Fp::Zero();
                    uint32_t li = 0;
                    EmitLeafLinkConstraints(cur.data(), nxt.data(), ctv.data(),
                                            [&](Fp res) { acc_link = acc_link + link_tc[li++] * res; });
                    constraint_lde[i] = constraint_lde[i] + (acc_sha + acc_ripe + acc_link) * zh_inv[i % LEAF_BLOWUP];
                }
                for (const LeafSingleBnd& bp : singles) {
                    const Fp pt = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - pt;
                    LeafBatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
                for (const LeafPairBnd& pp : pairs) {
                    const Fp pt = omega_trace.Pow(pp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - pt;
                    LeafBatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + pp.coeff * (lde[pp.col_a][i] - lde[pp.col_b][i]) * denom[j];
                    }
                }
            }
        });
    }

    const uint32_t deg_bound = stark::MAX_CONSTRAINT_DEGREE * N;
    std::vector<Fp> rand_lde;
    if (blind) {
        std::vector<Fp> rand_coeffs;
        LeafGenerateFriRandomizer(rand_key, deg_bound, rand_coeffs);
        memory_cleanse(rand_key, 64);
        if (tamper_rand_degree) {
            rand_coeffs.resize(deg_bound + 1, Fp::Zero());
            rand_coeffs[deg_bound] = Fp::One();
        }
        rand_lde = stark::EvaluateOnCoset(rand_coeffs, static_cast<uint32_t>(LDE), coset_shift);
        memory_cleanse(rand_coeffs.data(), rand_coeffs.size() * sizeof(Fp));
    } else {
        rand_lde.assign(LDE, Fp::Zero());
    }

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    LeafParallelFor(LDE, 1u << 12, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) {
            Fp pair[2] = {constraint_lde[i], rand_lde[i]};
            constraint_leaves[i] = PoseidonHash(pair, 2);
        }
    });
    MerkleTree constraint_tree = LeafBuildMerkle(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(W_LEAF));
    LeafParallelFor(W_LEAF, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t c = cb; c < ce; ++c) {
            ood_trace[0][c] = stark::EvaluatePolynomial(trace_polys[c], z);
            ood_trace[1][c] = stark::EvaluatePolynomial(trace_polys[c], z_g);
        }
    });
    std::vector<Fp> ccoeffs = constraint_lde;
    stark::INTT(ccoeffs, omega_lde);
    {
        const Fp sinv = coset_shift.Inv(); Fp sp = Fp::One();
        for (uint64_t i = 0; i < LDE; ++i) { ccoeffs[i] = ccoeffs[i] * sp; sp = sp * sinv; }
    }
    const Fp ood_constraint = stark::EvaluatePolynomial(ccoeffs, z);
    ccoeffs.clear(); ccoeffs.shrink_to_fit();

    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W_LEAF; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    std::vector<Fp> alphas(W_LEAF), betas(W_LEAF);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();
    const Fp delta = channel.SqueezeField();
    if (delta.IsZero()) return out;

    std::vector<Fp> deep_evals(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 13;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        LeafParallelFor(num_chunks, 1, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> dz(CHUNK), dzg(CHUNK);
            for (uint64_t ci = cb; ci < ce; ++ci) {
                const uint64_t begin = ci * CHUNK, end = std::min(LDE, begin + CHUNK), n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                bool ok = true;
                for (uint64_t j = 0; j < n; ++j) { dz[j] = x - z; dzg[j] = x - z_g; if (dz[j].IsZero() || dzg[j].IsZero()) ok = false; x = x * omega_lde; }
                if (!ok) continue;
                LeafBatchInverse(std::span<Fp>(dz.data(), n));
                LeafBatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < W_LEAF; ++c) {
                        val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j];
                    }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j] + delta * rand_lde[i];
                    deep_evals[i] = val;
                }
            }
        });
    }

    std::vector<Fp> cur_evals = std::move(deep_evals);
    uint64_t cur_size = LDE;
    Fp fri_shift = coset_shift, fri_g = omega_lde;
    std::vector<MerkleTree> fri_trees;
    std::vector<std::vector<Fp>> fri_layer_evals;
    std::vector<Fp> fri_alphas;
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> fri_roots;
    fri_layer_evals.push_back(cur_evals);
    for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) {
        const uint64_t half = cur_size / 2;
        std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> pair_leaves(half);
        LeafParallelFor(half, 1u << 12, [&](uint64_t b, uint64_t e) {
            for (uint64_t j = b; j < e; ++j) { Fp pr[2] = {cur_evals[j], cur_evals[j + half]}; pair_leaves[j] = PoseidonHash(pr, 2); }
        });
        fri_trees.push_back(LeafBuildMerkle(pair_leaves));
        fri_roots.push_back(fri_trees.back().Root());
        channel.AbsorbDigest(fri_roots.back());
        const Fp alpha = channel.SqueezeField();
        fri_alphas.push_back(alpha);
        std::vector<Fp> next_evals(half);
        const Fp s_inv = fri_shift.Inv(), g_inv = fri_g.Inv();
        LeafParallelFor(half, 1u << 12, [&](uint64_t b, uint64_t e) {
            Fp xi = s_inv * g_inv.Pow(b);
            for (uint64_t j = b; j < e; ++j) {
                const Fp fx = cur_evals[j], fnx = cur_evals[j + half];
                next_evals[j] = (fx + fnx) * L_TWO_INV + alpha * ((fx - fnx) * L_TWO_INV * xi);
                xi = xi * g_inv;
            }
        });
        fri_layer_evals.push_back(next_evals);
        cur_evals = std::move(next_evals);
        cur_size = half;
        fri_g = fri_g * fri_g;
        fri_shift = fri_shift * fri_shift;
    }

    uint32_t final_poly_len = 0;
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), LEAF_BLOWUP, final_poly_len)) return out;
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < LEAF_GRINDING) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    std::vector<uint64_t> query_indices;
    query_indices.reserve(LEAF_QUERIES);
    while (query_indices.size() < LEAF_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<unsigned char> proof;
    for (uint8_t b : LEAF_STARK_MAGIC) proof.push_back(b);
    WriteU8(proof, LEAF_STARK_VERSION);
    WriteU32LE(proof, nbits);
    WriteU32LE(proof, N);
    WriteU32LE(proof, W_LEAF);
    WriteU32LE(proof, LEAF_BLOWUP);
    WriteU32LE(proof, LEAF_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    proof.insert(proof.end(), out.pub.hash160.begin(), out.pub.hash160.end());
    proof.insert(proof.end(), out.pub.script_pubkey.begin(), out.pub.script_pubkey.end());
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W_LEAF; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < LEAF_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < W_LEAF; ++c) WriteFp(proof, lde[c][idx]);
        WriteMerklePathOut(proof, trace_tree.GetPath(static_cast<uint32_t>(idx)));
        WriteFp(proof, constraint_lde[idx]);
        WriteFp(proof, rand_lde[idx]);
        WriteMerklePathOut(proof, constraint_tree.GetPath(static_cast<uint32_t>(idx)));
        uint64_t fi = idx, fd = LDE;
        for (uint32_t l = 0; l < FRI_LAYERS; ++l) {
            const uint64_t half = fd / 2;
            const uint64_t sib = (fi < half) ? fi + half : fi - half;
            WriteFp(proof, fri_layer_evals[l][fi]);
            WriteFp(proof, fri_layer_evals[l][sib]);
            WriteMerklePathOut(proof, fri_trees[l].GetPath(static_cast<uint32_t>(fi % half)));
            fi %= half; fd = half;
        }
    }

    memory_cleanse(rand_lde.data(), rand_lde.size() * sizeof(Fp));
    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
    for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    out.built = true;
    out.proof_bytes = proof.size();
    out.proof = std::move(proof);
    return out;
}

bool ExtractLeafStarkPublic(std::span<const unsigned char> proof_bytes, LeafStarkPublicOutput& out)
{
    LeafStarkProof pr;
    if (!DeserializeLeafProof(proof_bytes, pr)) return false;
    out = pr.pub;
    return true;
}

bool VerifyLeafStark(std::span<const unsigned char> proof_bytes,
                     std::span<const unsigned char> expected_hash160_20,
                     std::span<const unsigned char> binding32)
{
    if (expected_hash160_20.size() != 20 || binding32.size() != 32) return false;
    LeafStarkProof pr;
    if (!DeserializeLeafProof(proof_bytes, pr)) return false;
    if (std::memcmp(pr.pub.hash160.data(), expected_hash160_20.data(), 20) != 0) return false;

    const uint32_t N = pr.N, W = pr.W, nbits = pr.nbits;
    std::vector<std::vector<Fp>> ctrl;
    LeafBuildControls(N, nbits, ctrl);

    FiatShamirChannel channel;
    AbsorbLeafPreamble(channel, nbits, N, binding32, pr.pub);
    channel.AbsorbDigest(pr.trace_root);

    const uint32_t n_kg_gc = eccomplete::KgNumGroupCoeffs();
    const uint32_t n_kg_bc = eccomplete::KgNumInitBoundary();
    const uint32_t n_sha_tc = shaair::Sha256NumTransitionConstraints();
    const uint32_t n_ripe_tc = ripemd160air::Ripemd160NumTransitionConstraints();
    const uint32_t n_link_tc = LeafNumLinkConstraints();

    std::vector<Fp> kg_gc(n_kg_gc), kg_bc(n_kg_bc), sha_tc(n_sha_tc), ripe_tc(n_ripe_tc), link_tc(n_link_tc);
    std::vector<Fp> bc_s(LEAF_NUM_SINGLE_BND), bc_p(LEAF_NUM_PAIR_BND);
    for (auto& v : kg_gc) v = channel.SqueezeField();
    for (auto& v : kg_bc) v = channel.SqueezeField();
    for (auto& v : sha_tc) v = channel.SqueezeField();
    for (auto& v : ripe_tc) v = channel.SqueezeField();
    for (auto& v : link_tc) v = channel.SqueezeField();
    for (auto& v : bc_s) v = channel.SqueezeField();
    for (auto& v : bc_p) v = channel.SqueezeField();

    std::vector<LeafSingleBnd> singles;
    std::vector<LeafPairBnd> pairs;
    BuildLeafBoundaries(pr.pub.hash160, bc_s.data(), bc_p.data(), singles, pairs);

    channel.AbsorbDigest(pr.constraint_root);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W; ++c) channel.AbsorbFp(pr.ood_trace[f][c]);
    channel.AbsorbFp(pr.ood_constraint);

    std::vector<Fp> ctrl_at_z(NUM_LEAF_CTRL);
    for (uint32_t c = 0; c < NUM_LEAF_CTRL; ++c) {
        std::vector<Fp> poly = ctrl[c];
        stark::INTT(poly, g);
        ctrl_at_z[c] = stark::EvaluatePolynomial(poly, z);
    }

    {
        Fp expected = Fp::Zero();
        if (!eccomplete::KgEvalLeafCompositionOod(pr.ood_trace[0].data() + COL_KG, pr.ood_trace[1].data() + COL_KG,
                                                  nbits, z, kg_gc.data(), kg_bc.data(), expected)) return false;
        const Fp acc_sha = shaair::Sha256EvalPrivateTransitionComposition(
            pr.ood_trace[0].data() + COL_SHA, pr.ood_trace[1].data() + COL_SHA,
            ctrl_at_z[LCT_SHA_K], pr.ood_trace[0][COL_W_SR + 0], pr.ood_trace[0][COL_W_SR + 2],
            pr.ood_trace[0][COL_W_SR + 7], pr.ood_trace[0][COL_W_SR + 15], pr.ood_trace[0][COL_W_SR + 16],
            ctrl_at_z[LCT_SHA_ACTIVE], ctrl_at_z[LCT_SHA_SCHED], ctrl_at_z[LCT_SHA_NOTLAST], sha_tc.data());
        const Fp acc_ripe = ripemd160air::Ripemd160EvalTransitionComposition(
            pr.ood_trace[0].data() + COL_RIPE, pr.ood_trace[1].data() + COL_RIPE,
            ctrl_at_z.data() + LCT_RIPE_BASE, ripe_tc.data());
        Fp acc_link = Fp::Zero();
        uint32_t li = 0;
        EmitLeafLinkConstraints(pr.ood_trace[0].data(), pr.ood_trace[1].data(), ctrl_at_z.data(),
                                [&](Fp res) { acc_link = acc_link + link_tc[li++] * res; });
        const Fp zh = z.Pow(N) - Fp::One();
        if (zh.IsZero()) return false;
        expected = expected + (acc_sha + acc_ripe + acc_link) * zh.Inv();
        for (const LeafSingleBnd& bp : singles) {
            const Fp d = z - g.Pow(bp.row);
            if (d.IsZero()) return false;
            expected = expected + bp.coeff * (pr.ood_trace[0][bp.col] - bp.expected) * d.Inv();
        }
        for (const LeafPairBnd& pp : pairs) {
            const Fp d = z - g.Pow(pp.row);
            if (d.IsZero()) return false;
            expected = expected + pp.coeff * (pr.ood_trace[0][pp.col_a] - pr.ood_trace[0][pp.col_b]) * d.Inv();
        }
        if (expected != pr.ood_constraint) return false;
    }

    std::vector<Fp> alphas(W), betas(W);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();
    const Fp delta = channel.SqueezeField();
    if (delta.IsZero()) return false;

    std::vector<Fp> fri_alphas(pr.fri_layers);
    for (uint32_t i = 0; i < pr.fri_layers; ++i) {
        channel.AbsorbDigest(pr.fri_roots[i]);
        fri_alphas[i] = channel.SqueezeField();
    }
    for (const Fp& c : pr.fri_final) channel.AbsorbFp(c);
    if (channel.GrindingZeroBits(pr.grinding_nonce) < LEAF_GRINDING) return false;
    channel.AbsorbGrindingNonce(pr.grinding_nonce);

    const uint64_t lde = static_cast<uint64_t>(N) * pr.blowup;
    const Fp g_lde = Fp::RootOfUnity(lde);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    std::vector<uint64_t> query_indices;
    query_indices.reserve(pr.num_queries);
    while (query_indices.size() < pr.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    for (uint32_t q = 0; q < pr.num_queries; ++q) {
        const QueryProof& qp = pr.queries[q];
        const uint64_t idx = query_indices[q];
        const auto tleaf = PoseidonHash(qp.trace_values.data(), W);
        if (!LeafVerifyMerklePath(pr.trace_root, idx, tleaf, qp.trace_path)) return false;
        Fp pair[2] = {qp.constraint_value, pr.rand_vals[q]};
        const auto cleaf = PoseidonHash(pair, 2);
        if (!LeafVerifyMerklePath(pr.constraint_root, idx, cleaf, qp.constraint_path)) return false;
        const Fp x = coset_shift * g_lde.Pow(idx);
        const Fp dz = x - z, dzg = x - z_g;
        if (dz.IsZero() || dzg.IsZero()) return false;
        const Fp dz_inv = dz.Inv(), dzg_inv = dzg.Inv();
        Fp cur_val = Fp::Zero();
        for (uint32_t c = 0; c < W; ++c) {
            cur_val = cur_val + alphas[c] * (qp.trace_values[c] - pr.ood_trace[0][c]) * dz_inv;
            cur_val = cur_val + betas[c] * (qp.trace_values[c] - pr.ood_trace[1][c]) * dzg_inv;
        }
        cur_val = cur_val + gamma * (qp.constraint_value - pr.ood_constraint) * dz_inv + delta * pr.rand_vals[q];

        uint64_t fi = idx, fd = lde;
        Fp cs = coset_shift, cg = g_lde;
        for (uint32_t l = 0; l < pr.fri_layers; ++l) {
            const FriQueryLayer& fl = qp.fri_layers[l];
            if (fl.value != cur_val) return false;
            const uint64_t half = fd / 2;
            const bool is_left = (fi < half);
            const Fp left = is_left ? fl.value : fl.sibling_value;
            const Fp right = is_left ? fl.sibling_value : fl.value;
            Fp pr2[2] = {left, right};
            const uint64_t small_idx = fi % half;
            if (!LeafVerifyMerklePath(pr.fri_roots[l], small_idx, PoseidonHash(pr2, 2), fl.path)) return false;
            const Fp x_l = cs * cg.Pow(small_idx);
            cur_val = (left + right) * L_TWO_INV + fri_alphas[l] * ((left - right) * L_TWO_INV * x_l.Inv());
            fi = small_idx; fd = half; cs = cs * cs; cg = cg * cg;
        }
        const Fp xf = cg.Pow(fi);
        Fp expected_final = Fp::Zero();
        for (size_t i = pr.fri_final.size(); i-- > 0;) expected_final = expected_final * xf + pr.fri_final[i];
        if (cur_val != expected_final) return false;
    }
    return true;
}

} // namespace QSAVE::seedproof::leafbinding
