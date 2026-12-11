// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE: the authority-commitment AIR, prover + verifier in the STK2
// machinery. See commit_air.h for the AIR and the honest-scope note.
//
// RELATION TO THE STK2, sha_air AND secp_air FILES: the Merkle-path / FRI-fold / DEEP /
// reader / parallel helpers below are deliberate LOCAL COPIES of sha_air.cpp's
// file-static helpers (themselves copies of secp_air.cpp's and of seed_stark's)
// — the lane discipline is that each proof format
// carries its own copies so no frozen file is modified. Keep behaviour
// byte-equivalent.

#include <test/util/qsave_commit_air.h>

#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/transcript.h>

#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::commitair {

using stark::Fp;
using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::PoseidonMerkleHash;
using stark::QueryProof;

namespace {

constexpr char TRANSCRIPT_TAG[] = "QSAVE/v1/commit-air-a3-transcript";
constexpr size_t COMMIT_MAX_PROOF_BYTES = 1u << 24;
constexpr uint32_t WIDTH = stark::POSEIDON_WIDTH; // 12
constexpr uint32_t N = COMMIT_TRACE_LENGTH;       // 32
constexpr uint32_t TOTAL_ROUNDS = stark::POSEIDON_TOTAL_ROUNDS; // 30
constexpr uint32_t HALF_FULL = stark::POSEIDON_HALF_FULL;       // 4

// ----- committed column map -----
constexpr uint32_t COL_STATE = 0;         // 12 lanes
constexpr uint32_t COL_SBOX = WIDTH;      // 12 lanes ((state+RC)^7 helper)
// ----- control column map -----
constexpr uint32_t CT_SELROUND = 0;       // 1 on rows 0..29 (round transitions)
constexpr uint32_t CT_SELFULL = 1;        // 1 on full-round rows
constexpr uint32_t CT_RC = 2;             // 12 round-constant lanes (rows 0..29)

//! Standard Poseidon full/partial schedule: rounds [0,HALF_FULL) and
//! [TOTAL_ROUNDS-HALF_FULL, TOTAL_ROUNDS) are full; the middle are partial.
bool IsFullRound(uint32_t r) { return r < HALF_FULL || r >= TOTAL_ROUNDS - HALF_FULL; }

const std::array<Fp, stark::POSEIDON_TOTAL_ROUNDS * WIDTH>& RoundConstants()
{
    static const auto rc = stark::LoadRoundConstants();
    return rc;
}

bool IsPow2(uint32_t n) { return n > 0 && (n & (n - 1)) == 0; }
uint32_t Log2Exact(uint64_t n)
{
    uint32_t l = 0;
    while (n > 1) { n >>= 1; ++l; }
    return l;
}
uint32_t CanonicalFriLayers(uint32_t trace_len)
{
    uint32_t layers = 0;
    for (uint32_t t = trace_len; t > 2; t /= 2) ++layers;
    return layers;
}

const std::array<Fp, WIDTH * WIDTH>& MdsMatrix()
{
    static const std::array<Fp, WIDTH * WIDTH> mds = stark::LoadMDSMatrix();
    return mds;
}

// 32 bytes -> 4 Fp (8-byte LE each). Used to (de)serialize the OUTPUT Cx (four
// squeezed field elements), matching Fp::Serialize / commitment.rs fp4_to_bytes.
std::array<Fp, 4> BytesToFp4(std::span<const unsigned char> s)
{
    std::array<Fp, 4> out{};
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int b = 7; b >= 0; --b) v = (v << 8) | s[i * 8 + b];
        out[i] = Fp(v);
    }
    return out;
}

// 32 bytes -> 8 Fp: INJECTIVE big-endian 32-bit limbs (the secret packing).
// limb[i] = S[4i]<<24 | S[4i+1]<<16 | S[4i+2]<<8 | S[4i+3], each < 2^32 < p.
// Matches commitment.rs bytes_to_limbs8 / statement.cpp AuthorityCommitment.
std::array<Fp, 8> BytesToLimbs8(std::span<const unsigned char> s)
{
    std::array<Fp, 8> out{};
    for (int i = 0; i < 8; ++i) {
        const uint32_t v = (static_cast<uint32_t>(s[4 * i]) << 24) |
                           (static_cast<uint32_t>(s[4 * i + 1]) << 16) |
                           (static_cast<uint32_t>(s[4 * i + 2]) << 8) |
                           static_cast<uint32_t>(s[4 * i + 3]);
        out[i] = Fp(static_cast<uint64_t>(v));
    }
    return out;
}

//! Build the (public, verifier-reconstructible) control columns: selRound,
//! selFull, and the 12 round-constant lanes. Shared by prover and verifier so
//! there is one definition of the schedule.
void BuildCommitCtrl(std::vector<std::vector<Fp>>& ctrl)
{
    ctrl.assign(COMMIT_NUM_CTRL, std::vector<Fp>(N, Fp::Zero()));
    const auto& rc = RoundConstants();
    for (uint32_t row = 0; row < N; ++row) {
        const bool is_round = row < TOTAL_ROUNDS;
        const bool is_full = is_round && IsFullRound(row);
        ctrl[CT_SELROUND][row] = is_round ? Fp::One() : Fp::Zero();
        ctrl[CT_SELFULL][row] = is_full ? Fp::One() : Fp::Zero();
        for (uint32_t i = 0; i < WIDTH; ++i)
            ctrl[CT_RC + i][row] = is_round ? rc[row * WIDTH + i] : Fp::Zero();
    }
}
void Fp4ToBytes(const std::array<Fp, 4>& f, unsigned char out[32])
{
    for (int i = 0; i < 4; ++i) f[i].Serialize(out + i * 8);
}

// ============================================================================
// Fiat-Shamir composition coefficients
// ============================================================================

uint32_t NumTransitionConstraints() { return 2 * WIDTH; } // 12 local + 12 trans
// row0 capacity (lanes 8..11: three zeros + length 8) + row(N-2) output (4) +
// row(N-1) inert-tail zeroing (12 state lanes; SBOX then forced 0 by the local
// constraint) so no committed cell outside the private secret is free.
uint32_t NumBoundary() { return 4 + 4 + WIDTH; }          // 20

struct CommitCoeffs {
    std::vector<Fp> tc;
    std::vector<Fp> bc;
};

void SqueezeCommitCoeffs(FiatShamirChannel& channel, CommitCoeffs& c)
{
    c.tc.resize(NumTransitionConstraints());
    for (auto& v : c.tc) v = channel.SqueezeField();
    c.bc.resize(NumBoundary());
    for (auto& v : c.bc) v = channel.SqueezeField();
}

struct BoundaryPoint {
    uint32_t row;
    uint32_t col;
    Fp expected;
    Fp coeff;
};

//! Boundary set in a FIXED order:
//!   row0 capacity: state[8]=state[9]=state[10]=0, state[11]=8 (length-domain-sep)
//!   row(N-2) output: state[0..3]=fp4(Cx)
//!   row(N-1) inert tail: state[0..11]=0
//! (row0 state[0..7] are the FREE private secret limbs; not pinned.)
std::vector<BoundaryPoint> CommitBoundaryPoints(const std::array<Fp, 4>& cx_fp4,
                                                const std::vector<Fp>& bc)
{
    std::vector<BoundaryPoint> out;
    out.reserve(bc.size());
    size_t k = 0;
    for (uint32_t w = 8; w < 11; ++w) out.push_back({0, COL_STATE + w, Fp::Zero(), bc[k++]});
    out.push_back({0, COL_STATE + 11, Fp(static_cast<uint64_t>(8)), bc[k++]});
    for (uint32_t w = 0; w < 4; ++w) out.push_back({N - 2, COL_STATE + w, cx_fp4[w], bc[k++]});
    for (uint32_t w = 0; w < WIDTH; ++w) out.push_back({N - 1, COL_STATE + w, Fp::Zero(), bc[k++]});
    return out;
}

void AbsorbPublicPreamble(FiatShamirChannel& channel, std::span<const unsigned char> binding32,
                          const std::vector<unsigned char>& cx)
{
    channel.Absorb(reinterpret_cast<const unsigned char*>(TRANSCRIPT_TAG), sizeof(TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    unsigned char len_buf[4] = {static_cast<unsigned char>(N & 0xFF),
                                static_cast<unsigned char>((N >> 8) & 0xFF),
                                static_cast<unsigned char>((N >> 16) & 0xFF),
                                static_cast<unsigned char>((N >> 24) & 0xFF)};
    channel.Absorb(len_buf, 4);
    channel.Absorb(cx.data(), cx.size());
}

// ============================================================================
// The constraint visitor. Emits (selector, residual) pairs in a FIXED order
// matching the coefficient squeeze: 12 local (sbox) then 12 transition (round).
// ============================================================================

struct RowView {
    const Fp* cur;  //!< 24 committed columns at this row
    const Fp* nxt;  //!< STATE (12 cols) of the next row
    const Fp* ctrl; //!< COMMIT_NUM_CTRL control values at this row (verifier: at z)
    Fp Cur(uint32_t c) const { return cur[c]; }
    Fp Nxt(uint32_t c) const { return nxt[c]; }
    Fp Ctrl(uint32_t c) const { return ctrl[c]; }
};

template <typename Visitor>
void EmitConstraints(const RowView& v, Visitor&& emit)
{
    const Fp one = Fp::One();
    const Fp selRound = v.Ctrl(CT_SELROUND);
    const Fp selFull = v.Ctrl(CT_SELFULL);
    const auto& mds = MdsMatrix();
    // 1. local: sbox[i] = (state[i] + RC_r[i])^7   (every row; deg 7)
    for (uint32_t i = 0; i < WIDTH; ++i) {
        const Fp arc = v.Cur(COL_STATE + i) + v.Ctrl(CT_RC + i);
        emit(one, v.Cur(COL_SBOX + i) - arc.PowSeven());
    }
    // 2. transition (round): next.state[i] = sum_j MDS[i][j] * FED[j]  (selRound)
    //    FED[0]   = SBOX[0]                                  (lane 0: S-box always)
    //    FED[j>=1]= selFull*SBOX[j] + (1-selFull)*(STATE[j]+RC_r[j])
    //              (full round: S-box output; partial round: linear pass-through)
    for (uint32_t i = 0; i < WIDTH; ++i) {
        Fp acc = Fp::Zero();
        for (uint32_t j = 0; j < WIDTH; ++j) {
            Fp fed;
            if (j == 0) {
                fed = v.Cur(COL_SBOX + 0);
            } else {
                const Fp arc = v.Cur(COL_STATE + j) + v.Ctrl(CT_RC + j);
                fed = selFull * v.Cur(COL_SBOX + j) + (one - selFull) * arc;
            }
            acc = acc + mds[i * WIDTH + j] * fed;
        }
        emit(selRound, v.Nxt(COL_STATE + i) - acc);
    }
}

struct CompositionVisitor {
    const Fp* tc;
    size_t idx{0};
    Fp acc{Fp::Zero()};
    void operator()(Fp sel, Fp c) { acc = acc + tc[idx++] * (sel * c); }
};

struct CheckVisitor {
    bool ok{true};
    void operator()(Fp sel, Fp c) { if (!(sel * c).IsZero()) ok = false; }
};

// ============================================================================
// Local copies of the STK2/sha_air verifier + prover helpers
// ============================================================================

bool VerifyMerklePathLocal(const std::array<Fp, stark::POSEIDON_CAPACITY>& root, uint64_t index,
                           const std::array<Fp, stark::POSEIDON_CAPACITY>& leaf_hash,
                           const MerklePath& path)
{
    std::array<Fp, stark::POSEIDON_CAPACITY> current = leaf_hash;
    for (size_t i = 0; i < path.siblings.size(); ++i) {
        if (index & 1) current = PoseidonMerkleHash(path.siblings[i], current);
        else current = PoseidonMerkleHash(current, path.siblings[i]);
        index >>= 1;
    }
    for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (current[i] != root[i]) return false;
    return true;
}

constexpr Fp TWO_INV = Fp::FromRaw(Fp::TWO_INV_RAW);

bool FriFoldLocal(Fp f_x, Fp f_neg_x, Fp x, Fp alpha, Fp& result)
{
    if (x.IsZero()) return false;
    const Fp x_inv = x.Inv();
    const Fp even = (f_x + f_neg_x) * TWO_INV;
    const Fp odd = (f_x - f_neg_x) * TWO_INV * x_inv;
    result = even + alpha * odd;
    return true;
}

bool ComputeDeepValueLocal(const std::vector<Fp>& trace_at_x, Fp constraint_at_x,
                           const std::vector<std::vector<Fp>>& ood_trace,
                           const std::vector<Fp>& ood_constraint, Fp x, Fp z, Fp z_g,
                           const std::vector<Fp>& alphas, const std::vector<Fp>& betas,
                           const std::vector<Fp>& gammas, Fp& result)
{
    const Fp x_minus_z = x - z;
    const Fp x_minus_zg = x - z_g;
    if (x_minus_z.IsZero() || x_minus_zg.IsZero()) return false;
    const Fp x_minus_z_inv = x_minus_z.Inv();
    const Fp x_minus_zg_inv = x_minus_zg.Inv();
    result = Fp::Zero();
    if (!ood_trace.empty()) {
        for (size_t i = 0; i < trace_at_x.size() && i < ood_trace[0].size() && i < alphas.size(); ++i) {
            result = result + alphas[i] * (trace_at_x[i] - ood_trace[0][i]) * x_minus_z_inv;
        }
    }
    if (ood_trace.size() > 1) {
        for (size_t i = 0; i < trace_at_x.size() && i < ood_trace[1].size() && i < betas.size(); ++i) {
            result = result + betas[i] * (trace_at_x[i] - ood_trace[1][i]) * x_minus_zg_inv;
        }
    }
    if (!ood_constraint.empty() && !gammas.empty()) {
        result = result + gammas[0] * (constraint_at_x - ood_constraint[0]) * x_minus_z_inv;
    }
    return true;
}

bool VerifyFRILocal(const CommitStarkProof& proof, const std::vector<Fp>& fri_alphas,
                    const std::vector<uint64_t>& query_indices, const std::vector<Fp>& initial_values,
                    uint64_t domain_size, Fp coset_shift)
{
    const uint32_t num_queries = proof.num_queries;
    const uint32_t num_layers = proof.fri_layers;
    std::vector<uint64_t> current_indices = query_indices;
    std::vector<Fp> current_values = initial_values;
    uint64_t current_domain_size = domain_size;
    Fp g_lde = Fp::RootOfUnity(domain_size);
    Fp current_shift = coset_shift;

    for (uint32_t layer = 0; layer < num_layers; ++layer) {
        const Fp alpha = fri_alphas[layer];
        const uint64_t half = current_domain_size / 2;
        for (uint32_t q = 0; q < num_queries; ++q) {
            if (q >= proof.queries.size()) return false;
            if (layer >= proof.queries[q].fri_layers.size()) return false;
            const FriQueryLayer& fri_query = proof.queries[q].fri_layers[layer];
            const uint64_t idx = current_indices[q];
            if (fri_query.value != current_values[q]) return false;
            const Fp f_at_idx = current_values[q];
            const Fp f_at_sib = fri_query.sibling_value;
            const uint64_t small_idx = idx % half;
            const Fp x = current_shift * g_lde.Pow(small_idx);
            Fp f_x, f_neg_x;
            if (idx < half) { f_x = f_at_idx; f_neg_x = f_at_sib; }
            else { f_x = f_at_sib; f_neg_x = f_at_idx; }
            Fp pair[2] = {f_x, f_neg_x};
            const auto leaf_hash = PoseidonHash(pair, 2);
            if (layer >= proof.fri_commitments.size()) return false;
            if (!VerifyMerklePathLocal(proof.fri_commitments[layer], small_idx, leaf_hash, fri_query.path)) return false;
            Fp folded;
            if (!FriFoldLocal(f_x, f_neg_x, x, alpha, folded)) return false;
            current_values[q] = folded;
            current_indices[q] = small_idx;
        }
        g_lde = g_lde * g_lde;
        current_shift = current_shift * current_shift;
        current_domain_size = half;
    }
    for (uint32_t q = 0; q < num_queries; ++q) {
        const Fp x = g_lde.Pow(current_indices[q]);
        const Fp expected = stark::EvaluatePolynomial(proof.fri_final_coeffs, x);
        if (current_values[q] != expected) return false;
    }
    return true;
}

void ParallelFor(uint64_t n, uint64_t serial_threshold, const std::function<void(uint64_t, uint64_t)>& fn)
{
    const uint64_t hw = std::max(1u, std::thread::hardware_concurrency());
    const uint64_t workers = std::min<uint64_t>(16, std::min<uint64_t>(hw, n == 0 ? 1 : n));
    if (workers <= 1 || n < serial_threshold) { fn(0, n); return; }
    std::vector<std::thread> threads;
    threads.reserve(workers);
    const uint64_t chunk = (n + workers - 1) / workers;
    for (uint64_t w = 0; w < workers; ++w) {
        const uint64_t begin = w * chunk;
        const uint64_t end = std::min(n, begin + chunk);
        if (begin >= end) break;
        threads.emplace_back(fn, begin, end);
    }
    for (auto& t : threads) t.join();
}

void BatchInverse(std::span<Fp> vals)
{
    if (vals.empty()) return;
    std::vector<Fp> prefix(vals.size());
    Fp acc = Fp::One();
    for (size_t i = 0; i < vals.size(); ++i) { prefix[i] = acc; acc = acc * vals[i]; }
    Fp inv = acc.Inv();
    for (size_t i = vals.size(); i-- > 0;) {
        const Fp orig = vals[i];
        vals[i] = inv * prefix[i];
        inv = inv * orig;
    }
}

MerkleTree BuildMerkleParallel(const std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>>& leaves)
{
    MerkleTree tree;
    tree.num_leaves = static_cast<uint32_t>(leaves.size());
    if (tree.num_leaves == 0 || (tree.num_leaves & (tree.num_leaves - 1)) != 0) { tree.num_leaves = 0; return tree; }
    tree.nodes.resize(2 * static_cast<size_t>(tree.num_leaves));
    ParallelFor(tree.num_leaves, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) tree.nodes[tree.num_leaves + i] = leaves[i];
    });
    for (uint32_t level_size = tree.num_leaves / 2; level_size >= 1; level_size /= 2) {
        ParallelFor(level_size, 1u << 14, [&](uint64_t b, uint64_t e) {
            for (uint64_t i = b; i < e; ++i) {
                const uint64_t k = level_size + i;
                tree.nodes[k] = PoseidonMerkleHash(tree.nodes[2 * k], tree.nodes[2 * k + 1]);
            }
        });
        if (level_size == 1) break;
    }
    return tree;
}

// ----- serialization helpers -----
void WriteU8(std::vector<unsigned char>& out, uint8_t v) { out.push_back(v); }
void WriteU32LE(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xFF));
}
void WriteU64LE(std::vector<unsigned char>& out, uint64_t v)
{
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<unsigned char>((v >> (8 * i)) & 0xFF));
}
void WriteFp(std::vector<unsigned char>& out, Fp v)
{
    unsigned char buf[8];
    v.Serialize(buf);
    out.insert(out.end(), buf, buf + 8);
}
void WriteDigest(std::vector<unsigned char>& out, const std::array<Fp, stark::POSEIDON_CAPACITY>& d)
{
    for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) WriteFp(out, d[i]);
}
void WriteMerklePathOut(std::vector<unsigned char>& out, const MerklePath& path)
{
    for (const auto& s : path.siblings) WriteDigest(out, s);
}

class CommitProofReader {
    const unsigned char* m_data;
    size_t m_size;
    size_t m_pos{0};
public:
    explicit CommitProofReader(std::span<const unsigned char> data) : m_data(data.data()), m_size(data.size()) {}
    bool HasBytes(size_t n) const { return n <= m_size - m_pos; }
    size_t Remaining() const { return m_size - m_pos; }
    bool ReadBytes(unsigned char* out, size_t n) { if (!HasBytes(n)) return false; std::memcpy(out, m_data + m_pos, n); m_pos += n; return true; }
    bool ReadU8(uint8_t& out) { if (!HasBytes(1)) return false; out = m_data[m_pos++]; return true; }
    bool ReadU32LE(uint32_t& out) { if (!HasBytes(4)) return false; out = 0; for (int i = 3; i >= 0; --i) out = (out << 8) | m_data[m_pos + (size_t)i]; m_pos += 4; return true; }
    bool ReadU64LE(uint64_t& out) { if (!HasBytes(8)) return false; out = 0; for (int i = 7; i >= 0; --i) out = (out << 8) | m_data[m_pos + (size_t)i]; m_pos += 8; return true; }
    bool ReadFp(Fp& out) { if (!HasBytes(8)) return false; unsigned char buf[8]; std::memcpy(buf, m_data + m_pos, 8); m_pos += 8; return Fp::Deserialize(buf, out); }
    bool ReadDigest(std::array<Fp, stark::POSEIDON_CAPACITY>& out) { for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) if (!ReadFp(out[i])) return false; return true; }
    bool ReadMerklePathIn(MerklePath& path, uint32_t depth) { path.siblings.resize(depth); for (uint32_t i = 0; i < depth; ++i) if (!ReadDigest(path.siblings[i])) return false; return true; }
};

bool ValidateCommitParams(const CommitStarkProof& p)
{
    if (!IsPow2(p.trace_length) || p.trace_length != N) return false;
    if (p.num_columns != COMMIT_NUM_COLUMNS) return false;
    if (p.blowup_factor != COMMIT_BLOWUP_FACTOR) return false;
    if (p.num_queries != COMMIT_NUM_QUERIES) return false;
    if (p.fri_layers == 0 || p.fri_layers != CanonicalFriLayers(p.trace_length)) return false;
    if (p.cx.size() != 32) return false;
    return true;
}

} // namespace

// ============================================================================
// Exact length + deserialization
// ============================================================================

uint64_t CommitProofExactLength()
{
    const uint32_t fri_layers = CanonicalFriLayers(N);
    const uint64_t lde = static_cast<uint64_t>(N) * COMMIT_BLOWUP_FACTOR;
    const uint32_t depth = Log2Exact(lde);
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), fri_layers, final_domain)) return 0;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, COMMIT_BLOWUP_FACTOR, final_len)) return 0;

    const uint64_t header = 4 + 1 + 4 * 5 + 8; // magic+ver + 5 u32 + grinding nonce
    const uint64_t publics = 32;               // cx
    const uint64_t commitments = 2 * 32;
    const uint64_t ood = (2ULL * COMMIT_NUM_COLUMNS + 1) * 8;
    const uint64_t fri_commits = static_cast<uint64_t>(fri_layers) * 32;
    const uint64_t fri_final = static_cast<uint64_t>(final_len) * 8;
    uint64_t per_query = static_cast<uint64_t>(COMMIT_NUM_COLUMNS) * 8 + static_cast<uint64_t>(depth) * 32;
    per_query += 8 + static_cast<uint64_t>(depth) * 32;
    for (uint32_t l = 0; l < fri_layers; ++l) per_query += 2 * 8 + static_cast<uint64_t>(depth - 1 - l) * 32;
    return header + publics + commitments + ood + fri_commits + fri_final +
           static_cast<uint64_t>(COMMIT_NUM_QUERIES) * per_query;
}

bool DeserializeCommitProof(std::span<const unsigned char> data, CommitStarkProof& proof)
{
    if (data.size() > COMMIT_MAX_PROOF_BYTES) return false;
    if (data.size() < 33) return false;
    CommitProofReader reader(data);
    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, COMMIT_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version) || version != COMMIT_PROOF_VERSION) return false;
    if (!reader.ReadU32LE(proof.trace_length)) return false;
    if (!reader.ReadU32LE(proof.num_columns)) return false;
    if (!reader.ReadU32LE(proof.blowup_factor)) return false;
    if (!reader.ReadU32LE(proof.num_queries)) return false;
    if (!reader.ReadU32LE(proof.fri_layers)) return false;
    if (!reader.ReadU64LE(proof.grinding_nonce)) return false;

    proof.cx.assign(32, 0);
    if (!reader.ReadBytes(proof.cx.data(), 32)) return false;

    if (!ValidateCommitParams(proof)) return false;
    if (data.size() != CommitProofExactLength()) return false;

    if (!reader.ReadDigest(proof.trace_commitment)) return false;
    if (!reader.ReadDigest(proof.constraint_commitment)) return false;

    proof.ood_trace_evals.assign(2, std::vector<Fp>(proof.num_columns));
    for (int f = 0; f < 2; ++f)
        for (uint32_t c = 0; c < proof.num_columns; ++c)
            if (!reader.ReadFp(proof.ood_trace_evals[f][c])) return false;
    proof.ood_constraint_evals.assign(1, Fp::Zero());
    if (!reader.ReadFp(proof.ood_constraint_evals[0])) return false;

    proof.fri_commitments.resize(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) if (!reader.ReadDigest(proof.fri_commitments[i])) return false;

    const uint64_t lde = static_cast<uint64_t>(proof.trace_length) * proof.blowup_factor;
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), proof.fri_layers, final_domain)) return false;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, proof.blowup_factor, final_len)) return false;
    proof.fri_final_coeffs.resize(final_len);
    for (uint32_t i = 0; i < final_len; ++i) if (!reader.ReadFp(proof.fri_final_coeffs[i])) return false;

    const uint32_t depth = Log2Exact(lde);
    proof.queries.resize(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        QueryProof& qp = proof.queries[q];
        qp.trace_values.resize(proof.num_columns);
        for (uint32_t c = 0; c < proof.num_columns; ++c) if (!reader.ReadFp(qp.trace_values[c])) return false;
        if (!reader.ReadMerklePathIn(qp.trace_path, depth)) return false;
        if (!reader.ReadFp(qp.constraint_value)) return false;
        if (!reader.ReadMerklePathIn(qp.constraint_path, depth)) return false;
        qp.fri_layers.resize(proof.fri_layers);
        uint32_t fri_depth = depth;
        for (uint32_t layer = 0; layer < proof.fri_layers; ++layer) {
            FriQueryLayer& fl = qp.fri_layers[layer];
            if (!reader.ReadFp(fl.value)) return false;
            if (!reader.ReadFp(fl.sibling_value)) return false;
            fri_depth = (fri_depth > 1) ? fri_depth - 1 : 0;
            if (!reader.ReadMerklePathIn(fl.path, fri_depth)) return false;
        }
    }
    if (reader.Remaining() != 0) return false;
    return true;
}

// ============================================================================
// Trace + control-column building (prover-side)
// ============================================================================

namespace {

using TraceCols = std::vector<std::vector<Fp>>;

//! Build the committed trace (24 cols x 32 rows) and the control columns for the
//! 30-round Poseidon sponge over `secret32`, writing the resulting Cx to
//! `cx_out`. Rows 0..29 hold the state entering each round, row 30 the output,
//! row 31 the inert (zero) tail. Returns false if the in-loop round arithmetic
//! diverges from the native stark::PoseidonHash.
bool BuildTrace(std::span<const unsigned char> secret32, unsigned char cx_out[32],
                TraceCols& trace, TraceCols& ctrl)
{
    trace.assign(COMMIT_NUM_COLUMNS, std::vector<Fp>(N, Fp::Zero()));
    BuildCommitCtrl(ctrl);
    const auto& mds = MdsMatrix();

    // Input state: 8 secret limbs in the rate lanes, capacity 8..10 = 0, and the
    // length-domain-separation state[11] += 8.
    std::array<Fp, WIDTH> st{};
    const std::array<Fp, 8> limbs = BytesToLimbs8(secret32);
    for (int i = 0; i < 8; ++i) st[i] = limbs[i];
    st[11] = Fp(static_cast<uint64_t>(8));

    for (uint32_t row = 0; row < N; ++row) {
        if (row > TOTAL_ROUNDS) {
            // Inert tail (row 31): pinned to zero (state + its sbox helper).
            for (uint32_t i = 0; i < WIDTH; ++i) {
                trace[COL_STATE + i][row] = Fp::Zero();
                trace[COL_SBOX + i][row] = Fp::Zero();
            }
            continue;
        }
        const bool is_round = row < TOTAL_ROUNDS;
        const bool is_full = is_round && IsFullRound(row);
        std::array<Fp, WIDTH> arc{}, sb{};
        for (uint32_t i = 0; i < WIDTH; ++i) {
            trace[COL_STATE + i][row] = st[i];
            arc[i] = st[i] + ctrl[CT_RC + i][row];
            sb[i] = arc[i].PowSeven();
            trace[COL_SBOX + i][row] = sb[i];
        }
        if (is_round) {
            std::array<Fp, WIDTH> ns{};
            for (uint32_t i = 0; i < WIDTH; ++i) {
                Fp acc = Fp::Zero();
                for (uint32_t j = 0; j < WIDTH; ++j) {
                    const Fp fed = (j == 0) ? sb[0] : (is_full ? sb[j] : arc[j]);
                    acc = acc + mds[i * WIDTH + j] * fed;
                }
                ns[i] = acc;
            }
            st = ns;
        }
    }
    // st now holds row TOTAL_ROUNDS (=30) state = the sponge output.
    Fp4ToBytes({st[0], st[1], st[2], st[3]}, cx_out);

    // Cross-check the in-loop arithmetic against the native reference (defence in
    // depth: any divergence from stark::PoseidonHash means the AIR would not
    // match the chain commitment).
    std::array<Fp, 8> input = limbs;
    const std::array<Fp, 4> ref = stark::PoseidonHash(input.data(), 8);
    for (int i = 0; i < 4; ++i) if (ref[i] != st[i]) return false;
    return true;
}

bool CheckTrace(const TraceCols& trace, const TraceCols& ctrl,
                const std::vector<BoundaryPoint>& boundary)
{
    std::vector<Fp> cur(COMMIT_NUM_COLUMNS), nxt(WIDTH), ctv(COMMIT_NUM_CTRL);
    for (uint32_t r = 0; r < N; ++r) {
        const uint32_t rn = (r + 1) % N;
        for (uint32_t c = 0; c < COMMIT_NUM_COLUMNS; ++c) cur[c] = trace[c][r];
        for (uint32_t c = 0; c < WIDTH; ++c) nxt[c] = trace[COL_STATE + c][rn];
        for (uint32_t c = 0; c < COMMIT_NUM_CTRL; ++c) ctv[c] = ctrl[c][r];
        RowView v{cur.data(), nxt.data(), ctv.data()};
        CheckVisitor chk;
        EmitConstraints(v, chk);
        if (!chk.ok) return false;
    }
    for (const BoundaryPoint& bp : boundary) {
        if (trace[bp.col][bp.row] != bp.expected) return false;
    }
    return true;
}

} // namespace

CommitAirStats GetCommitAirStats()
{
    CommitAirStats s;
    s.num_columns = COMMIT_NUM_COLUMNS;
    s.transition_constraints = NumTransitionConstraints();
    s.boundary_constraints = NumBoundary();
    s.max_constraint_degree = 7; // x^7 local S-box constraint
    s.rows = N;
    return s;
}

// ============================================================================
// The prover
// ============================================================================

std::vector<unsigned char> ProveCommitment(std::span<const unsigned char> secret32,
                                           std::span<const unsigned char> binding32,
                                           std::vector<unsigned char>& cx_out)
{
    if (secret32.size() != 32 || binding32.size() != 32) return {};

    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * COMMIT_BLOWUP_FACTOR;

    unsigned char cx_buf[32];
    TraceCols trace, ctrl;
    if (!BuildTrace(secret32, cx_buf, trace, ctrl)) return {};
    cx_out.assign(cx_buf, cx_buf + 32);
    const std::array<Fp, 4> cx_fp4 = BytesToFp4(cx_out);

    // Boundary points (rows/cols/expected) needed before coefficients; overwrite
    // coeffs after squeezing.
    std::vector<Fp> bc_placeholder(NumBoundary(), Fp::Zero());
    std::vector<BoundaryPoint> boundary = CommitBoundaryPoints(cx_fp4, bc_placeholder);

    if (!CheckTrace(trace, ctrl, boundary)) {
        for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        return {};
    }

    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);
    std::vector<std::vector<Fp>> trace_polys(COMMIT_NUM_COLUMNS);
    std::vector<std::vector<Fp>> lde(COMMIT_NUM_COLUMNS);
    ParallelFor(COMMIT_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            lde[col] = stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    std::vector<std::vector<Fp>> ctrl_polys(COMMIT_NUM_CTRL);
    std::vector<std::vector<Fp>> ctrl_lde(COMMIT_NUM_CTRL);
    for (uint32_t col = 0; col < COMMIT_NUM_CTRL; ++col) {
        ctrl_polys[col] = ctrl[col];
        stark::INTT(ctrl_polys[col], omega_trace);
        ctrl_lde[col] = stark::EvaluateOnCoset(ctrl_polys[col], static_cast<uint32_t>(LDE), coset_shift);
    }

    // ----- Trace commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf(COMMIT_NUM_COLUMNS);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t col = 0; col < COMMIT_NUM_COLUMNS; ++col) leaf[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), COMMIT_NUM_COLUMNS);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    // ----- Fiat-Shamir. -----
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, cx_out);
    channel.AbsorbDigest(trace_tree.Root());
    CommitCoeffs coeffs;
    SqueezeCommitCoeffs(channel, coeffs);
    boundary = CommitBoundaryPoints(cx_fp4, coeffs.bc);

    // ----- Constraint composition on the LDE. -----
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(COMMIT_BLOWUP_FACTOR);
    {
        const Fp shift_n = coset_shift.Pow(N);
        const Fp w_n = omega_lde.Pow(N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < COMMIT_BLOWUP_FACTOR; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        BatchInverse(zh_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 14;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK);
            std::vector<Fp> cur(COMMIT_NUM_COLUMNS), nxt(WIDTH), ctv(COMMIT_NUM_CTRL);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + COMMIT_BLOWUP_FACTOR) % LDE;
                    for (uint32_t c = 0; c < COMMIT_NUM_COLUMNS; ++c) cur[c] = lde[c][i];
                    for (uint32_t c = 0; c < WIDTH; ++c) nxt[c] = lde[COL_STATE + c][next_i];
                    for (uint32_t c = 0; c < COMMIT_NUM_CTRL; ++c) ctv[c] = ctrl_lde[c][i];
                    RowView v{cur.data(), nxt.data(), ctv.data()};
                    CompositionVisitor comp{coeffs.tc.data()};
                    EmitConstraints(v, comp);
                    constraint_lde[i] = comp.acc * zh_inv[i % COMMIT_BLOWUP_FACTOR];
                }
                for (const BoundaryPoint& bp : boundary) {
                    const Fp point = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
            }
        });
    }

    // ----- Constraint commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 14, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) constraint_leaves[i] = PoseidonHash(&constraint_lde[i], 1);
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    // ----- OOD evaluations. -----
    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(COMMIT_NUM_COLUMNS));
    ParallelFor(COMMIT_NUM_COLUMNS, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            ood_trace[0][col] = stark::EvaluatePolynomial(trace_polys[col], z);
            ood_trace[1][col] = stark::EvaluatePolynomial(trace_polys[col], z_g);
        }
    });

    std::vector<Fp> constraint_coeffs = constraint_lde;
    stark::INTT(constraint_coeffs, omega_lde);
    {
        const Fp sinv = coset_shift.Inv();
        Fp sp = Fp::One();
        for (uint64_t i = 0; i < LDE; ++i) { constraint_coeffs[i] = constraint_coeffs[i] * sp; sp = sp * sinv; }
    }
    const Fp ood_constraint = stark::EvaluatePolynomial(constraint_coeffs, z);
    constraint_coeffs.clear(); constraint_coeffs.shrink_to_fit();

    for (int f = 0; f < 2; ++f)
        for (uint32_t c = 0; c < COMMIT_NUM_COLUMNS; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    // ----- DEEP. -----
    std::vector<Fp> alphas(COMMIT_NUM_COLUMNS), betas(COMMIT_NUM_COLUMNS);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();

    std::vector<Fp> deep_evals(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 15;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 2, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> dz(CHUNK), dzg(CHUNK);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                bool ok_chunk = true;
                for (uint64_t j = 0; j < n; ++j) { dz[j] = x - z; dzg[j] = x - z_g; if (dz[j].IsZero() || dzg[j].IsZero()) ok_chunk = false; x = x * omega_lde; }
                if (!ok_chunk) continue;
                BatchInverse(std::span<Fp>(dz.data(), n));
                BatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < COMMIT_NUM_COLUMNS; ++c) {
                        val = val + alphas[c] * (lde[c][i] - ood_trace[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - ood_trace[1][c]) * dzg[j];
                    }
                    val = val + gamma * (constraint_lde[i] - ood_constraint) * dz[j];
                    deep_evals[i] = val;
                }
            }
        });
    }

    // ----- FRI. -----
    std::vector<Fp> cur_evals = std::move(deep_evals);
    uint64_t cur_size = LDE;
    Fp fri_shift = coset_shift;
    Fp fri_g = omega_lde;
    std::vector<MerkleTree> fri_trees;
    std::vector<std::vector<Fp>> fri_layer_evals;
    std::vector<Fp> fri_alphas;
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> fri_roots;
    fri_layer_evals.push_back(cur_evals);

    for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) {
        const uint64_t half = cur_size / 2;
        std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> pair_leaves(half);
        ParallelFor(half, 1u << 14, [&](uint64_t b, uint64_t e) {
            for (uint64_t j = b; j < e; ++j) { Fp pr[2] = {cur_evals[j], cur_evals[j + half]}; pair_leaves[j] = PoseidonHash(pr, 2); }
        });
        fri_trees.push_back(BuildMerkleParallel(pair_leaves));
        fri_roots.push_back(fri_trees.back().Root());
        channel.AbsorbDigest(fri_roots.back());
        const Fp alpha = channel.SqueezeField();
        fri_alphas.push_back(alpha);
        std::vector<Fp> next_evals(half);
        const Fp fri_shift_inv = fri_shift.Inv();
        const Fp fri_g_inv = fri_g.Inv();
        ParallelFor(half, 1u << 14, [&](uint64_t b, uint64_t e) {
            Fp x_inv = fri_shift_inv * fri_g_inv.Pow(b);
            for (uint64_t j = b; j < e; ++j) {
                const Fp f_x = cur_evals[j];
                const Fp f_neg_x = cur_evals[j + half];
                const Fp even = (f_x + f_neg_x) * TWO_INV;
                const Fp odd = (f_x - f_neg_x) * TWO_INV * x_inv;
                next_evals[j] = even + alpha * odd;
                x_inv = x_inv * fri_g_inv;
            }
        });
        fri_layer_evals.push_back(next_evals);
        cur_evals = std::move(next_evals);
        cur_size = half;
        fri_g = fri_g * fri_g;
        fri_shift = fri_shift * fri_shift;
    }

    uint32_t final_poly_len = 0;
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), COMMIT_BLOWUP_FACTOR, final_poly_len)) return {};
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    // ----- Grinding. -----
    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < COMMIT_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    // ----- Query indices. -----
    std::vector<uint64_t> query_indices;
    query_indices.reserve(COMMIT_NUM_QUERIES);
    while (query_indices.size() < COMMIT_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    // ----- Serialize. -----
    std::vector<unsigned char> proof;
    proof.reserve(CommitProofExactLength());
    for (uint8_t b : COMMIT_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, COMMIT_PROOF_VERSION);
    WriteU32LE(proof, N);
    WriteU32LE(proof, COMMIT_NUM_COLUMNS);
    WriteU32LE(proof, COMMIT_BLOWUP_FACTOR);
    WriteU32LE(proof, COMMIT_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    proof.insert(proof.end(), cx_out.begin(), cx_out.end());
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < COMMIT_NUM_COLUMNS; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < COMMIT_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < COMMIT_NUM_COLUMNS; ++c) WriteFp(proof, lde[c][idx]);
        WriteMerklePathOut(proof, trace_tree.GetPath(static_cast<uint32_t>(idx)));
        WriteFp(proof, constraint_lde[idx]);
        WriteMerklePathOut(proof, constraint_tree.GetPath(static_cast<uint32_t>(idx)));
        uint64_t fri_idx = idx;
        uint64_t fri_domain = LDE;
        for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) {
            const uint64_t half = fri_domain / 2;
            const uint64_t sib_idx = (fri_idx < half) ? fri_idx + half : fri_idx - half;
            WriteFp(proof, fri_layer_evals[layer][fri_idx]);
            WriteFp(proof, fri_layer_evals[layer][sib_idx]);
            const uint64_t small_idx = fri_idx % half;
            WriteMerklePathOut(proof, fri_trees[layer].GetPath(static_cast<uint32_t>(small_idx)));
            fri_idx = small_idx;
            fri_domain = half;
        }
    }

    for (auto& col : trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
    for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));
    return proof;
}

// ============================================================================
// The verifier
// ============================================================================

bool VerifyCommitmentProofCore(const CommitStarkProof& proof, std::span<const unsigned char> binding32)
{
    if (!ValidateCommitParams(proof)) return false;
    if (binding32.size() != 32) return false;
    if (proof.queries.size() != proof.num_queries) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : proof.ood_trace_evals) if (frame.size() != proof.num_columns) return false;
    if (proof.ood_constraint_evals.size() != 1) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    const std::array<Fp, 4> cx_fp4 = BytesToFp4(proof.cx);

    // Rebuild the (public) control columns: selRound, selFull, and the 12
    // round-constant lanes — all deterministic from the fixed schedule.
    std::vector<std::vector<Fp>> ctrl;
    BuildCommitCtrl(ctrl);

    const Fp omega_trace = Fp::RootOfUnity(N);

    // Fiat-Shamir replay.
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, proof.cx);
    channel.AbsorbDigest(proof.trace_commitment);
    CommitCoeffs coeffs;
    SqueezeCommitCoeffs(channel, coeffs);
    const std::vector<BoundaryPoint> boundary = CommitBoundaryPoints(cx_fp4, coeffs.bc);

    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;

    for (const auto& frame : proof.ood_trace_evals) for (const Fp& val : frame) channel.AbsorbFp(val);
    channel.AbsorbFp(proof.ood_constraint_evals[0]);

    // All control columns at z (INTT each schedule column, evaluate at z).
    std::vector<Fp> ctrl_at_z(COMMIT_NUM_CTRL);
    for (uint32_t c = 0; c < COMMIT_NUM_CTRL; ++c) {
        std::vector<Fp> poly = ctrl[c];
        stark::INTT(poly, omega_trace);
        ctrl_at_z[c] = stark::EvaluatePolynomial(poly, z);
    }

    // OOD composition identity.
    {
        RowView v{proof.ood_trace_evals[0].data(), proof.ood_trace_evals[1].data(), ctrl_at_z.data()};
        CompositionVisitor comp{coeffs.tc.data()};
        EmitConstraints(v, comp);
        const Fp zh = z.Pow(N) - Fp::One();
        if (zh.IsZero()) return false;
        Fp expected = comp.acc * zh.Inv();
        for (const BoundaryPoint& bp : boundary) {
            const Fp denom = z - g.Pow(bp.row);
            if (denom.IsZero()) return false;
            expected = expected + bp.coeff * (proof.ood_trace_evals[0][bp.col] - bp.expected) * denom.Inv();
        }
        if (expected != proof.ood_constraint_evals[0]) return false;
    }

    // DEEP challenges + FRI transcript + grinding + queries.
    std::vector<Fp> alphas, betas, gammas;
    alphas.reserve(proof.num_columns); betas.reserve(proof.num_columns);
    for (uint32_t i = 0; i < proof.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < proof.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) { channel.AbsorbDigest(proof.fri_commitments[i]); fri_alphas.push_back(channel.SqueezeField()); }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(proof.grinding_nonce) < COMMIT_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(proof.grinding_nonce);

    const uint64_t lde_domain_size = static_cast<uint64_t>(N) * proof.blowup_factor;
    const Fp g_lde = Fp::RootOfUnity(lde_domain_size);
    const Fp coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    if (lde_domain_size <= proof.num_queries) return false;
    std::vector<uint64_t> query_indices;
    query_indices.reserve(proof.num_queries);
    while (query_indices.size() < proof.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde_domain_size);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<Fp> deep_values;
    deep_values.reserve(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        const QueryProof& qp = proof.queries[q];
        const uint64_t idx = query_indices[q];
        if (qp.trace_values.size() != proof.num_columns) return false;
        const auto trace_leaf = PoseidonHash(qp.trace_values.data(), qp.trace_values.size());
        if (!VerifyMerklePathLocal(proof.trace_commitment, idx, trace_leaf, qp.trace_path)) return false;
        const auto constraint_leaf = PoseidonHash(&qp.constraint_value, 1);
        if (!VerifyMerklePathLocal(proof.constraint_commitment, idx, constraint_leaf, qp.constraint_path)) return false;
        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp deep_val;
        if (!ComputeDeepValueLocal(qp.trace_values, qp.constraint_value, proof.ood_trace_evals,
                                   proof.ood_constraint_evals, x, z, z_g, alphas, betas, gammas, deep_val))
            return false;
        deep_values.push_back(deep_val);
    }
    return VerifyFRILocal(proof, fri_alphas, query_indices, deep_values, lde_domain_size, coset_shift);
}

} // namespace QSAVE::seedproof::commitair
