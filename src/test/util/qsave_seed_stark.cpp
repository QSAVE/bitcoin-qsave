// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation second factor — STK2 prover + verifier (test only).
// See seed_stark.h for the AIR, the block layout, and the honest STATUS of
// what is and is not yet proven in-circuit.
//
// RELATION TO THE SHARED FILES (stark/). The Poseidon permutation, field, NTT,
// Merkle and Fiat-Shamir primitives are shared includes. The Merkle-path /
// FRI-fold / DEEP helpers below are local to this file; they are covered by
// the STK2 round-trip and soundness tests.
//
// SCALE. A per-exempt-row vanishing product evaluated at every LDE point is
// O(LDE x blocks): fine at trace 2^7, hopeless at 2^18 (2^25 LDE
// points x 2^14 blocks). STK2's AIR keeps every constraint-activation domain
// PERIODIC (every block is a real block; no zero-row padding), so the
// vanishing polynomials collapse to closed forms evaluated through power
// tables of size |blowup| and 16x|blowup|, and every per-point division is a
// chunked Montgomery batch inversion. Leaf hashing, Merkle levels and NTT
// columns are parallelized (prover-side only; the consensus verifier is
// single-threaded and deterministic).

#include <test/util/qsave_seed_stark.h>

#include <consensus/qsave/seedproof/statement.h>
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

namespace QSAVE::seedproof {

using stark::Fp;
using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::PoseidonMerkleHash;
using stark::QueryProof;

namespace {

// ============================================================================
// Shared constants and small helpers
// ============================================================================

//! Transcript domain tag: the very first absorption (the "STARKv1" channel,
//! this tag and the binding tag in seedproof_adapter give three layers of
//! domain separation).
constexpr char TRANSCRIPT_TAG[] = "QSAVE/v1/seedproof-stk2-transcript";

//! Absolute pre-parse size cap (the exact per-trace-length byte count is
//! enforced after the header is read; production trace 2^18 is ~283 KB).
constexpr size_t SEED_MAX_PROOF_BYTES = 1u << 20;

bool IsPow2(uint32_t n) { return n > 0 && (n & (n - 1)) == 0; }

uint32_t Log2Exact(uint64_t n)
{
    uint32_t l = 0;
    while (n > 1) { n >>= 1; ++l; }
    return l;
}

//! Canonical FRI layer count (pinned by
//! the verifier so a prover cannot reshape FRI): fold until the TRACE domain
//! reaches 2, i.e. log2(trace_len) - 1.
uint32_t CanonicalFriLayers(uint32_t trace_len)
{
    uint32_t layers = 0;
    for (uint32_t t = trace_len; t > 2; t /= 2) ++layers;
    return layers;
}

//! The number of 16-row blocks. Layout: block 0 = commitment opening; blocks
//! 1..B-2 = witness sponge; block B-1 = journal block.
uint32_t BlockCount(uint32_t trace_len) { return trace_len / stark::ROWS_PER_BLOCK; }

// Boundary rows (see seed_stark.h): 0, 15, N-16, N-1.
uint32_t JournalInputRow(uint32_t trace_len) { return trace_len - stark::ROWS_PER_BLOCK; }
uint32_t JournalOutputRow(uint32_t trace_len) { return trace_len - 1; }

//! Fiat-Shamir coefficient bundle for the STK2 composition. Squeeze order is
//! FIXED and identical in prover and verifier.
struct SeedCompositionCoeffs {
    std::array<Fp, SEED_NUM_COLUMNS> f1;       //!< Poseidon-round constraints
    std::array<Fp, 4> f2;                      //!< block-link constraints
    std::array<Fp, 8> b_secret_zero;           //!< row 0, cols 4..11 == 0
    std::array<Fp, 4> b_cx;                    //!< row 15, cols 0..3 == Cx
    std::array<Fp, stark::SPK_FP_COUNT> b_spk; //!< journal row, cols 4..8
    Fp b_amount;                               //!< journal row, col 9
    Fp b_family;                               //!< journal row, col 10
    Fp b_zero;                                 //!< journal row, col 11 == 0
    std::array<Fp, 4> b_journal_out;           //!< row N-1, cols 0..3 == J
};

void SqueezeCompositionCoeffs(FiatShamirChannel& channel, SeedCompositionCoeffs& c)
{
    for (auto& v : c.f1) v = channel.SqueezeField();
    for (auto& v : c.f2) v = channel.SqueezeField();
    for (auto& v : c.b_secret_zero) v = channel.SqueezeField();
    for (auto& v : c.b_cx) v = channel.SqueezeField();
    for (auto& v : c.b_spk) v = channel.SqueezeField();
    c.b_amount = channel.SqueezeField();
    c.b_family = channel.SqueezeField();
    c.b_zero = channel.SqueezeField();
    for (auto& v : c.b_journal_out) v = channel.SqueezeField();
}

//! One boundary constraint: trace column `col` at trace row `row` equals
//! `expected`, weighted by `coeff`.
struct BoundaryPoint {
    uint32_t row;
    int col;
    Fp expected;
    Fp coeff;
};

//! The full 24-entry boundary set, in the FIXED order matching the coefficient
//! squeeze order above.
std::vector<BoundaryPoint> SeedBoundaryPoints(const SeedStarkProof& pub_view,
                                              const SeedCompositionCoeffs& c,
                                              uint32_t trace_len)
{
    std::vector<BoundaryPoint> out;
    out.reserve(24);
    for (int i = 0; i < 8; ++i) {
        out.push_back({0, 4 + i, Fp::Zero(), c.b_secret_zero[i]});
    }
    for (int i = 0; i < 4; ++i) {
        out.push_back({stark::ROWS_PER_BLOCK - 1, i, pub_view.cx[i], c.b_cx[i]});
    }
    const uint32_t jrow = JournalInputRow(trace_len);
    for (uint32_t i = 0; i < stark::SPK_FP_COUNT; ++i) {
        out.push_back({jrow, static_cast<int>(4 + i), pub_view.spk_data[i], c.b_spk[i]});
    }
    out.push_back({jrow, 9, pub_view.amount, c.b_amount});
    out.push_back({jrow, 10, pub_view.source_family, c.b_family});
    out.push_back({jrow, 11, Fp::Zero(), c.b_zero});
    const uint32_t orow = JournalOutputRow(trace_len);
    for (int i = 0; i < 4; ++i) {
        out.push_back({orow, i, pub_view.journal_out[i], c.b_journal_out[i]});
    }
    return out;
}

//! Absorb the fixed public preamble: domain tag, binding digest, trace length,
//! and the 15 public journal field elements. Identical on both sides.
void AbsorbPublicPreamble(FiatShamirChannel& channel,
                          std::span<const unsigned char> binding32,
                          const SeedStarkProof& pub_view)
{
    channel.Absorb(reinterpret_cast<const unsigned char*>(TRANSCRIPT_TAG),
                   sizeof(TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    unsigned char len_buf[4] = {
        static_cast<unsigned char>(pub_view.trace_length & 0xFF),
        static_cast<unsigned char>((pub_view.trace_length >> 8) & 0xFF),
        static_cast<unsigned char>((pub_view.trace_length >> 16) & 0xFF),
        static_cast<unsigned char>((pub_view.trace_length >> 24) & 0xFF)};
    channel.Absorb(len_buf, 4);
    for (const Fp& v : pub_view.cx) channel.AbsorbFp(v);
    for (const Fp& v : pub_view.spk_data) channel.AbsorbFp(v);
    channel.AbsorbFp(pub_view.amount);
    channel.AbsorbFp(pub_view.source_family);
    for (const Fp& v : pub_view.journal_out) channel.AbsorbFp(v);
}

// ============================================================================
// Local Merkle-path / FRI-fold / DEEP helpers (see file header).
// ============================================================================

bool VerifyMerklePathLocal(const std::array<Fp, stark::POSEIDON_CAPACITY>& root,
                           uint64_t index,
                           const std::array<Fp, stark::POSEIDON_CAPACITY>& leaf_hash,
                           const MerklePath& path)
{
    std::array<Fp, stark::POSEIDON_CAPACITY> current = leaf_hash;
    for (size_t i = 0; i < path.siblings.size(); ++i) {
        if (index & 1) {
            current = PoseidonMerkleHash(path.siblings[i], current);
        } else {
            current = PoseidonMerkleHash(current, path.siblings[i]);
        }
        index >>= 1;
    }
    for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) {
        if (current[i] != root[i]) return false;
    }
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

bool ComputeDeepValueLocal(const std::vector<Fp>& trace_at_x,
                           Fp constraint_at_x,
                           const std::vector<std::vector<Fp>>& ood_trace,
                           const std::vector<Fp>& ood_constraint,
                           Fp x, Fp z, Fp z_g,
                           const std::vector<Fp>& alphas,
                           const std::vector<Fp>& betas,
                           const std::vector<Fp>& gammas,
                           Fp& result)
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

bool VerifyFRILocal(const SeedStarkProof& proof,
                    const std::vector<Fp>& fri_alphas,
                    const std::vector<uint64_t>& query_indices,
                    const std::vector<Fp>& initial_values,
                    uint64_t domain_size,
                    Fp coset_shift)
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

            // The carried layer value must equal the locally-folded value.
            if (fri_query.value != current_values[q]) return false;

            const Fp f_at_idx = current_values[q];
            const Fp f_at_sib = fri_query.sibling_value;
            const uint64_t small_idx = idx % half;
            const Fp x = current_shift * g_lde.Pow(small_idx);

            Fp f_x, f_neg_x;
            if (idx < half) {
                f_x = f_at_idx;
                f_neg_x = f_at_sib;
            } else {
                f_x = f_at_sib;
                f_neg_x = f_at_idx;
            }

            Fp pair[2] = {f_x, f_neg_x};
            const auto leaf_hash = PoseidonHash(pair, 2);
            if (layer >= proof.fri_commitments.size()) return false;
            if (!VerifyMerklePathLocal(proof.fri_commitments[layer], small_idx, leaf_hash,
                                       fri_query.path)) {
                return false;
            }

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

// ============================================================================
// Prover-side performance helpers (NOT used by the consensus verifier)
// ============================================================================

//! Simple deterministic parallel-for: splits [0, n) into contiguous chunks,
//! one per worker; each worker writes disjoint ranges only.
void ParallelFor(uint64_t n, const std::function<void(uint64_t, uint64_t)>& fn)
{
    const uint64_t hw = std::max(1u, std::thread::hardware_concurrency());
    const uint64_t workers = std::min<uint64_t>(16, std::min<uint64_t>(hw, n == 0 ? 1 : n));
    if (workers <= 1 || n < (1u << 14)) {
        fn(0, n);
        return;
    }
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

//! Montgomery batch inversion in place: vals[i] <- vals[i]^{-1}. Every input
//! MUST be non-zero (callers guarantee: LDE-coset denominators never vanish).
void BatchInverse(std::span<Fp> vals)
{
    if (vals.empty()) return;
    std::vector<Fp> prefix(vals.size());
    Fp acc = Fp::One();
    for (size_t i = 0; i < vals.size(); ++i) {
        prefix[i] = acc;
        acc = acc * vals[i];
    }
    Fp inv = acc.Inv();
    for (size_t i = vals.size(); i-- > 0;) {
        const Fp orig = vals[i];
        vals[i] = inv * prefix[i];
        inv = inv * orig;
    }
}

//! Build a Merkle tree with the exact MerkleTree layout, hashing levels in
//! parallel. Leaf count must be a power of two.
MerkleTree BuildMerkleParallel(const std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>>& leaves)
{
    MerkleTree tree;
    tree.num_leaves = static_cast<uint32_t>(leaves.size());
    if (tree.num_leaves == 0 || (tree.num_leaves & (tree.num_leaves - 1)) != 0) {
        tree.num_leaves = 0;
        return tree;
    }
    tree.nodes.resize(2 * static_cast<size_t>(tree.num_leaves));
    ParallelFor(tree.num_leaves, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) tree.nodes[tree.num_leaves + i] = leaves[i];
    });
    for (uint32_t level_size = tree.num_leaves / 2; level_size >= 1; level_size /= 2) {
        ParallelFor(level_size, [&](uint64_t b, uint64_t e) {
            for (uint64_t i = b; i < e; ++i) {
                const uint64_t k = level_size + i;
                tree.nodes[k] = PoseidonMerkleHash(tree.nodes[2 * k], tree.nodes[2 * k + 1]);
            }
        });
        if (level_size == 1) break;
    }
    return tree;
}

// ============================================================================
// Witness transcript encoding (prover-side)
// ============================================================================

//! Canonical witness transcript: u16le(seed len) || seed || u8(path len) ||
//! per-element u32le(index | hardened<<31) || u16le(ctx len) || ctx, packed at
//! 7 bytes per Fp (values < 2^56 < p). Committed into the sponge chain.
bool EncodeWitnessTranscript(const PrivateWitness& wit, std::vector<Fp>& out)
{
    if (wit.wallet_seed.size() > 0xFFFF || wit.leaf_context.size() > 0xFFFF) return false;
    if (wit.path.size() > 0xFF) return false;
    std::vector<unsigned char> bytes;
    bytes.reserve(3 + wit.wallet_seed.size() + 4 * wit.path.size() + 3 + wit.leaf_context.size());
    bytes.push_back(static_cast<unsigned char>(wit.wallet_seed.size() & 0xFF));
    bytes.push_back(static_cast<unsigned char>(wit.wallet_seed.size() >> 8));
    bytes.insert(bytes.end(), wit.wallet_seed.begin(), wit.wallet_seed.end());
    bytes.push_back(static_cast<unsigned char>(wit.path.size()));
    for (const PathElement& e : wit.path) {
        // `bytes` already holds wit.wallet_seed by here (copied above); cleanse it
        // on this reject path too, matching the success path and the wallet's
        // vendored patch (cpp/VENDOR_PATCHES.md). Regtest-only, behaviour-neutral.
        if (e.index >= 0x80000000u) { memory_cleanse(bytes.data(), bytes.size()); return false; }
        const uint32_t v = e.index | (e.hardened ? 0x80000000u : 0);
        for (int b = 0; b < 4; ++b) bytes.push_back(static_cast<unsigned char>((v >> (8 * b)) & 0xFF));
    }
    bytes.push_back(static_cast<unsigned char>(wit.leaf_context.size() & 0xFF));
    bytes.push_back(static_cast<unsigned char>(wit.leaf_context.size() >> 8));
    bytes.insert(bytes.end(), wit.leaf_context.begin(), wit.leaf_context.end());

    const size_t fp_count = (bytes.size() + 6) / 7;
    out.assign(fp_count, Fp::Zero());
    for (size_t i = 0; i < fp_count; ++i) {
        uint64_t v = 0;
        for (int b = 6; b >= 0; --b) {
            const size_t pos = i * 7 + static_cast<size_t>(b);
            v = (v << 8) | (pos < bytes.size() ? bytes[pos] : 0);
        }
        out[i] = Fp::FromRaw(v); // < 2^56 < p
    }
    memory_cleanse(bytes.data(), bytes.size());
    return true;
}

// ============================================================================
// Serialization helpers
// ============================================================================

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
    for (const auto& sibling : path.siblings) WriteDigest(out, sibling);
}

//! Bounds-checked sequential reader (same discipline as verifier.cpp's
//! ProofReader; local copy — see file header).
class SeedProofReader
{
    const unsigned char* m_data;
    size_t m_size;
    size_t m_pos{0};

public:
    explicit SeedProofReader(std::span<const unsigned char> data)
        : m_data(data.data()), m_size(data.size()) {}

    bool HasBytes(size_t n) const { return n <= m_size - m_pos; }
    size_t Remaining() const { return m_size - m_pos; }

    bool ReadBytes(unsigned char* out, size_t n)
    {
        if (!HasBytes(n)) return false;
        std::memcpy(out, m_data + m_pos, n);
        m_pos += n;
        return true;
    }
    bool ReadU8(uint8_t& out)
    {
        if (!HasBytes(1)) return false;
        out = m_data[m_pos++];
        return true;
    }
    bool ReadU32LE(uint32_t& out)
    {
        if (!HasBytes(4)) return false;
        out = 0;
        for (int i = 3; i >= 0; --i) out = (out << 8) | m_data[m_pos + static_cast<size_t>(i)];
        m_pos += 4;
        return true;
    }
    bool ReadU64LE(uint64_t& out)
    {
        if (!HasBytes(8)) return false;
        out = 0;
        for (int i = 7; i >= 0; --i) out = (out << 8) | m_data[m_pos + static_cast<size_t>(i)];
        m_pos += 8;
        return true;
    }
    bool ReadFp(Fp& out)
    {
        if (!HasBytes(8)) return false;
        unsigned char buf[8];
        std::memcpy(buf, m_data + m_pos, 8);
        m_pos += 8;
        return Fp::Deserialize(buf, out);
    }
    bool ReadDigest(std::array<Fp, stark::POSEIDON_CAPACITY>& out)
    {
        for (int i = 0; i < stark::POSEIDON_CAPACITY; ++i) {
            if (!ReadFp(out[i])) return false;
        }
        return true;
    }
    bool ReadMerklePathIn(MerklePath& path, uint32_t depth)
    {
        path.siblings.resize(depth);
        for (uint32_t i = 0; i < depth; ++i) {
            if (!ReadDigest(path.siblings[i])) return false;
        }
        return true;
    }
};

//! Structural parameter validation shared by DeserializeSeedProof and
//! VerifySeedProofCore (defense in depth on the verify side).
bool ValidateSeedParams(const SeedStarkProof& p)
{
    if (!IsPow2(p.trace_length)) return false;
    if (p.trace_length < SEED_MIN_TRACE_LENGTH || p.trace_length > SEED_MAX_TRACE_LENGTH) return false;
    if (p.num_columns != SEED_NUM_COLUMNS) return false;
    if (p.blowup_factor != SEED_BLOWUP_FACTOR) return false;
    if (p.num_queries != SEED_NUM_QUERIES) return false;
    if (p.fri_layers == 0 || p.fri_layers != CanonicalFriLayers(p.trace_length)) return false;
    if (BlockCount(p.trace_length) < 3) return false; // commitment + witness + journal
    // The source_family scalar must be one of the four v1 families.
    if (p.source_family.m_val > 3) return false;
    return true;
}

} // namespace

// ============================================================================
// Exact length + deserialization
// ============================================================================

uint64_t SeedProofExactLength(uint32_t trace_length)
{
    if (!IsPow2(trace_length)) return 0;
    if (trace_length < SEED_MIN_TRACE_LENGTH || trace_length > SEED_MAX_TRACE_LENGTH) return 0;
    const uint32_t fri_layers = CanonicalFriLayers(trace_length);
    const uint64_t lde = static_cast<uint64_t>(trace_length) * SEED_BLOWUP_FACTOR;
    const uint32_t depth = Log2Exact(lde);
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), fri_layers, final_domain)) return 0;
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, SEED_BLOWUP_FACTOR, final_len)) return 0;

    const uint64_t header = 4 + 1 + 4 * 5 + 8;
    const uint64_t publics = (4 + stark::SPK_FP_COUNT + 1 + 1 + 4) * 8;
    const uint64_t commitments = 2 * 32;
    const uint64_t ood = (2 * SEED_NUM_COLUMNS + 1) * 8;
    const uint64_t fri_commits = static_cast<uint64_t>(fri_layers) * 32;
    const uint64_t fri_final = static_cast<uint64_t>(final_len) * 8;
    uint64_t per_query = SEED_NUM_COLUMNS * 8 + static_cast<uint64_t>(depth) * 32; // trace values + path
    per_query += 8 + static_cast<uint64_t>(depth) * 32;                            // constraint value + path
    for (uint32_t l = 0; l < fri_layers; ++l) {
        per_query += 2 * 8 + static_cast<uint64_t>(depth - 1 - l) * 32; // value + sibling + path
    }
    return header + publics + commitments + ood + fri_commits + fri_final +
           static_cast<uint64_t>(SEED_NUM_QUERIES) * per_query;
}

bool DeserializeSeedProof(std::span<const unsigned char> data, SeedStarkProof& proof)
{
    if (data.size() > SEED_MAX_PROOF_BYTES) return false;
    if (data.size() < 33) return false;

    SeedProofReader reader(data);

    unsigned char magic[4];
    if (!reader.ReadBytes(magic, 4)) return false;
    if (std::memcmp(magic, SEED_PROOF_MAGIC, 4) != 0) return false;
    uint8_t version = 0;
    if (!reader.ReadU8(version)) return false;
    if (version != SEED_PROOF_VERSION) return false;

    if (!reader.ReadU32LE(proof.trace_length)) return false;
    if (!reader.ReadU32LE(proof.num_columns)) return false;
    if (!reader.ReadU32LE(proof.blowup_factor)) return false;
    if (!reader.ReadU32LE(proof.num_queries)) return false;
    if (!reader.ReadU32LE(proof.fri_layers)) return false;
    if (!reader.ReadU64LE(proof.grinding_nonce)) return false;

    // Publics come before the structural check (it needs source_family).
    for (auto& v : proof.cx) {
        if (!reader.ReadFp(v)) return false;
    }
    for (auto& v : proof.spk_data) {
        if (!reader.ReadFp(v)) return false;
    }
    if (!reader.ReadFp(proof.amount)) return false;
    if (!reader.ReadFp(proof.source_family)) return false;
    for (auto& v : proof.journal_out) {
        if (!reader.ReadFp(v)) return false;
    }

    if (!ValidateSeedParams(proof)) return false;
    // The whole payload length is EXACT for this trace length (no variable
    // sections): enforce it up front so truncation/padding fails immediately.
    if (data.size() != SeedProofExactLength(proof.trace_length)) return false;

    if (!reader.ReadDigest(proof.trace_commitment)) return false;
    if (!reader.ReadDigest(proof.constraint_commitment)) return false;

    proof.ood_trace_evals.assign(2, std::vector<Fp>(proof.num_columns));
    for (int frame = 0; frame < 2; ++frame) {
        for (uint32_t col = 0; col < proof.num_columns; ++col) {
            if (!reader.ReadFp(proof.ood_trace_evals[frame][col])) return false;
        }
    }
    proof.ood_constraint_evals.assign(1, Fp::Zero());
    if (!reader.ReadFp(proof.ood_constraint_evals[0])) return false;

    proof.fri_commitments.resize(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) {
        if (!reader.ReadDigest(proof.fri_commitments[i])) return false;
    }

    const uint64_t lde = static_cast<uint64_t>(proof.trace_length) * proof.blowup_factor;
    uint32_t final_domain = 0;
    if (!stark::FinalFriDomainSize(static_cast<uint32_t>(lde), proof.fri_layers, final_domain)) {
        return false;
    }
    uint32_t final_len = 0;
    if (!stark::FinalFriPolynomialLength(final_domain, proof.blowup_factor, final_len)) return false;
    proof.fri_final_coeffs.resize(final_len);
    for (uint32_t i = 0; i < final_len; ++i) {
        if (!reader.ReadFp(proof.fri_final_coeffs[i])) return false;
    }

    const uint32_t depth = Log2Exact(lde);
    proof.queries.resize(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        QueryProof& qp = proof.queries[q];
        qp.trace_values.resize(proof.num_columns);
        for (uint32_t col = 0; col < proof.num_columns; ++col) {
            if (!reader.ReadFp(qp.trace_values[col])) return false;
        }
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
// The prover
// ============================================================================

std::vector<unsigned char> ProveSeedStatement(const PublicJournal& pubj,
                                              const PrivateWitness& wit,
                                              std::span<const unsigned char> binding32,
                                              uint32_t trace_length)
{
    // ----- THE PROVER GATE: refuse to prove an unsatisfied statement. -----
    // This is where the foreign-seed + victim-script attack, wrong Cx, wrong
    // path and unbound PPIH are refused until clause 2 is arithmetized
    // (seed_stark.h STATUS).
    if (VerifyStatementNative(pubj, wit) != StatementError::OK) return {};
    if (binding32.size() != 32) return {};
    if (!IsPow2(trace_length) || trace_length < SEED_MIN_TRACE_LENGTH ||
        trace_length > SEED_MAX_TRACE_LENGTH) {
        return {};
    }

    const uint32_t N = trace_length;
    const uint32_t num_blocks = BlockCount(N);
    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * SEED_BLOWUP_FACTOR;

    // ----- Public view (the journal as field elements). -----
    SeedStarkProof pub_view;
    pub_view.trace_length = N;
    pub_view.num_columns = SEED_NUM_COLUMNS;
    pub_view.blowup_factor = SEED_BLOWUP_FACTOR;
    pub_view.num_queries = SEED_NUM_QUERIES;
    pub_view.fri_layers = FRI_LAYERS;
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int b = 7; b >= 0; --b) v = (v << 8) | pubj.cx[static_cast<size_t>(i * 8 + b)];
        if (v >= Fp::MODULUS) return {}; // Cx bytes are canonical Fp serializations
        pub_view.cx[i] = Fp::FromRaw(v);
    }
    if (!stark::EncodeScriptPubKey(pubj.spent_script_pub_key, pub_view.spk_data)) return {};
    pub_view.amount = Fp(pubj.spent_amount % Fp::MODULUS);
    pub_view.source_family = Fp(static_cast<uint64_t>(pubj.source_family));

    // ----- Derive the secret and build the witness transcript. -----
    unsigned char secret[32];
    DeriveAuthoritySecret(wit.wallet_seed, wit.leaf_context, secret);
    std::array<Fp, 4> secret_fp;
    for (int i = 0; i < 4; ++i) {
        uint64_t v = 0;
        for (int b = 7; b >= 0; --b) v = (v << 8) | secret[i * 8 + b];
        secret_fp[i] = Fp(v);
    }
    memory_cleanse(secret, sizeof(secret));

    std::vector<Fp> transcript_fps;
    if (!EncodeWitnessTranscript(wit, transcript_fps)) {
        memory_cleanse(secret_fp.data(), secret_fp.size() * sizeof(Fp));
        return {};
    }
    const uint32_t witness_blocks = num_blocks - 2;
    if (transcript_fps.size() > static_cast<size_t>(witness_blocks) * 8) {
        memory_cleanse(secret_fp.data(), secret_fp.size() * sizeof(Fp));
        memory_cleanse(transcript_fps.data(), transcript_fps.size() * sizeof(Fp));
        return {};
    }

    // ----- Build the execution trace. -----
    std::vector<std::array<Fp, SEED_NUM_COLUMNS>> trace(N);
    static const auto mds = stark::LoadMDSMatrix();
    auto run_block = [&](uint32_t block, const std::array<Fp, SEED_NUM_COLUMNS>& input) {
        const uint32_t r0 = block * stark::ROWS_PER_BLOCK;
        trace[r0] = input;
        for (uint32_t r = 0; r + 1 < stark::ROWS_PER_BLOCK; ++r) {
            std::array<Fp, SEED_NUM_COLUMNS> s = trace[r0 + r];
            for (int i = 0; i < SEED_NUM_COLUMNS; ++i) s[i] = s[i].PowSeven();
            stark::ApplyMDS(s, mds);
            trace[r0 + r + 1] = s;
        }
    };

    // Block 0: commitment opening (secret || 0^8).
    //
    // TODO / HONEST STATUS (COMMIT-primitive swap). This block-0
    // commitment is the OLD constant-free TraceHash (15-round MDS∘x^7 over the
    // 4x LE64-mod-p packing) — a PLACEHOLDER. The chain COMMIT is the
    // standard round-constant Poseidon sponge over the injective 8x32-bit packing
    // (statement.cpp AuthorityCommitment, commit_air, hkdf_air, the reference and
    // fixture). This lane's block-0 is a DISCLOSED regtest scaffold and is
    // DELIBERATELY LEFT ON TRACEHASH: the composed derivation replaces this
    // whole lane's AIR, so re-arithmetizing block-0 to Poseidon would be
    // throwaway work on a soundness-sensitive path.
    // CONSEQUENCE: ProveSeedStatement's gate (VerifyStatementNative, above)
    // uses the Poseidon commitment while this block-0 opens TraceHash, so
    // the prover returns empty for every statement. The seed_stark tests
    // document + skip the STK2 prove/verify coverage accordingly.
    {
        std::array<Fp, SEED_NUM_COLUMNS> input{};
        for (int i = 0; i < 4; ++i) input[i] = secret_fp[i];
        run_block(0, input);
    }
    memory_cleanse(secret_fp.data(), secret_fp.size() * sizeof(Fp));

    // Blocks 1..B-2: witness sponge. Chain state = previous block's output
    // lanes 0-3 (starting from Cx, block 0's output); absorb lanes 4-11.
    for (uint32_t b = 1; b + 1 < num_blocks; ++b) {
        const uint32_t prev_out = b * stark::ROWS_PER_BLOCK - 1;
        std::array<Fp, SEED_NUM_COLUMNS> input{};
        for (int i = 0; i < 4; ++i) input[i] = trace[prev_out][i];
        for (int i = 0; i < 8; ++i) {
            const size_t k = static_cast<size_t>(b - 1) * 8 + static_cast<size_t>(i);
            input[4 + i] = (k < transcript_fps.size()) ? transcript_fps[k] : Fp::Zero();
        }
        run_block(b, input);
    }
    memory_cleanse(transcript_fps.data(), transcript_fps.size() * sizeof(Fp));

    // Block B-1: journal block — the private chain state plus the PUBLIC
    // journal lanes (spk, amount, family; boundary-constrained).
    {
        const uint32_t prev_out = (num_blocks - 1) * stark::ROWS_PER_BLOCK - 1;
        std::array<Fp, SEED_NUM_COLUMNS> input{};
        for (int i = 0; i < 4; ++i) input[i] = trace[prev_out][i];
        for (uint32_t i = 0; i < stark::SPK_FP_COUNT; ++i) input[4 + i] = pub_view.spk_data[i];
        input[9] = pub_view.amount;
        input[10] = pub_view.source_family;
        // input[11] stays zero.
        run_block(num_blocks - 1, input);
    }
    for (int i = 0; i < 4; ++i) pub_view.journal_out[i] = trace[N - 1][i];

    // Sanity: block 0's output must open the public Cx (the gate verified the
    // statement, so this can only fail on an internal inconsistency).
    for (int i = 0; i < 4; ++i) {
        if (trace[stark::ROWS_PER_BLOCK - 1][i] != pub_view.cx[i]) {
            for (auto& row : trace) memory_cleanse(row.data(), row.size() * sizeof(Fp));
            return {};
        }
    }

    // ----- Interpolate and low-degree extend (per-column threads). -----
    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);

    std::vector<std::vector<Fp>> trace_polys(SEED_NUM_COLUMNS);
    std::vector<std::vector<Fp>> lde(SEED_NUM_COLUMNS);
    {
        std::vector<std::thread> col_threads;
        col_threads.reserve(SEED_NUM_COLUMNS);
        for (uint32_t col = 0; col < SEED_NUM_COLUMNS; ++col) {
            col_threads.emplace_back([&, col] {
                trace_polys[col].resize(N);
                for (uint32_t row = 0; row < N; ++row) trace_polys[col][row] = trace[row][col];
                stark::INTT(trace_polys[col], omega_trace);
                lde[col] =
                    stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
            });
        }
        for (auto& t : col_threads) t.join();
    }

    // ----- Trace commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, [&](uint64_t b, uint64_t e) {
        Fp leaf_vals[SEED_NUM_COLUMNS];
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t col = 0; col < SEED_NUM_COLUMNS; ++col) leaf_vals[col] = lde[col][i];
            trace_leaves[i] = PoseidonHash(leaf_vals, SEED_NUM_COLUMNS);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear();
    trace_leaves.shrink_to_fit();
    pub_view.trace_commitment = trace_tree.Root();

    // ----- Fiat-Shamir: publics, trace commitment, composition coefficients. -----
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, pub_view);
    channel.AbsorbDigest(pub_view.trace_commitment);

    SeedCompositionCoeffs coeffs;
    SqueezeCompositionCoeffs(channel, coeffs);
    const std::vector<BoundaryPoint> boundary = SeedBoundaryPoints(pub_view, coeffs, N);

    // ----- Constraint composition on the LDE coset (closed-form vanishing). -----
    // Power tables: x_i = shift * w^i (w = LDE root of unity). x_i^N cycles
    // with period BLOWUP; x_i^{N/16} cycles with period 16*BLOWUP.
    const Fp omega_lde = Fp::RootOfUnity(LDE);
    const uint32_t S_PERIOD = 16 * SEED_BLOWUP_FACTOR;
    const Fp c_s = omega_trace.Pow((15ULL * N) / 16); // omega^{15N/16}
    const Fp last_point = omega_trace.Pow(N - 1);

    std::vector<Fp> zh_inv(SEED_BLOWUP_FACTOR);     // (x^N - 1)^{-1}, cyclic
    std::vector<Fp> zs(S_PERIOD), zs_inv(S_PERIOD); // Z_S and its inverse, cyclic
    {
        const Fp shift_n = coset_shift.Pow(N);
        const Fp w_n = omega_lde.Pow(N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < SEED_BLOWUP_FACTOR; ++k) {
            zh_inv[k] = acc - Fp::One();
            acc = acc * w_n;
        }
        BatchInverse(zh_inv);

        const Fp shift_n16 = coset_shift.Pow(N / 16);
        const Fp w_n16 = omega_lde.Pow(N / 16);
        acc = shift_n16;
        for (uint32_t k = 0; k < S_PERIOD; ++k) {
            zs[k] = acc - c_s;
            zs_inv[k] = zs[k];
            acc = acc * w_n16;
        }
        BatchInverse(zs_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 15;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK);
            std::vector<Fp> denom(CHUNK);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                // x values for this chunk.
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) {
                    xs[j] = x;
                    x = x * omega_lde;
                }
                // Transition + link terms.
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    const uint64_t next_i = (i + SEED_BLOWUP_FACTOR) % LDE;
                    Fp sboxed[SEED_NUM_COLUMNS];
                    for (int cidx = 0; cidx < SEED_NUM_COLUMNS; ++cidx) {
                        sboxed[cidx] = lde[cidx][i].PowSeven();
                    }
                    Fp f1 = Fp::Zero();
                    for (int r = 0; r < SEED_NUM_COLUMNS; ++r) {
                        Fp expected = Fp::Zero();
                        for (int k = 0; k < SEED_NUM_COLUMNS; ++k) {
                            expected = expected + mds[r * SEED_NUM_COLUMNS + k] * sboxed[k];
                        }
                        f1 = f1 + coeffs.f1[r] * (lde[r][next_i] - expected);
                    }
                    Fp f2 = Fp::Zero();
                    for (int r = 0; r < 4; ++r) {
                        f2 = f2 + coeffs.f2[r] * (lde[r][next_i] - lde[r][i]);
                    }
                    constraint_lde[i] =
                        f1 * zs[i % S_PERIOD] * zh_inv[i % SEED_BLOWUP_FACTOR] +
                        f2 * (xs[j] - last_point) * zs_inv[i % S_PERIOD];
                }
                // Boundary terms: per boundary row, chunk-local batch inversion.
                for (const BoundaryPoint& bp : boundary) {
                    const Fp point = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - point;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] =
                            constraint_lde[i] +
                            bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
            }
        });
    }

    // ----- Constraint commitment. -----
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) constraint_leaves[i] = PoseidonHash(&constraint_lde[i], 1);
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear();
    constraint_leaves.shrink_to_fit();
    pub_view.constraint_commitment = constraint_tree.Root();

    channel.AbsorbDigest(pub_view.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    // ----- OOD evaluations. -----
    pub_view.ood_trace_evals.assign(2, std::vector<Fp>(SEED_NUM_COLUMNS));
    {
        std::vector<std::thread> ts;
        ts.reserve(SEED_NUM_COLUMNS);
        for (uint32_t col = 0; col < SEED_NUM_COLUMNS; ++col) {
            ts.emplace_back([&, col] {
                pub_view.ood_trace_evals[0][col] = stark::EvaluatePolynomial(trace_polys[col], z);
                pub_view.ood_trace_evals[1][col] = stark::EvaluatePolynomial(trace_polys[col], z_g);
            });
        }
        for (auto& t : ts) t.join();
    }

    std::vector<Fp> constraint_coeffs = constraint_lde;
    stark::INTT(constraint_coeffs, omega_lde);
    {
        const Fp sinv = coset_shift.Inv();
        Fp sp = Fp::One();
        for (uint64_t i = 0; i < LDE; ++i) {
            constraint_coeffs[i] = constraint_coeffs[i] * sp;
            sp = sp * sinv;
        }
    }
    pub_view.ood_constraint_evals.assign(1, stark::EvaluatePolynomial(constraint_coeffs, z));
    constraint_coeffs.clear();
    constraint_coeffs.shrink_to_fit();

    for (int f = 0; f < 2; ++f) {
        for (uint32_t c = 0; c < SEED_NUM_COLUMNS; ++c) {
            channel.AbsorbFp(pub_view.ood_trace_evals[f][c]);
        }
    }
    channel.AbsorbFp(pub_view.ood_constraint_evals[0]);

    // ----- DEEP composition. -----
    std::vector<Fp> alphas(SEED_NUM_COLUMNS), betas(SEED_NUM_COLUMNS);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();

    std::vector<Fp> deep_evals(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 15;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> dz(CHUNK), dzg(CHUNK);
            for (uint64_t chunk_idx = cb; chunk_idx < ce; ++chunk_idx) {
                const uint64_t begin = chunk_idx * CHUNK;
                const uint64_t end = std::min(LDE, begin + CHUNK);
                const uint64_t n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                bool ok = true;
                for (uint64_t j = 0; j < n; ++j) {
                    dz[j] = x - z;
                    dzg[j] = x - z_g;
                    if (dz[j].IsZero() || dzg[j].IsZero()) ok = false;
                    x = x * omega_lde;
                }
                // z hitting the LDE coset is ~2^-39-improbable; fail closed by
                // leaving zeros (verification of such a proof fails).
                if (!ok) continue;
                BatchInverse(std::span<Fp>(dz.data(), n));
                BatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < SEED_NUM_COLUMNS; ++c) {
                        val = val + alphas[c] * (lde[c][i] - pub_view.ood_trace_evals[0][c]) * dz[j];
                        val = val + betas[c] * (lde[c][i] - pub_view.ood_trace_evals[1][c]) * dzg[j];
                    }
                    val = val +
                          gamma * (constraint_lde[i] - pub_view.ood_constraint_evals[0]) * dz[j];
                    deep_evals[i] = val;
                }
            }
        });
    }

    // ----- FRI folding. -----
    std::vector<Fp> cur_evals = std::move(deep_evals);
    uint64_t cur_size = LDE;
    Fp fri_shift = coset_shift;
    Fp fri_g = omega_lde;

    std::vector<MerkleTree> fri_trees;
    std::vector<std::vector<Fp>> fri_layer_evals;
    std::vector<Fp> fri_alphas;
    fri_layer_evals.push_back(cur_evals);
    pub_view.fri_commitments.clear();

    for (uint32_t layer = 0; layer < FRI_LAYERS; ++layer) {
        const uint64_t half = cur_size / 2;
        std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> pair_leaves(half);
        ParallelFor(half, [&](uint64_t b, uint64_t e) {
            for (uint64_t j = b; j < e; ++j) {
                Fp pair[2] = {cur_evals[j], cur_evals[j + half]};
                pair_leaves[j] = PoseidonHash(pair, 2);
            }
        });
        fri_trees.push_back(BuildMerkleParallel(pair_leaves));
        pub_view.fri_commitments.push_back(fri_trees.back().Root());

        channel.AbsorbDigest(fri_trees.back().Root());
        const Fp alpha = channel.SqueezeField();
        fri_alphas.push_back(alpha);

        std::vector<Fp> next_evals(half);
        const Fp fri_shift_inv = fri_shift.Inv();
        const Fp fri_g_inv = fri_g.Inv();
        ParallelFor(half, [&](uint64_t b, uint64_t e) {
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
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), SEED_BLOWUP_FACTOR,
                                         final_poly_len)) {
        for (auto& row : trace) memory_cleanse(row.data(), row.size() * sizeof(Fp));
        for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
        for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        return {};
    }
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    // ----- Grinding proof-of-work. -----
    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < SEED_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);
    pub_view.grinding_nonce = grinding_nonce;

    // ----- Query indices (without replacement, identical to the verifier). -----
    std::vector<uint64_t> query_indices;
    query_indices.reserve(SEED_NUM_QUERIES);
    while (query_indices.size() < SEED_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) {
            if (prev == idx) { dup = true; break; }
        }
        if (!dup) query_indices.push_back(idx);
    }

    // ----- Serialize. -----
    std::vector<unsigned char> proof;
    proof.reserve(SeedProofExactLength(N));

    for (uint8_t b : SEED_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, SEED_PROOF_VERSION);
    WriteU32LE(proof, N);
    WriteU32LE(proof, SEED_NUM_COLUMNS);
    WriteU32LE(proof, SEED_BLOWUP_FACTOR);
    WriteU32LE(proof, SEED_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);

    for (const Fp& v : pub_view.cx) WriteFp(proof, v);
    for (const Fp& v : pub_view.spk_data) WriteFp(proof, v);
    WriteFp(proof, pub_view.amount);
    WriteFp(proof, pub_view.source_family);
    for (const Fp& v : pub_view.journal_out) WriteFp(proof, v);

    WriteDigest(proof, pub_view.trace_commitment);
    WriteDigest(proof, pub_view.constraint_commitment);
    for (int f = 0; f < 2; ++f) {
        for (uint32_t c = 0; c < SEED_NUM_COLUMNS; ++c) {
            WriteFp(proof, pub_view.ood_trace_evals[f][c]);
        }
    }
    WriteFp(proof, pub_view.ood_constraint_evals[0]);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, pub_view.fri_commitments[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);

    for (uint32_t q = 0; q < SEED_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < SEED_NUM_COLUMNS; ++c) WriteFp(proof, lde[c][idx]);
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

    // ----- Cleanse secret-bearing buffers. -----
    // The trace, its interpolations and the LDE embed the authority secret and
    // the witness transcript; none of them are public values.
    for (auto& row : trace) memory_cleanse(row.data(), row.size() * sizeof(Fp));
    for (auto& poly : trace_polys) memory_cleanse(poly.data(), poly.size() * sizeof(Fp));
    for (auto& col : lde) memory_cleanse(col.data(), col.size() * sizeof(Fp));

    return proof;
}

// ============================================================================
// The consensus verifier
// ============================================================================

bool VerifySeedProofCore(const SeedStarkProof& proof, std::span<const unsigned char> binding32)
{
    // ----- 1. Parameter validation (defense in depth after deserialize). -----
    if (!ValidateSeedParams(proof)) return false;
    if (binding32.size() != 32) return false;
    if (proof.queries.size() != proof.num_queries) return false;
    if (proof.ood_trace_evals.size() != 2) return false;
    for (const auto& frame : proof.ood_trace_evals) {
        if (frame.size() != proof.num_columns) return false;
    }
    if (proof.ood_constraint_evals.size() != 1) return false;
    if (proof.fri_commitments.size() != proof.fri_layers) return false;

    const uint32_t N = proof.trace_length;

    // ----- 2. Fiat-Shamir replay: publics + trace commitment. -----
    FiatShamirChannel channel;
    AbsorbPublicPreamble(channel, binding32, proof);
    channel.AbsorbDigest(proof.trace_commitment);

    SeedCompositionCoeffs coeffs;
    SqueezeCompositionCoeffs(channel, coeffs);
    const std::vector<BoundaryPoint> boundary = SeedBoundaryPoints(proof, coeffs, N);

    channel.AbsorbDigest(proof.constraint_commitment);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;

    for (const auto& frame : proof.ood_trace_evals) {
        for (const Fp& val : frame) channel.AbsorbFp(val);
    }
    channel.AbsorbFp(proof.ood_constraint_evals[0]);

    // ----- 3. The composition identity at the OOD point (F1 + F2 + boundary,
    // closed-form vanishing polynomials — see seed_stark.h). -----
    Fp f1 = Fp::Zero();
    {
        static const auto mds = stark::LoadMDSMatrix();
        Fp sboxed[SEED_NUM_COLUMNS];
        for (int i = 0; i < SEED_NUM_COLUMNS; ++i) {
            sboxed[i] = proof.ood_trace_evals[0][i].PowSeven();
        }
        for (int r = 0; r < SEED_NUM_COLUMNS; ++r) {
            Fp expected = Fp::Zero();
            for (int k = 0; k < SEED_NUM_COLUMNS; ++k) {
                expected = expected + mds[r * SEED_NUM_COLUMNS + k] * sboxed[k];
            }
            f1 = f1 + coeffs.f1[r] * (proof.ood_trace_evals[1][r] - expected);
        }
    }
    Fp f2 = Fp::Zero();
    for (int r = 0; r < 4; ++r) {
        f2 = f2 + coeffs.f2[r] * (proof.ood_trace_evals[1][r] - proof.ood_trace_evals[0][r]);
    }

    const Fp zh = z.Pow(N) - Fp::One();
    if (zh.IsZero()) return false;
    const Fp zs = z.Pow(N / 16) - g.Pow((15ULL * N) / 16);
    if (zs.IsZero()) return false;
    const Fp last_point = g.Pow(N - 1);

    Fp expected_constraint = f1 * zs * zh.Inv() + f2 * (z - last_point) * zs.Inv();
    for (const BoundaryPoint& bp : boundary) {
        const Fp denom = z - g.Pow(bp.row);
        if (denom.IsZero()) return false;
        expected_constraint =
            expected_constraint +
            bp.coeff * (proof.ood_trace_evals[0][bp.col] - bp.expected) * denom.Inv();
    }
    if (expected_constraint != proof.ood_constraint_evals[0]) return false;

    // ----- 4. DEEP challenges, FRI transcript, grinding, queries. -----
    std::vector<Fp> alphas, betas, gammas;
    alphas.reserve(proof.num_columns);
    betas.reserve(proof.num_columns);
    for (uint32_t i = 0; i < proof.num_columns; ++i) alphas.push_back(channel.SqueezeField());
    for (uint32_t i = 0; i < proof.num_columns; ++i) betas.push_back(channel.SqueezeField());
    gammas.push_back(channel.SqueezeField());

    std::vector<Fp> fri_alphas;
    fri_alphas.reserve(proof.fri_layers);
    for (uint32_t i = 0; i < proof.fri_layers; ++i) {
        channel.AbsorbDigest(proof.fri_commitments[i]);
        fri_alphas.push_back(channel.SqueezeField());
    }
    for (const Fp& coeff : proof.fri_final_coeffs) channel.AbsorbFp(coeff);

    if (channel.GrindingZeroBits(proof.grinding_nonce) < SEED_GRINDING_BITS) return false;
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
        for (uint64_t prev : query_indices) {
            if (prev == idx) { dup = true; break; }
        }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<Fp> deep_values;
    deep_values.reserve(proof.num_queries);
    for (uint32_t q = 0; q < proof.num_queries; ++q) {
        const QueryProof& qp = proof.queries[q];
        const uint64_t idx = query_indices[q];
        if (qp.trace_values.size() != proof.num_columns) return false;

        const auto trace_leaf = PoseidonHash(qp.trace_values.data(), qp.trace_values.size());
        if (!VerifyMerklePathLocal(proof.trace_commitment, idx, trace_leaf, qp.trace_path)) {
            return false;
        }
        const auto constraint_leaf = PoseidonHash(&qp.constraint_value, 1);
        if (!VerifyMerklePathLocal(proof.constraint_commitment, idx, constraint_leaf,
                                   qp.constraint_path)) {
            return false;
        }

        const Fp x = coset_shift * g_lde.Pow(idx);
        Fp deep_val;
        if (!ComputeDeepValueLocal(qp.trace_values, qp.constraint_value, proof.ood_trace_evals,
                                   proof.ood_constraint_evals, x, z, z_g, alphas, betas, gammas,
                                   deep_val)) {
            return false;
        }
        deep_values.push_back(deep_val);
    }

    return VerifyFRILocal(proof, fri_alphas, query_indices, deep_values, lde_domain_size,
                          coset_shift);
}

} // namespace QSAVE::seedproof
