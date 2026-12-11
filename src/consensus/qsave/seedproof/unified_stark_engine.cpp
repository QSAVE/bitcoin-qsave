// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/seedproof/unified_stark_engine.h>

#include <consensus/qsave/stark/ntt.h>

#include <crypto/hmac_sha512.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <thread>

namespace QSAVE::seedproof::ustark {

namespace {

using stark::INTT;
using stark::NTT;

constexpr size_t E = USTARK_EXT; //!< base polynomials per Fe-valued polynomial
//! v^c, c < E: the basis over which an Fe value is split into base coordinates.
inline Fe Basis(size_t c) { Fe r; r.Coeff(static_cast<unsigned>(c)) = Fp::One(); return r; }
inline Fe MulB(const Fe& x, const Fp& s) { return x.MulBase(s); }
inline Fe B2(const Fp& x) { return Fe(x); }
//! Fe from E base coordinates held in consecutive columns `cols[first + c][i]`.
inline Fe FromCols(const std::vector<std::vector<Fp>>& cols, size_t first, size_t i)
{
    return Fe(cols[first][i], cols[first + 1][i], cols[first + 2][i]);
}
static_assert(USTARK_EXT == 3, "FromCols and the serialization below assume a cubic extension");
inline Fp Pow4(const Fp& x) { Fp x2 = x * x; return x2 * x2; }

inline void PutU64(uint8_t* o, uint64_t v)
{
    for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
}
inline void PutFp(std::vector<uint8_t>& o, const Fp& x)
{
    uint8_t b[8]; PutU64(b, x.m_val);
    o.insert(o.end(), b, b + 8);
}
inline void PutFe(std::vector<uint8_t>& o, const Fe& x) { for (unsigned c = 0; c < E; ++c) PutFp(o, x.Coeff(c)); }
inline void PutDg(std::vector<uint8_t>& o, const Digest& d) { o.insert(o.end(), d.begin(), d.end()); }

inline Digest Sha256Hash(const uint8_t* d, size_t n)
{
    Digest o{};
    CSHA256().Write(d, n).Finalize(o.data());
    return o;
}
inline Digest Hash2(const Digest& a, const Digest& b)
{
    uint8_t buf[64];
    std::memcpy(buf, a.data(), 32);
    std::memcpy(buf + 32, b.data(), 32);
    return Sha256Hash(buf, 64);
}
inline Digest LeafHashFp(const std::vector<Fp>& row)
{
    std::vector<uint8_t> b(row.size() * 8);
    for (size_t j = 0; j < row.size(); ++j) PutU64(&b[j * 8], row[j].m_val);
    return Sha256Hash(b.data(), b.size());
}
inline Digest LeafHashGroup(const Fe v[4])
{
    uint8_t b[4 * 8 * E];
    for (size_t k = 0; k < 4; ++k)
        for (unsigned c = 0; c < E; ++c) PutU64(b + (k * E + c) * 8, v[k].Coeff(c).m_val);
    return Sha256Hash(b, sizeof(b));
}

template <typename Fn>
void ParFor(size_t count, size_t min_chunk, Fn&& fn)
{
    if (count == 0) return;
    unsigned nt = std::thread::hardware_concurrency();
    if (nt < 1) nt = 1;
    const size_t max_tasks = (count + min_chunk - 1) / min_chunk;
    if (max_tasks < nt) nt = static_cast<unsigned>(max_tasks);
    if (nt <= 1) { fn(0, count); return; }
    std::vector<std::thread> workers;
    workers.reserve(nt - 1);
    const size_t step = (count + nt - 1) / nt;
    for (unsigned t = 0; t + 1 < nt; ++t) {
        const size_t b = t * step, e = std::min(count, b + step);
        if (b >= e) break;
        workers.emplace_back([&, b, e]() { fn(b, e); });
    }
    const size_t last_b = (nt - 1) * step;
    if (last_b < count) fn(last_b, count);
    for (auto& w : workers) w.join();
}

struct Reader {
    std::span<const uint8_t> b;
    size_t pos{0};
    bool ok{true};
    explicit Reader(std::span<const uint8_t> v) : b(v) {}
    bool Need(size_t n) { if (!ok || pos + n > b.size()) { ok = false; return false; } return true; }
    uint64_t U64()
    {
        if (!Need(8)) return 0;
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(b[pos + i]) << (8 * i);
        pos += 8;
        return v;
    }
    Fp F()
    {
        uint64_t v = U64();
        if (v >= Fp::MODULUS) { ok = false; return Fp::Zero(); }
        return Fp::FromRaw(v);
    }
    Fe FE() { Fp a = F(); Fp b = F(); Fp c = F(); return Fe(a, b, c); }
    Digest Dg()
    {
        Digest d{};
        if (!Need(32)) return d;
        std::memcpy(d.data(), b.data() + pos, 32);
        pos += 32;
        return d;
    }
};

struct Transcript {
    Digest st{};
    uint64_t ctr{0};
    void Absorb(const uint8_t* d, size_t n)
    {
        CSHA256 h;
        h.Write(st.data(), 32);
        if (n) h.Write(d, n);
        h.Finalize(st.data());
        ctr = 0;
    }
    void Absorb(const Digest& d) { Absorb(d.data(), 32); }
    Digest Squeeze()
    {
        uint8_t b[40];
        std::memcpy(b, st.data(), 32);
        PutU64(b + 32, ctr++);
        return Sha256Hash(b, 40);
    }
    Fp DrawFp()
    {
        Digest d = Squeeze();
        unsigned __int128 x = 0;
        for (int i = 15; i >= 0; --i) x = (x << 8) | d[i];
        return Fp::FromRaw(Fp::ReduceFull(x));
    }
    Fe DrawFe() { Fp a = DrawFp(); Fp b = DrawFp(); Fp c = DrawFp(); return Fe(a, b, c); }
    uint64_t DrawU64()
    {
        Digest d = Squeeze();
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(d[i]) << (8 * i);
        return v;
    }
};

struct PrfStream {
    uint8_t key[32]{};
    uint64_t ctr{0};
    uint8_t buf[64]{};
    int idx{8};
    explicit PrfStream(std::span<const uint8_t> seed32)
    {
        std::memcpy(key, seed32.data(), 32);
    }
    ~PrfStream()
    {
        memory_cleanse(key, sizeof(key));
        memory_cleanse(buf, sizeof(buf));
    }
    Fp NextFp()
    {
        // Rejection-sample uint64_t in [0, Fp::MODULUS - 1] for exact uniformity
        // (0 statistical bias; rejects with prob (2^32-1)/2^64 ~= 2^-32).
        for (;;) {
            if (idx >= 8) {
                uint8_t m[8]; PutU64(m, ctr++);
                CHMAC_SHA512(key, 32).Write(m, 8).Finalize(buf);
                idx = 0;
            }
            uint64_t v = 0;
            for (int b = 7; b >= 0; --b) v = (v << 8) | buf[idx * 8 + b];
            ++idx;
            if (v < Fp::MODULUS) return Fp::FromRaw(v);
        }
    }
    Fe NextFe() { Fp a = NextFp(); Fp b = NextFp(); Fp c = NextFp(); return Fe(a, b, c); }
};

bool GrindOk(const Digest& st, uint64_t nonce, uint32_t bits)
{
    uint8_t b[45];
    std::memcpy(b, st.data(), 32);
    std::memcpy(b + 32, "grind", 5);
    PutU64(b + 37, nonce);
    Digest d = Sha256Hash(b, 45);
    for (uint32_t i = 0; i < bits; ++i)
        if ((d[i / 8] >> (7 - i % 8)) & 1) return false;
    return true;
}

struct Tree {
    size_t L{0};
    std::vector<Digest> n;
    void Init(size_t leaves) { L = leaves; n.assign(2 * L, Digest{}); }
    void Build()
    {
        for (size_t s = L / 2; s >= 1; s /= 2) {
            ParFor(s, 1024, [&](size_t b, size_t e) {
                for (size_t i = b; i < e; ++i) n[s + i] = Hash2(n[2 * (s + i)], n[2 * (s + i) + 1]);
            });
            if (s == 1) break;
        }
    }
    const Digest& Root() const { return n[1]; }
    std::vector<Digest> Multiproof(const std::vector<size_t>& idx) const
    {
        std::vector<Digest> out;
        std::vector<size_t> cur;
        cur.reserve(idx.size());
        for (size_t i : idx) cur.push_back(i + L);
        while (cur[0] != 1) {
            std::vector<size_t> next;
            for (size_t k = 0; k < cur.size(); ++k) {
                size_t nd = cur[k];
                if (k + 1 < cur.size() && cur[k + 1] == (nd ^ 1)) { next.push_back(nd >> 1); ++k; continue; }
                out.push_back(n[nd ^ 1]);
                next.push_back(nd >> 1);
            }
            cur.swap(next);
        }
        return out;
    }
};

bool VerifyMultiproof(const Digest& root, size_t L, std::vector<std::pair<size_t, Digest>> cur, Reader& rd)
{
    if (cur.empty()) return false;
    for (auto& c : cur) c.first += L;
    while (cur[0].first != 1) {
        std::vector<std::pair<size_t, Digest>> next;
        for (size_t k = 0; k < cur.size(); ++k) {
            size_t nd = cur[k].first;
            if (k + 1 < cur.size() && cur[k + 1].first == (nd ^ 1)) {
                next.emplace_back(nd >> 1, Hash2(cur[k].second, cur[k + 1].second));
                ++k;
                continue;
            }
            Digest sib = rd.Dg();
            if (!rd.ok) return false;
            next.emplace_back(nd >> 1, (nd & 1) ? Hash2(sib, cur[k].second) : Hash2(cur[k].second, sib));
        }
        cur.swap(next);
    }
    return cur[0].second == root;
}

void BatchInv(Fe* v, size_t n)
{
    if (n == 0) return;
    std::vector<Fe> pre(n);
    Fe acc = Fe::One();
    for (size_t i = 0; i < n; ++i) { pre[i] = acc; acc = acc * v[i]; }
    Fe inv = acc.Inv();
    for (size_t i = n; i-- > 0;) { Fe t = inv * pre[i]; inv = inv * v[i]; v[i] = t; }
}

void BatchInvPar(std::vector<Fe>& v)
{
    const size_t n = v.size(), chunk = 4096;
    const size_t nch = (n + chunk - 1) / chunk;
    ParFor(nch, 1, [&](size_t cb, size_t ce) {
        for (size_t c = cb; c < ce; ++c) {
            const size_t s = c * chunk;
            BatchInv(v.data() + s, std::min(chunk, n - s));
        }
    });
}

void EvalCoset(const std::vector<const std::vector<Fp>*>& polys, Fp cs, size_t N,
               std::vector<std::vector<Fp>>& buf, const Fp& wN)
{
    std::vector<Fp> pw(N);
    pw[0] = Fp::One();
    for (size_t k = 1; k < N; ++k) pw[k] = pw[k - 1] * cs;
    ParFor(polys.size(), 1, [&](size_t pb, size_t pe) {
        for (size_t j = pb; j < pe; ++j) {
            std::vector<Fp>& b = buf[j];
            const std::vector<Fp>& c = *polys[j];
            for (size_t k = 0; k < N; ++k) b[k] = c[k] * pw[k];
            NTT(b, wN);
        }
    });
}

void CommitLDE(const std::vector<const std::vector<Fp>*>& polys, size_t N, size_t B, Tree& tree)
{
    const size_t M = N * B, P = polys.size();
    const Fp wM = Fp::RootOfUnity(M), wN = Fp::RootOfUnity(N), shift(Fp::GENERATOR);
    tree.Init(M);
    std::vector<std::vector<Fp>> buf(P, std::vector<Fp>(N));
    Fp wc = Fp::One();
    for (size_t c = 0; c < B; ++c, wc = wc * wM) {
        EvalCoset(polys, shift * wc, N, buf, wN);
        const size_t BLK = 64;
        const size_t nblk = N / BLK;
        ParFor(nblk, 1, [&](size_t bb, size_t be) {
            std::vector<uint8_t> rows(BLK * P * 8);
            for (size_t bi = bb; bi < be; ++bi) {
                const size_t i0 = bi * BLK;
                for (size_t j = 0; j < P; ++j)
                    for (size_t i = 0; i < BLK; ++i)
                        PutU64(&rows[(i * P + j) * 8], buf[j][i0 + i].m_val);
                for (size_t i = 0; i < BLK; ++i)
                    tree.n[M + c + B * (i0 + i)] = Sha256Hash(&rows[i * P * 8], P * 8);
            }
        });
    }
    tree.Build();
}

Fe Fold4(const Fe v[4], const Fe& beta, const Fp& xg_inv)
{
    static const Fp zeta_inv = Fp::RootOfUnity(4).Inv();
    static const Fp inv4 = Fp(4).Inv();
    Fe d02 = v[0] - v[2], d13 = MulB(v[1] - v[3], zeta_inv);
    Fe e0 = v[0] + v[1] + v[2] + v[3], e2 = v[0] - v[1] + v[2] - v[3];
    Fe e1 = d02 + d13, e3 = d02 - d13;
    Fe t = MulB(beta, xg_inv);
    return MulB(((e3 * t + e2) * t + e1) * t + e0, inv4);
}

bool ValidateParams(const EngineParams& P)
{
    if (P.W == 0 || P.W > 2048 || P.K > 256) return false;
    if (P.logN < 8 || P.logN > 20 || P.logB < 4 || P.logB > 10) return false;
    if (P.q == 0 || P.q > 64 || P.grind > 32) return false;
    if (P.L == 0 || 2 * P.L >= P.logN) return false;
    if (P.R >= P.N() / 2) return false;
    // Hiding: enough random tail rows for every opened point of a column,
    // and enough blinding coefficients for every opened point of a chunk.
    if (P.R < 2 * P.q + 2 * USTARK_EXT) return false;
    if (USTARK_CHUNK_BLIND < P.q + USTARK_EXT) return false;
    // The NCHUNK pieces of N - d coefficients must cover the quotient (degree < 3N).
    if (USTARK_NCHUNK * (P.N() - USTARK_CHUNK_BLIND) < 3 * P.N()) return false;
    return true;
}

//! First message of the transcript: the proof format, the compile-time constants that
//! shape the proof, every engine parameter, then the statement's preamble. Nothing that
//! decides how a proof is read is left out of the challenges.
void AbsorbHeader(Transcript& tr, const EngineParams& P, const std::vector<uint8_t>& preamble)
{
    tr.Absorb(USTARK_MAGIC, 4);
    uint8_t b[96];
    uint32_t f[12] = {P.W, P.logN, P.logB, P.q, P.grind, P.L, P.K, P.R,
                      USTARK_EXT, USTARK_NCHUNK, USTARK_CHUNK_BLIND, static_cast<uint32_t>(preamble.size())};
    for (int i = 0; i < 12; ++i) PutU64(b + 8 * i, f[i]);
    tr.Absorb(b, 96);
    if (!preamble.empty()) tr.Absorb(preamble.data(), preamble.size());
}

//! Key of the prover's mask stream. The stream fills the random tail
//! rows, the chunk blinds and the FRI randomizer. One key must never meet two different
//! sets of opening points, so the key is a PRF, under the caller's secret, of everything
//! that decides the opening points or the masked values:
//!   - the proof format (magic), the field degree and the chunk constants,
//!   - every engine parameter,
//!   - the Fiat-Shamir preamble (the statement and all public inputs),
//!   - the active rows of the main trace (the witness).
//! Two runs that agree on all of these produce the same proof byte for byte, which shows
//! nothing new; that needs the grinding nonce to be the same too, so the prover returns the
//! smallest valid nonce. Two runs that
//! differ in any of them get unrelated mask streams.
void DeriveMaskKey(const EngineParams& P, const AirCallbacks& air,
                   const std::vector<std::vector<Fp>>& main_trace,
                   std::span<const uint8_t> rand_seed32, uint8_t key32[32])
{
    const size_t W = P.W, active = P.N() - P.R;
    std::vector<Digest> col_digest(W);
    ParFor(W, 1, [&](size_t jb, size_t je) {
        std::vector<uint8_t> buf(active * 8);
        for (size_t j = jb; j < je; ++j) {
            for (size_t i = 0; i < active; ++i) PutU64(buf.data() + 8 * i, main_trace[j][i].m_val);
            CSHA256().Write(buf.data(), buf.size()).Finalize(col_digest[j].data());
        }
        memory_cleanse(buf.data(), buf.size());
    });
    static constexpr char kTag[] = "QSAVE/unified-stark/mask-key/v1";
    CHMAC_SHA512 h(rand_seed32.data(), rand_seed32.size());
    h.Write(reinterpret_cast<const unsigned char*>(kTag), sizeof(kTag) - 1);
    h.Write(USTARK_MAGIC, 4);
    const uint64_t f[14] = {P.W, P.K, P.logN, P.logB, P.q, P.grind, P.L, P.R,
                            USTARK_EXT, USTARK_NCHUNK, USTARK_CHUNK_BLIND,
                            air.num_ctrl, air.preamble.size(), active};
    uint8_t b[8];
    for (uint64_t v : f) { PutU64(b, v); h.Write(b, 8); }
    if (!air.preamble.empty()) h.Write(air.preamble.data(), air.preamble.size());
    for (const Digest& d : col_digest) h.Write(d.data(), 32);
    uint8_t out64[64];
    h.Finalize(out64);
    std::memcpy(key32, out64, 32);
    memory_cleanse(out64, sizeof(out64));
    memory_cleanse(col_digest.data(), col_digest.size() * sizeof(Digest));
}

std::vector<size_t> DrawPositions(Transcript& tr, const EngineParams& P)
{
    std::vector<size_t> pos;
    pos.reserve(P.q);
    const size_t M = P.M();
    while (pos.size() < P.q) {
        size_t p = static_cast<size_t>(tr.DrawU64() & (M - 1));
        if (std::find(pos.begin(), pos.end(), p) == pos.end()) pos.push_back(p);
    }
    std::sort(pos.begin(), pos.end());
    return pos;
}

} // namespace

#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
// TEST-ONLY: where the prover copies the random tail rows it gave main
// column 0, and whether it stops there. Exists only in the test translation unit.
std::vector<Fp>* g_capture_tail_TESTONLY = nullptr;
bool g_capture_only_TESTONLY = false;
//! TEST-ONLY malformed FRI (0 = honest):
//!  1  the third committed layer is the fold of the second plus one (not a fold);
//!  2  the last committed layer is changed in one group, so the final layer is not of
//!     degree < RemLen; the remainder sent is its first RemLen coefficients;
//!  3  in the openings of the second layer, the value at the queried slot of the first
//!     opened group is changed;
//!  4  the same for a slot of that group that the query does not read.
int g_fri_tamper_TESTONLY = 0;
#endif

//! The prover. `skip_degree_check` is reachable only from the TEST-ONLY dishonest
//! prover below, which exists only in a translation unit compiled with
//! QSAVE_SEEDPROOF_DISHONEST_PROVER (src/test/qsave_seedproof_dishonest_prover.cpp).
//! ProveUnified always passes false.
static ProveResult ProveCore(const EngineParams& P,
                             const AirCallbacks& air,
                             std::vector<std::vector<Fp>> main_trace,
                             std::span<const uint8_t> rand_seed32,
                             bool skip_degree_check)
{
    ProveResult out{};
    const auto t_start = std::chrono::steady_clock::now();
    if (!ValidateParams(P) || rand_seed32.size() != 32 || !air.eval_composition) {
        out.error = "invalid params";
        return out;
    }
    const size_t N = P.N(), B = P.B(), M = P.M(), W = P.W, K = P.K, R = P.R;
    if (main_trace.size() != W) { out.error = "wrong trace width"; return out; }
    for (size_t j = 0; j < W; ++j) if (main_trace[j].size() != N) { out.error = "wrong trace length"; return out; }

    const Fp wN = Fp::RootOfUnity(N), wM = Fp::RootOfUnity(M), w4N = Fp::RootOfUnity(4 * N), shift(Fp::GENERATOR);
    uint8_t mask_key[32];
    DeriveMaskKey(P, air, main_trace, rand_seed32, mask_key);
    PrfStream prf(std::span<const uint8_t>(mask_key, 32));
    memory_cleanse(mask_key, sizeof(mask_key));

    // 1. Fill R random tail rows in every main trace column (ZK hiding) and INTT.
    {
        for (size_t j = 0; j < W; ++j)
            for (size_t i = N - R; i < N; ++i)
                main_trace[j][i] = prf.NextFp();
    }
#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
    if (g_capture_tail_TESTONLY != nullptr) g_capture_tail_TESTONLY->assign(main_trace[0].begin() + (N - R), main_trace[0].end());
    if (g_capture_only_TESTONLY) { out.error = "capture only"; return out; }
#endif
    std::vector<std::vector<Fp>> Tc = main_trace; // keep eval-domain copy if K > 0
    if (K == 0) {
        for (auto& col : main_trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        main_trace.clear();
    }
    ParFor(W, 1, [&](size_t jb, size_t je) {
        for (size_t j = jb; j < je; ++j) INTT(Tc[j], wN);
    });

    std::vector<uint8_t>& pf = out.proof;
    pf.insert(pf.end(), USTARK_MAGIC, USTARK_MAGIC + 4);

    Transcript tr;
    AbsorbHeader(tr, P, air.preamble);
    std::vector<const std::vector<Fp>*> tptr;
    tptr.reserve(W);
    for (auto& c : Tc) tptr.push_back(&c);
    Tree tT;
    CommitLDE(tptr, N, B, tT);
    tr.Absorb(tT.Root());
    PutDg(pf, tT.Root());

    // 2. Auxiliary Fe segment (e.g. LogUp range checks), committed after challenge beta.
    const Fe beta = tr.DrawFe();
    std::vector<std::vector<Fp>> Ac(E * K, std::vector<Fp>(N));
    Tree tA;
    if (K > 0) {
        if (!air.build_aux) { out.error = "missing build_aux"; return out; }
        std::vector<std::vector<Fe>> aux_vals;
        if (!air.build_aux(main_trace, beta, aux_vals) || aux_vals.size() != K) {
            out.error = "build_aux failed";
            return out;
        }
        for (auto& col : main_trace) memory_cleanse(col.data(), col.size() * sizeof(Fp));
        main_trace.clear();
        for (size_t k = 0; k < K; ++k) {
            if (aux_vals[k].size() != N) { out.error = "wrong aux length"; return out; }
            for (size_t i = 0; i < N; ++i) {
                const Fe rv = (i < N - R) ? aux_vals[k][i] : prf.NextFe();
                for (unsigned c = 0; c < E; ++c) Ac[E * k + c][i] = rv.Coeff(c);
            }
        }
        ParFor(E * K, 1, [&](size_t jb, size_t je) {
            for (size_t j = jb; j < je; ++j) INTT(Ac[j], wN);
        });
        std::vector<const std::vector<Fp>*> aptr;
        aptr.reserve(E * K);
        for (auto& c : Ac) aptr.push_back(&c);
        CommitLDE(aptr, N, B, tA);
        tr.Absorb(tA.Root());
        PutDg(pf, tA.Root());
    }

    // 3. Composition quotient on the 4N coset -> USTARK_NCHUNK blinded Fe chunks (< N) + 1 Fe FRI randomizer (< N).
    const Fe alpha = tr.DrawFe();

    std::vector<std::vector<Fp>> ctrl_c;
    if (air.num_ctrl > 0 && air.build_controls) {
        air.build_controls(ctrl_c);
        if (ctrl_c.size() != air.num_ctrl) { out.error = "wrong ctrl width"; return out; }
        ParFor(air.num_ctrl, 1, [&](size_t jb, size_t je) {
            for (size_t j = jb; j < je; ++j) INTT(ctrl_c[j], wN);
        });
    }

    auto eval4N = [&](const std::vector<std::vector<Fp>>& polys, std::vector<std::vector<Fp>>& out4) {
        out4.assign(polys.size(), std::vector<Fp>(4 * N, Fp::Zero()));
        std::vector<Fp> sp(N);
        sp[0] = Fp::One();
        for (size_t k = 1; k < N; ++k) sp[k] = sp[k - 1] * shift;
        ParFor(polys.size(), 1, [&](size_t jb, size_t je) {
            for (size_t j = jb; j < je; ++j) {
                for (size_t k = 0; k < N; ++k) out4[j][k] = polys[j][k] * sp[k];
                NTT(out4[j], w4N);
            }
        });
    };
    std::vector<std::vector<Fp>> T4, A4, Ctrl4;
    eval4N(Tc, T4);
    if (K > 0) eval4N(Ac, A4);
    if (air.num_ctrl > 0) eval4N(ctrl_c, Ctrl4);

    // Precompute x^N - 1 inverses on the 4N coset (only 4 distinct values!).
    Fp zh_inv4[4];
    {
        const Fp sn = shift.Pow(N), wn = w4N.Pow(N);
        Fp acc = sn;
        for (int r = 0; r < 4; ++r) { zh_inv4[r] = (acc - Fp::One()).Inv(); acc = acc * wn; }
    }

    std::vector<std::vector<Fp>> Cco(E, std::vector<Fp>(4 * N)); // composition, one base poly per coordinate
    ParFor(4 * N, 512, [&](size_t ib, size_t ie) {
        std::vector<Fe> cur(W), nxt(W), acur(K), anxt(K), ctv(air.num_ctrl);
        Fp x = shift * w4N.Pow(ib);
        for (size_t i = ib; i < ie; ++i, x = x * w4N) {
            const size_t ni = (i + 4) & (4 * N - 1);
            for (size_t j = 0; j < W; ++j) { cur[j] = B2(T4[j][i]); nxt[j] = B2(T4[j][ni]); }
            for (size_t k = 0; k < K; ++k) {
                acur[k] = FromCols(A4, E * k, i);
                anxt[k] = FromCols(A4, E * k, ni);
            }
            for (size_t c = 0; c < air.num_ctrl; ++c) ctv[c] = B2(Ctrl4[c][i]);
            const Fe val = air.eval_composition(cur.data(), nxt.data(), acur.data(), anxt.data(),
                                                 ctv.data(), beta, alpha, B2(x), B2(zh_inv4[i & 3]));
            for (unsigned c = 0; c < E; ++c) Cco[c][i] = val.Coeff(c);
        }
    });
    T4.clear(); T4.shrink_to_fit();
    A4.clear(); A4.shrink_to_fit();
    Ctrl4.clear(); Ctrl4.shrink_to_fit();

    for (auto& cc : Cco) INTT(cc, w4N);
    {
        const Fp sinv = shift.Inv();
        Fp s = Fp::One();
        for (size_t k = 0; k < 4 * N; ++k, s = s * sinv)
            for (auto& cc : Cco) cc[k] = cc[k] * s;
        // Verify composition degree < 4*N (in fact <= 3*N for deg<=4 / (x^N-1)).
        // If constraints failed, quotient is not a polynomial so high-order coeffs (near 4N-1) are nonzero!
        // Note: on a 4N-point INTT, a degree-(< 4N) polynomial wraps around, so we check the top quarter
        // [3*N + 2 .. 4*N - 1] (since max constraint deg <= 4 => quotient deg <= 3*N).
        for (size_t k = 3 * N; !skip_degree_check && k < 4 * N; ++k) {
            bool nz = false;
            for (const auto& cc : Cco) nz = nz || !cc[k].IsZero();
            if (nz) {
                out.error = "composition quotient degree exceeded 3N (constraints violated)";
                return out;
            }
        }
    }

    // Blinded split. Q = sum_c X^(cS) H_c with S = N - d. Commit
    //   H'_c = H_c + X^S b_c - b_(c-1),  b_c uniform of degree < d (b_(-1) = b_(NCHUNK-1) = 0),
    // so that sum_c X^(cS) H'_c = Q and deg H'_c < N. Then one Fe FRI randomizer of degree < N.
    const size_t Dk = USTARK_CHUNK_BLIND, S = N - Dk;
    std::vector<std::vector<Fp>> Cc(E * (USTARK_NCHUNK + 1), std::vector<Fp>(N, Fp::Zero()));
    for (size_t c = 0; c < USTARK_NCHUNK; ++c)
        for (size_t e = 0; e < E; ++e)
            for (size_t k = 0; k < S; ++k) Cc[E * c + e][k] = Cco[e][c * S + k];
    for (size_t c = 0; c + 1 < USTARK_NCHUNK; ++c)
        for (size_t e = 0; e < E; ++e)
            for (size_t k = 0; k < Dk; ++k) {
                const Fp b = prf.NextFp();
                Cc[E * c + e][S + k] = Cc[E * c + e][S + k] + b;       // + X^S b_c
                Cc[E * (c + 1) + e][k] = Cc[E * (c + 1) + e][k] - b;   // - b_c in the next chunk
            }
    for (size_t k = 0; k < N; ++k) {
        const Fe rv = prf.NextFe();
        for (unsigned e = 0; e < E; ++e) Cc[E * USTARK_NCHUNK + e][k] = rv.Coeff(e);
    }
    Cco.clear(); Cco.shrink_to_fit();

    std::vector<const std::vector<Fp>*> cptr;
    cptr.reserve(Cc.size());
    for (auto& c : Cc) cptr.push_back(&c);
    Tree tC;
    CommitLDE(cptr, N, B, tC);
    tr.Absorb(tC.Root());
    PutDg(pf, tC.Root());

    // 4. Out-of-domain point z in Fe.
    const Fe z = tr.DrawFe(), gz = MulB(z, wN);
    // The hiding argument needs z outside the base field and off the trace domain
    // (probability about 2^-128 otherwise). Fail closed rather than emit a proof it does not cover.
    if ((z.c1.IsZero() && z.c2.IsZero()) || (z.Pow(N) == Fe::One())) { out.error = "degenerate OOD point"; return out; }
    std::vector<Fe> zp(N), gzp(N);
    zp[0] = gzp[0] = Fe::One();
    for (size_t k = 1; k < N; ++k) { zp[k] = zp[k - 1] * z; gzp[k] = gzp[k - 1] * gz; }
    auto evalz = [&](const std::vector<Fp>& c, const std::vector<Fe>& pw) {
        Fe s = Fe::Zero();
        for (size_t k = 0; k < N; ++k) s = s + MulB(pw[k], c[k]);
        return s;
    };
    std::vector<Fe> tz(W), tgz(W), az(K), agz(K), hz(USTARK_NCHUNK + 1);
    ParFor(W, 1, [&](size_t jb, size_t je) {
        for (size_t j = jb; j < je; ++j) { tz[j] = evalz(Tc[j], zp); tgz[j] = evalz(Tc[j], gzp); }
    });
    auto evalzE = [&](const std::vector<std::vector<Fp>>& cols, size_t first, const std::vector<Fe>& pw) {
        Fe s = Fe::Zero();
        for (size_t e = 0; e < E; ++e) s = s + Basis(e) * evalz(cols[first + e], pw);
        return s;
    };
    for (size_t k = 0; k < K; ++k) {
        az[k] = evalzE(Ac, E * k, zp);
        agz[k] = evalzE(Ac, E * k, gzp);
    }
    for (size_t c = 0; c <= USTARK_NCHUNK; ++c) hz[c] = evalzE(Cc, E * c, zp);

    std::vector<uint8_t> ood;
    for (const auto& v : tz) PutFe(ood, v);
    for (const auto& v : tgz) PutFe(ood, v);
    for (const auto& v : az) PutFe(ood, v);
    for (const auto& v : agz) PutFe(ood, v);
    for (const auto& v : hz) PutFe(ood, v);
    tr.Absorb(ood.data(), ood.size());
    pf.insert(pf.end(), ood.begin(), ood.end());

    // 5. DEEP composition D(x) = (A(x) - A(z))/(x - z) + (Bp(x) - Bp(gz))/(x - gz), degree < N.
    const Fe gamma = tr.DrawFe();
    // gamma = 0 would drop the FRI randomizer from the DEEP combination (probability 2^-192).
    if (gamma.IsZero()) { out.error = "degenerate DEEP challenge"; return out; }
    std::vector<std::pair<const std::vector<Fp>*, Fe>> wa, wb;
    Fe g = Fe::One(), Az = Fe::Zero(), Bgz = Fe::Zero();
    for (size_t j = 0; j < W; ++j, g = g * gamma) { wa.push_back({&Tc[j], g}); Az = Az + g * tz[j]; }
    for (size_t k = 0; k < K; ++k, g = g * gamma) { for (size_t e = 0; e < E; ++e) wa.push_back({&Ac[E * k + e], g * Basis(e)}); Az = Az + g * az[k]; }
    for (size_t c = 0; c <= USTARK_NCHUNK; ++c, g = g * gamma) { for (size_t e = 0; e < E; ++e) wa.push_back({&Cc[E * c + e], g * Basis(e)}); Az = Az + g * hz[c]; }
    for (size_t j = 0; j < W; ++j, g = g * gamma) { wb.push_back({&Tc[j], g}); Bgz = Bgz + g * tgz[j]; }
    for (size_t k = 0; k < K; ++k, g = g * gamma) { for (size_t e = 0; e < E; ++e) wb.push_back({&Ac[E * k + e], g * Basis(e)}); Bgz = Bgz + g * agz[k]; }

    std::vector<std::vector<Fp>> AB(2 * E, std::vector<Fp>(N)); // A in columns 0..E-1, B in E..2E-1
    ParFor(N, 512, [&](size_t kb, size_t ke) {
        for (size_t k = kb; k < ke; ++k) {
            Fe a = Fe::Zero(), b = Fe::Zero();
            for (const auto& [p, w] : wa) a = a + MulB(w, (*p)[k]);
            for (const auto& [p, w] : wb) b = b + MulB(w, (*p)[k]);
            for (unsigned e = 0; e < E; ++e) { AB[e][k] = a.Coeff(e); AB[E + e][k] = b.Coeff(e); }
        }
    });

    std::vector<Fp> wNp(N);
    wNp[0] = Fp::One();
    for (size_t i = 1; i < N; ++i) wNp[i] = wNp[i - 1] * wN;
    std::vector<Fe> D(M);
    {
        std::vector<const std::vector<Fp>*> abp;
        for (auto& col : AB) abp.push_back(&col);
        std::vector<std::vector<Fp>> buf(2 * E, std::vector<Fp>(N));
        std::vector<Fe> i1(N), i2(N);
        Fp wc = Fp::One();
        for (size_t c = 0; c < B; ++c, wc = wc * wM) {
            const Fp cs = shift * wc;
            EvalCoset(abp, cs, N, buf, wN);
            ParFor(N, 1024, [&](size_t ib, size_t ie) {
                for (size_t i = ib; i < ie; ++i) {
                    const Fp x = cs * wNp[i];
                    i1[i] = B2(x) - z;
                    i2[i] = B2(x) - gz;
                }
            });
            BatchInvPar(i1);
            BatchInvPar(i2);
            ParFor(N, 1024, [&](size_t ib, size_t ie) {
                for (size_t i = ib; i < ie; ++i)
                    D[c + B * i] = (FromCols(buf, 0, i) - Az) * i1[i] + (FromCols(buf, E, i) - Bgz) * i2[i];
            });
        }
    }

    // 6. Arity-4 FRI with early termination.
    std::vector<std::vector<Fe>> layers;
    layers.push_back(std::move(D));
    std::vector<Tree> ftrees(P.L);
    Fp sh = shift;
    for (uint32_t l = 0; l < P.L; ++l) {
        const std::vector<Fe>& cur = layers.back();
        const size_t Ml = cur.size(), G = Ml / 4;
        Tree& ft = ftrees[l];
        ft.Init(G);
        ParFor(G, 1024, [&](size_t gb, size_t ge) {
            for (size_t gi = gb; gi < ge; ++gi) {
                Fe v[4] = {cur[gi], cur[gi + G], cur[gi + 2 * G], cur[gi + 3 * G]};
                ft.n[G + gi] = LeafHashGroup(v);
            }
        });
        ft.Build();
        tr.Absorb(ft.Root());
        PutDg(pf, ft.Root());
        const Fe fbeta = tr.DrawFe();
        std::vector<Fe> nxt(G);
        const Fp winv = Fp::RootOfUnity(Ml).Inv(), shinv = sh.Inv();
        ParFor(G, 2048, [&](size_t sb, size_t se) {
            Fp xinv = shinv * winv.Pow(sb);
            for (size_t gi = sb; gi < se; ++gi, xinv = xinv * winv) {
                Fe v[4] = {cur[gi], cur[gi + G], cur[gi + 2 * G], cur[gi + 3 * G]};
                nxt[gi] = Fold4(v, fbeta, xinv);
            }
        });
#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
        if (g_fri_tamper_TESTONLY == 1 && l == 1) for (auto& v : nxt) v = v + Fe::One();
        if (g_fri_tamper_TESTONLY == 2 && l + 2 == P.L) nxt[0] = nxt[0] + Fe::One();
#endif
        layers.push_back(std::move(nxt));
        sh = Pow4(sh);
    }

    {
        const std::vector<Fe>& fin = layers.back();
        const size_t Mf = fin.size();
        std::vector<std::vector<Fp>> co(E, std::vector<Fp>(Mf));
        for (size_t i = 0; i < Mf; ++i)
            for (unsigned e = 0; e < E; ++e) co[e][i] = fin[i].Coeff(e);
        const Fp wf = Fp::RootOfUnity(Mf);
        for (auto& cc : co) INTT(cc, wf);
        const Fp shinv = sh.Inv();
        Fp s = Fp::One();
        std::vector<uint8_t> rem;
        for (size_t k = 0; k < Mf; ++k, s = s * shinv) {
            const Fe ck = FromCols(co, 0, k).MulBase(s);
            if (k < P.RemLen()) PutFe(rem, ck);
#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
            else if (g_fri_tamper_TESTONLY == 2) continue;
#endif
            else if (!ck.IsZero()) { out.error = "FRI remainder degree exceeded"; return out; }
        }
        tr.Absorb(rem.data(), rem.size());
        pf.insert(pf.end(), rem.begin(), rem.end());
    }

    // 7. Grinding + query positions.
    // The nonce is the SMALLEST that passes.
    // The nonce decides the query positions. The mask key (DeriveMaskKey) is the same for two
    // runs with the same secret, statement and witness, which is harmless only if those two
    // runs open the same positions: so the nonce must be a function of the transcript and of
    // nothing else, not of which thread finishes first. Worker `id` tries id, id + nt, ... in
    // order and stops at the first of its own that passes or when it reaches the smallest
    // found so far; every candidate below the result has then been tried and failed.
    std::atomic<uint64_t> found{UINT64_MAX};
    {
        unsigned nt = std::thread::hardware_concurrency();
        if (nt < 1) nt = 1;
        std::vector<std::thread> workers;
        for (unsigned id = 0; id < nt; ++id) {
            workers.emplace_back([&, id, nt]() {
                for (uint64_t n = id; n < found.load(std::memory_order_acquire); n += nt) {
                    if (GrindOk(tr.st, n, P.grind)) {
                        uint64_t e = found.load(std::memory_order_acquire);
                        while (n < e && !found.compare_exchange_weak(e, n)) {}
                        break;
                    }
                }
            });
        }
        for (auto& w : workers) w.join();
    }
    const uint64_t nonce = found.load();
    {
        uint8_t nb[8]; PutU64(nb, nonce);
        tr.Absorb(nb, 8);
        pf.insert(pf.end(), nb, nb + 8);
    }
    const std::vector<size_t> pos = DrawPositions(tr, P);

    // 8. Query openings + de-duplicated Merkle multiproofs.
    auto open_rows = [&](const std::vector<std::vector<Fp>>& polys, const Tree& tree) -> bool {
        for (size_t p : pos) {
            const Fp x = shift * wM.Pow(p);
            std::vector<Fp> xp(N);
            xp[0] = Fp::One();
            for (size_t k = 1; k < N; ++k) xp[k] = xp[k - 1] * x;
            std::vector<Fp> row(polys.size());
            ParFor(polys.size(), 1, [&](size_t jb, size_t je) {
                for (size_t j = jb; j < je; ++j) {
                    Fp s = Fp::Zero();
                    for (size_t k = 0; k < N; ++k) s = s + polys[j][k] * xp[k];
                    row[j] = s;
                }
            });
            if (LeafHashFp(row) != tree.n[tree.L + p]) return false;
            for (const auto& v : row) PutFp(pf, v);
        }
        for (const auto& d : tree.Multiproof(pos)) PutDg(pf, d);
        return true;
    };
    if (!open_rows(Tc, tT)) { out.error = "trace opening mismatch"; return out; }
    if (K > 0 && !open_rows(Ac, tA)) { out.error = "aux opening mismatch"; return out; }
    if (!open_rows(Cc, tC)) { out.error = "comp opening mismatch"; return out; }

    for (uint32_t l = 0; l < P.L; ++l) {
        const std::vector<Fe>& cur = layers[l];
        const size_t G = cur.size() / 4;
        std::vector<size_t> gs;
        for (size_t p : pos) gs.push_back(p % G);
        std::sort(gs.begin(), gs.end());
        gs.erase(std::unique(gs.begin(), gs.end()), gs.end());
#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER
        if ((g_fri_tamper_TESTONLY == 3 || g_fri_tamper_TESTONLY == 4) && l == 1) {
            // The slot the verifier compares for group gs[0]: that of the first query landing in it.
            size_t slot = 0;
            for (size_t p : pos) if (p % G == gs[0]) { slot = (p % cur.size()) / G; break; }
            const size_t bad = (g_fri_tamper_TESTONLY == 3) ? slot : (slot + 1) % 4;
            bool first = true;
            for (size_t gi : gs) {
                for (size_t k = 0; k < 4; ++k) PutFe(pf, (first && k == bad) ? cur[gi + k * G] + Fe::One() : cur[gi + k * G]);
                first = false;
            }
        } else
#endif
        for (size_t gi : gs) for (int k = 0; k < 4; ++k) PutFe(pf, cur[gi + k * G]);
        for (const auto& d : ftrees[l].Multiproof(gs)) PutDg(pf, d);
    }

    for (auto& c : Tc) memory_cleanse(c.data(), c.size() * sizeof(Fp));
    for (auto& c : Ac) memory_cleanse(c.data(), c.size() * sizeof(Fp));
    for (auto& c : Cc) memory_cleanse(c.data(), c.size() * sizeof(Fp));

    out.ok = true;
    out.prove_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
    return out;
}

namespace {
//! The Fiat-Shamir values of one verification, for tests that check the hypotheses
//! of the hiding argument on a real proof. Filled only when asked for.
struct ChallengeLog {
    Fe z, gamma;
    std::vector<size_t> positions;
};
} // namespace

//! The verifier. VerifyUnified is this with `log == nullptr`.
static bool VerifyCore(const EngineParams& P,
                       const AirCallbacks& air,
                       std::span<const uint8_t> pf,
                       std::string& why,
                       ChallengeLog* log)
{
    auto fail = [&](const char* w) { why = w; return false; };
    if (!ValidateParams(P) || !air.eval_composition) return fail("invalid params");
    const size_t N = P.N(), M = P.M(), W = P.W, K = P.K;
    const Fp wN = Fp::RootOfUnity(N), wM = Fp::RootOfUnity(M), shift(Fp::GENERATOR);
    Reader rd(pf);
    if (!rd.Need(4) || std::memcmp(pf.data(), USTARK_MAGIC, 4) != 0) return fail("header");
    rd.pos = 4;

    Transcript tr;
    AbsorbHeader(tr, P, air.preamble);
    const Digest rT = rd.Dg();
    if (!rd.ok) return fail("truncated trace root");
    tr.Absorb(rT);
    const Fe beta = tr.DrawFe();
    Digest rA{};
    if (K > 0) {
        rA = rd.Dg();
        if (!rd.ok) return fail("truncated aux root");
        tr.Absorb(rA);
    }
    const Fe alpha = tr.DrawFe();

    const Digest rC = rd.Dg();
    if (!rd.ok) return fail("truncated comp root");
    tr.Absorb(rC);
    const Fe z = tr.DrawFe(), gz = MulB(z, wN);

    const size_t ood0 = rd.pos;
    std::vector<Fe> tz(W), tgz(W), az(K), agz(K), hz(USTARK_NCHUNK + 1);
    for (auto& v : tz) v = rd.FE();
    for (auto& v : tgz) v = rd.FE();
    for (auto& v : az) v = rd.FE();
    for (auto& v : agz) v = rd.FE();
    for (auto& v : hz) v = rd.FE();
    if (!rd.ok) return fail("truncated OOD");
    tr.Absorb(pf.data() + ood0, rd.pos - ood0);

    // The out-of-domain composition check is made LAST.
    // It needs the public control columns at
    // z, which is nearly all of the verifier's time, and it reads nothing but values already
    // read above and absorbs nothing, so its place in the order changes no challenge and no
    // verdict. A proof that fails the grinding check, an opening, a Merkle path or FRI is now
    // refused before that work is done.

    // DEEP weights.
    const Fe gamma = tr.DrawFe();
    std::vector<Fe> ga(W + E * K + E * (USTARK_NCHUNK + 1)), gb(W + E * K);
    Fe g = Fe::One(), Az = Fe::Zero(), Bgz = Fe::Zero();
    {
        size_t ia = 0, ib = 0;
        for (size_t j = 0; j < W; ++j, g = g * gamma) { ga[ia++] = g; Az = Az + g * tz[j]; }
        for (size_t k = 0; k < K; ++k, g = g * gamma) { for (size_t e = 0; e < E; ++e) ga[ia++] = g * Basis(e); Az = Az + g * az[k]; }
        for (size_t c = 0; c <= USTARK_NCHUNK; ++c, g = g * gamma) { for (size_t e = 0; e < E; ++e) ga[ia++] = g * Basis(e); Az = Az + g * hz[c]; }
        for (size_t j = 0; j < W; ++j, g = g * gamma) { gb[ib++] = g; Bgz = Bgz + g * tgz[j]; }
        for (size_t k = 0; k < K; ++k, g = g * gamma) { for (size_t e = 0; e < E; ++e) gb[ib++] = g * Basis(e); Bgz = Bgz + g * agz[k]; }
    }

    std::vector<Digest> fr(P.L);
    std::vector<Fe> fbetas(P.L);
    for (uint32_t l = 0; l < P.L; ++l) {
        fr[l] = rd.Dg();
        if (!rd.ok) return fail("truncated FRI root");
        tr.Absorb(fr[l]);
        fbetas[l] = tr.DrawFe();
    }
    const size_t rem0 = rd.pos;
    std::vector<Fe> rem(P.RemLen());
    for (auto& v : rem) v = rd.FE();
    if (!rd.ok) return fail("truncated FRI remainder");
    tr.Absorb(pf.data() + rem0, rd.pos - rem0);

    const uint64_t nonce = rd.U64();
    if (!rd.ok) return fail("truncated grinding nonce");
    if (!GrindOk(tr.st, nonce, P.grind)) return fail("grinding");
    tr.Absorb(pf.data() + rd.pos - 8, 8);
    const std::vector<size_t> pos = DrawPositions(tr, P);
    if (log != nullptr) { log->z = z; log->gamma = gamma; log->positions = pos; }

    auto read_rows = [&](size_t width, const Digest& root, std::vector<std::vector<Fp>>& rows) {
        rows.assign(pos.size(), std::vector<Fp>(width));
        std::vector<std::pair<size_t, Digest>> lv;
        lv.reserve(pos.size());
        for (size_t qi = 0; qi < pos.size(); ++qi) {
            for (auto& v : rows[qi]) v = rd.F();
            if (!rd.ok) return false;
            lv.emplace_back(pos[qi], LeafHashFp(rows[qi]));
        }
        return VerifyMultiproof(root, M, lv, rd);
    };
    std::vector<std::vector<Fp>> rT_rows, rA_rows, rC_rows;
    if (!read_rows(W, rT, rT_rows)) return fail("trace openings / multiproof");
    if (K > 0 && !read_rows(E * K, rA, rA_rows)) return fail("aux openings / multiproof");
    if (!read_rows(E * (USTARK_NCHUNK + 1), rC, rC_rows)) return fail("comp openings / multiproof");

    // Expected layer-0 FRI values from DEEP.
    std::vector<Fe> expect(pos.size());
    for (size_t qi = 0; qi < pos.size(); ++qi) {
        const Fp x = shift * wM.Pow(pos[qi]);
        const Fe d1 = B2(x) - z, d2 = B2(x) - gz;
        if (d1.IsZero() || d2.IsZero()) return fail("query hit OOD point");
        Fe a = Fe::Zero(), b = Fe::Zero();
        size_t ia = 0, ib = 0;
        for (size_t j = 0; j < W; ++j) a = a + MulB(ga[ia++], rT_rows[qi][j]);
        for (size_t j = 0; j < E * K; ++j) a = a + MulB(ga[ia++], rA_rows[qi][j]);
        for (size_t j = 0; j < E * (USTARK_NCHUNK + 1); ++j) a = a + MulB(ga[ia++], rC_rows[qi][j]);
        for (size_t j = 0; j < W; ++j) b = b + MulB(gb[ib++], rT_rows[qi][j]);
        for (size_t j = 0; j < E * K; ++j) b = b + MulB(gb[ib++], rA_rows[qi][j]);
        expect[qi] = (a - Az) * d1.Inv() + (b - Bgz) * d2.Inv();
    }

    Fp sh = shift;
    size_t Ml = M;
    for (uint32_t l = 0; l < P.L; ++l) {
        const size_t G = Ml / 4;
        std::vector<size_t> gs;
        for (size_t p : pos) gs.push_back(p % G);
        std::sort(gs.begin(), gs.end());
        gs.erase(std::unique(gs.begin(), gs.end()), gs.end());
        std::vector<std::array<Fe, 4>> vals(gs.size());
        std::vector<std::pair<size_t, Digest>> lv;
        lv.reserve(gs.size());
        for (size_t s = 0; s < gs.size(); ++s) {
            for (int k = 0; k < 4; ++k) vals[s][k] = rd.FE();
            if (!rd.ok) return fail("truncated FRI values");
            lv.emplace_back(gs[s], LeafHashGroup(vals[s].data()));
        }
        if (!VerifyMultiproof(fr[l], G, lv, rd)) return fail("FRI multiproof");
        const Fp wl = Fp::RootOfUnity(Ml);
        for (size_t qi = 0; qi < pos.size(); ++qi) {
            const size_t p = pos[qi] % Ml;
            const size_t gidx = p % G, slot = p / G;
            const size_t s = static_cast<size_t>(std::lower_bound(gs.begin(), gs.end(), gidx) - gs.begin());
            if (vals[s][slot] != expect[qi]) return fail("FRI layer value mismatch");
            const Fp xg = sh * wl.Pow(gidx);
            expect[qi] = Fold4(vals[s].data(), fbetas[l], xg.Inv());
        }
        sh = Pow4(sh);
        Ml = G;
    }

    // Final remainder polynomial check.
    const Fp wf = Fp::RootOfUnity(Ml);
    for (size_t qi = 0; qi < pos.size(); ++qi) {
        const Fp x = sh * wf.Pow(pos[qi] % Ml);
        Fe acc = Fe::Zero();
        for (size_t k = rem.size(); k-- > 0;) acc = MulB(acc, x) + rem[k];
        if (acc != expect[qi]) return fail("FRI remainder mismatch");
    }

    if (rd.pos != pf.size()) return fail("trailing bytes");

    // Evaluate public control columns at OOD point z in Fe.
    // Use the sparse barycentric callback when provided (avoids
    // allocating num_ctrl x N and running num_ctrl full-length INTTs); fall back to
    // build_controls + INTT + Horner for synthetic test AIRs.
    std::vector<Fe> ctrl_z(air.num_ctrl);
    if (air.num_ctrl > 0) {
        if (air.eval_controls_at_z) {
            if (!air.eval_controls_at_z(z, ctrl_z) || ctrl_z.size() != air.num_ctrl) {
                return fail("ctrl eval failed");
            }
        } else if (air.build_controls) {
            std::vector<std::vector<Fp>> ctrl_c;
            air.build_controls(ctrl_c);
            if (ctrl_c.size() != air.num_ctrl) return fail("ctrl width mismatch");
            std::vector<Fe> zp(N);
            zp[0] = Fe::One();
            for (size_t k = 1; k < N; ++k) zp[k] = zp[k - 1] * z;
            for (size_t c = 0; c < air.num_ctrl; ++c) {
                INTT(ctrl_c[c], wN);
                Fe s = Fe::Zero();
                for (size_t k = 0; k < N; ++k) s = s + MulB(zp[k], ctrl_c[c][k]);
                ctrl_z[c] = s;
            }
        }
    }

    // OOD constraint composition check: C(z)/Z_H(z) == sum_{c < NCHUNK} z^(c*S) * H'_c(z), S = N - d.
    {
        const Fe zN = z.Pow(N);
        const Fe zh = zN - Fe::One();
        if (zh.IsZero()) return fail("OOD z on trace domain");
        const Fe cz = air.eval_composition(tz.data(), tgz.data(), az.data(), agz.data(),
                                            ctrl_z.data(), beta, alpha, z, zh.Inv());
        Fe hsum = Fe::Zero(), zc = Fe::One();
        const Fe zS = z.Pow(N - USTARK_CHUNK_BLIND);
        for (size_t c = 0; c < USTARK_NCHUNK; ++c, zc = zc * zS) hsum = hsum + zc * hz[c];
        if (cz != hsum) return fail("OOD composition check");
    }
    return true;
}

#ifdef QSAVE_SEEDPROOF_DISHONEST_PROVER

// TEST-ONLY (see src/test/qsave_seedproof_dishonest_prover.h). Not compiled into any node library.
ProveResult ProveUnifiedDishonest_TESTONLY(const EngineParams& P,
                                           const AirCallbacks& air,
                                           std::vector<std::vector<Fp>> main_trace,
                                           std::span<const uint8_t> rand_seed32)
{
    return ProveCore(P, air, std::move(main_trace), rand_seed32, /*skip_degree_check=*/true);
}

void SetFriTamper_TESTONLY(int mode) { g_fri_tamper_TESTONLY = mode; }

ProveResult ProveUnifiedCapture_TESTONLY(const EngineParams& P, const AirCallbacks& air,
                                        std::vector<std::vector<Fp>> main_trace,
                                        std::span<const uint8_t> rand_seed32,
                                        std::vector<Fp>* tail0, bool capture_only)
{
    g_capture_tail_TESTONLY = tail0;
    g_capture_only_TESTONLY = capture_only;
    ProveResult r = ProveCore(P, air, std::move(main_trace), rand_seed32, /*skip_degree_check=*/false);
    g_capture_tail_TESTONLY = nullptr;
    g_capture_only_TESTONLY = false;
    return r;
}

//! TEST-ONLY: run the verifier's checks on `proof` and report z, gamma and the query positions.
bool ReplayChallenges_TESTONLY(const EngineParams& P, const AirCallbacks& air, std::span<const uint8_t> proof,
                               Fe& z, Fe& gamma, std::vector<size_t>& positions)
{
    ChallengeLog log;
    std::string why;
    if (!VerifyCore(P, air, proof, why, &log)) return false;
    z = log.z; gamma = log.gamma; positions = log.positions;
    return true;
}

#else // !QSAVE_SEEDPROOF_DISHONEST_PROVER

ProveResult ProveUnified(const EngineParams& P,
                         const AirCallbacks& air,
                         std::vector<std::vector<Fp>> main_trace,
                         std::span<const uint8_t> rand_seed32)
{
    return ProveCore(P, air, std::move(main_trace), rand_seed32, /*skip_degree_check=*/false);
}

bool VerifyUnified(const EngineParams& P,
                   const AirCallbacks& air,
                   std::span<const uint8_t> pf,
                   std::string& why)
{
    return VerifyCore(P, air, pf, why, nullptr);
}

#endif // QSAVE_SEEDPROOF_DISHONEST_PROVER

} // namespace QSAVE::seedproof::ustark
