// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: a MEASUREMENT program, not a node test and not part of any build target.
//
// What it measures: the time and the memory the seed-proof verifier of this tree spends to
// refuse a proof made with no witness, in which every committed polynomial is the zero
// polynomial. Such a string costs its
// maker about 2^16 SHA-256 calls (the grinding nonce). It passes the envelope check, the
// grinding check, every row opening and Merkle multiproof, the DEEP value, the five FRI
// layers, the remainder and the trailing-bytes check, and is refused by the last check, the
// out-of-domain composition check, after the verifier has built and interpolated every
// public control column.
//
// The proof bytes are made with the transcript code of an earlier demonstration that ran
// the engine with a stand-in AIR. This program runs the
// REAL verifier: the public entry VerifyUnifiedSeedStark, on real public inputs of a test
// seed, with the real AIR, the real control columns and the real constraint evaluation.
// To make the bytes it needs the Fiat-Shamir preamble of those public inputs, which is
// internal to unified_seed_stark.cpp; the file is therefore included as text (nothing in it
// is changed) and one helper below reads the parameters and the preamble.
//
// Build and run: contrib/qsave/integration/zero_proof_refusal.sh
// Arguments: family (0 P2PKH, 1 P2SH-P2WPKH, 2 P2WPKH, 3 P2TR), repetitions.

#include <consensus/qsave/seedproof/unified_seed_stark.cpp> // as text: see above

#include <sys/resource.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>

namespace QSAVE::seedproof::unified {
//! The engine parameters and the transcript preamble the verifier derives from `pub`.
static bool MeasureShape(const UnifiedSeedPublicInputs& pub, EngineParams& P, std::vector<uint8_t>& preamble, uint32_t& num_ctrl, std::string& why)
{
    DecodedPublicContext ctx{};
    if (!DecodeAndValidatePublicInputs(pub, ctx, why)) return false;
    P = MakeUnifiedEngineParams(pub.source_family);
    const AirCallbacks air = MakeUnifiedAir(pub, ctx, /*clause2_only=*/false);
    preamble = air.preamble;
    num_ctrl = air.num_ctrl;
    return true;
}
} // namespace QSAVE::seedproof::unified

using namespace QSAVE::seedproof::ustark;
using Dg = std::array<uint8_t, 32>;

static Dg Sha(const uint8_t* d, size_t n) { Dg o{}; CSHA256().Write(d, n).Finalize(o.data()); return o; }
static Dg H2(const Dg& a, const Dg& b) { uint8_t buf[64]; memcpy(buf, a.data(), 32); memcpy(buf + 32, b.data(), 32); return Sha(buf, 64); }
static void PutU64(uint8_t* o, uint64_t v) { for (int i = 0; i < 8; ++i) o[i] = uint8_t(v >> (8 * i)); }
static uint64_t g_hashes = 0;

struct Tr {
    Dg st{}; uint64_t ctr{0};
    void Absorb(const uint8_t* d, size_t n) { CSHA256 h; h.Write(st.data(), 32); if (n) h.Write(d, n); h.Finalize(st.data()); ctr = 0; ++g_hashes; }
    uint64_t DrawU64() { uint8_t b[40]; memcpy(b, st.data(), 32); PutU64(b + 32, ctr++); Dg d = Sha(b, 40); ++g_hashes; uint64_t v = 0; for (int i = 0; i < 8; ++i) v |= uint64_t(d[i]) << (8 * i); return v; }
};

// Level hashes of a tree whose `leaves` leaves all equal `leaf`: lv[0] = leaf, lv[k] = node k levels up.
static std::vector<Dg> Levels(const Dg& leaf, size_t leaves)
{
    std::vector<Dg> lv{leaf};
    for (size_t s = leaves; s > 1; s /= 2) { lv.push_back(H2(lv.back(), lv.back())); ++g_hashes; }
    return lv;
}
// The siblings the verifier's VerifyMultiproof reads for sorted distinct leaf indices `idx`.
static void Multiproof(std::vector<uint8_t>& pf, const std::vector<Dg>& lv, size_t leaves, std::vector<size_t> cur)
{
    for (auto& c : cur) c += leaves;
    size_t level = 0;
    while (cur[0] != 1) {
        std::vector<size_t> next;
        for (size_t k = 0; k < cur.size(); ++k) {
            if (k + 1 < cur.size() && cur[k + 1] == (cur[k] ^ 1)) { next.push_back(cur[k] >> 1); ++k; continue; }
            pf.insert(pf.end(), lv[level].begin(), lv[level].end());
            next.push_back(cur[k] >> 1);
        }
        cur.swap(next);
        ++level;
    }
}


static long MaxRssBytes()
{
    struct rusage ru{};
    getrusage(RUSAGE_SELF, &ru);
#ifdef __APPLE__
    return ru.ru_maxrss; // bytes
#else
    return ru.ru_maxrss * 1024L; // kilobytes
#endif
}

//! Resident memory now (not the high-water mark), by asking ps. 0 if it cannot be read.
static long RssNowBytes()
{
    char cmd[64];
    snprintf(cmd, sizeof(cmd), "ps -o rss= -p %d", (int)getpid());
    FILE* f = popen(cmd, "r");
    if (f == nullptr) return 0;
    long kb = 0;
    if (fscanf(f, "%ld", &kb) != 1) kb = 0;
    pclose(f);
    return kb * 1024L;
}

int main(int argc, char** argv)
{
    using namespace QSAVE::seedproof;
    using namespace QSAVE::seedproof::unified;
    const int family_arg = argc > 1 ? atoi(argv[1]) : 2;
    const int reps = argc > 2 ? atoi(argv[2]) : 3;
    if (family_arg < 0 || family_arg > 3 || reps < 1) return 2;

    // Real public inputs: a test seed, a QD4 header core of the family (as in the QD4 record format).
    std::array<uint8_t, 64> seed{};
    for (size_t i = 0; i < 64; ++i) seed[i] = static_cast<uint8_t>((i * 17 + 31 + 0x5A) & 0xFF);
    std::array<uint8_t, 16> hdr{};
    hdr[0] = 'Q'; hdr[1] = 'D'; hdr[2] = '4'; hdr[3] = 0x01; hdr[4] = 0x41; hdr[5] = 3; hdr[6] = 0x02; hdr[7] = 0x01;
    hdr[8] = static_cast<uint8_t>(family_arg); // locator: family in the top byte, account, change, index and revision zero
    std::array<uint8_t, 32> ppih{};
    for (size_t i = 0; i < 32; ++i) ppih[i] = static_cast<uint8_t>((i * 13 + 7) & 0xFF);
    UnifiedSeedPublicInputs pub{};
    if (!BuildUnifiedPublicInputs(seed, hdr, /*leaf_index=*/0, /*spent_amount=*/12345678ULL, ppih, pub)) {
        printf("public inputs could not be built\n");
        return 2;
    }
    EngineParams P;
    AirCallbacks air; // only its preamble is used below
    uint32_t num_ctrl = 0;
    std::string why;
    if (!MeasureShape(pub, P, air.preamble, num_ctrl, why)) {
        printf("public inputs refused: %s\n", why.c_str());
        return 2;
    }
    const size_t N = P.N(), M = P.M();

    const auto t0 = std::chrono::steady_clock::now();
    std::vector<uint8_t> pf(USTARK_MAGIC, USTARK_MAGIC + 4);
    Tr tr;
    tr.Absorb(USTARK_MAGIC, 4);
    {
        uint8_t b[96];
        const uint32_t f[12] = {P.W, P.logN, P.logB, P.q, P.grind, P.L, P.K, P.R, USTARK_EXT, USTARK_NCHUNK, USTARK_CHUNK_BLIND, uint32_t(air.preamble.size())};
        for (int i = 0; i < 12; ++i) PutU64(b + 8 * i, f[i]);
        tr.Absorb(b, 96);
        tr.Absorb(air.preamble.data(), air.preamble.size());
    }
    const size_t wT = P.W, wA = USTARK_EXT * P.K, wC = USTARK_EXT * (USTARK_NCHUNK + 1);
    const std::vector<uint8_t> zeros(8 * std::max<size_t>({wT, 2 * (P.W + P.K) * 3 + 15, N}) * 3, 0);
    const std::vector<Dg> lvT = Levels(Sha(zeros.data(), 8 * wT), M), lvA = Levels(Sha(zeros.data(), 8 * wA), M), lvC = Levels(Sha(zeros.data(), 8 * wC), M);
    auto root = [&](const std::vector<Dg>& lv) { pf.insert(pf.end(), lv.back().begin(), lv.back().end()); tr.Absorb(lv.back().data(), 32); };
    root(lvT); root(lvA); root(lvC);
    const size_t ood = (2 * P.W + 2 * P.K + USTARK_NCHUNK + 1) * 24;
    pf.insert(pf.end(), ood, 0); tr.Absorb(zeros.data(), ood);
    std::vector<std::vector<Dg>> lvF;
    for (uint32_t l = 0; l < P.L; ++l) { lvF.push_back(Levels(Sha(zeros.data(), 96), M >> (2 * (l + 1)))); root(lvF.back()); }
    pf.insert(pf.end(), P.RemLen() * 24, 0); tr.Absorb(zeros.data(), P.RemLen() * 24);
    uint64_t nonce = 0;
    for (;; ++nonce) {
        uint8_t b[45]; memcpy(b, tr.st.data(), 32); memcpy(b + 32, "grind", 5); PutU64(b + 37, nonce);
        const Dg d = Sha(b, 45); ++g_hashes;
        if (d[0] == 0 && d[1] == 0) break;
    }
    { uint8_t nb[8]; PutU64(nb, nonce); pf.insert(pf.end(), nb, nb + 8); tr.Absorb(nb, 8); }
    std::vector<size_t> pos;
    while (pos.size() < P.q) { const size_t p = size_t(tr.DrawU64() & (M - 1)); if (std::find(pos.begin(), pos.end(), p) == pos.end()) pos.push_back(p); }
    std::sort(pos.begin(), pos.end());
    auto rows = [&](size_t width, const std::vector<Dg>& lv) { pf.insert(pf.end(), P.q * width * 8, 0); Multiproof(pf, lv, M, pos); };
    rows(wT, lvT); rows(wA, lvA); rows(wC, lvC);
    for (uint32_t l = 0; l < P.L; ++l) {
        const size_t G = M >> (2 * (l + 1));
        std::vector<size_t> gs; for (size_t p : pos) gs.push_back(p % G);
        std::sort(gs.begin(), gs.end()); gs.erase(std::unique(gs.begin(), gs.end()), gs.end());
        pf.insert(pf.end(), gs.size() * 96, 0);
        Multiproof(pf, lvF[l], G, gs);
    }
    const double make_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    printf("family=%d logN=%u num_ctrl=%u width=%u aux=%u proof_bytes=%zu maker_sha256_calls=%llu make_seconds=%.3f\n",
           family_arg, P.logN, num_ctrl, P.W, P.K, pf.size(), (unsigned long long)g_hashes, make_s);

    // Control first, so that its memory is not hidden by the other: the same bytes with the
    // last byte changed are refused before the control columns are built.
    {
        std::vector<uint8_t> bad = pf;
        bad[bad.size() - 1] ^= 1;
        const long rss0 = MaxRssBytes();
        const auto t = std::chrono::steady_clock::now();
        const bool ok = VerifyUnifiedSeedStark(bad, pub, why);
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
        printf("control (last byte changed): accepted=%d why=\"%s\" seconds=%.3f max_rss_before=%ld max_rss_after=%ld\n",
               ok, why.c_str(), s, rss0, MaxRssBytes());
        if (ok) return 1;
    }
    bool any_accepted = false;
    for (int r = 0; r < reps; ++r) {
        const long rss0 = MaxRssBytes();
        const auto t = std::chrono::steady_clock::now();
        const bool ok = VerifyUnifiedSeedStark(pf, pub, why);
        const double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
        const long rss1 = MaxRssBytes();
        printf("zero proof, run %d: accepted=%d why=\"%s\" seconds=%.3f max_rss_before=%ld max_rss_after=%ld (+%.1f MiB) rss_now_after=%ld control_columns_bytes=%zu\n",
               r + 1, ok, why.c_str(), s, rss0, rss1, double(rss1 - rss0) / 1048576.0, RssNowBytes(), size_t(num_ctrl) * N * 8);
        any_accepted = any_accepted || ok;
    }
    return any_accepted ? 1 : 0;
}
