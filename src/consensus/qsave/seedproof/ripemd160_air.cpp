// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/seedproof/ripemd160_air.h>

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/merkle.h>
#include <consensus/qsave/stark/ntt.h>
#include <consensus/qsave/stark/poseidon.h>
#include <consensus/qsave/stark/transcript.h>
#include <consensus/qsave/stark/stark_common.h>

#include <crypto/hmac_sha512.h>
#include <crypto/ripemd160.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <thread>
#include <vector>

namespace QSAVE::seedproof::ripemd160air {

using stark::Fp;

// ============================================================================
// Oracle (ground truth): Bitcoin Core's CRIPEMD160.
// ============================================================================
std::array<unsigned char, 20> Ripemd160Oracle(std::span<const unsigned char> msg)
{
    std::array<unsigned char, 20> out{};
    CRIPEMD160().Write(msg.data(), msg.size()).Finalize(out.data());
    return out;
}

namespace {

// ------------------------------ schedules -----------------------------------
// RIPEMD-160 message-word order and rotation amounts for the LEFT and RIGHT
// lines, round order i = 0..79. These are the standard tables (Dobbertin et al.);
// they are cross-locked at test time by requiring the in-circuit read-out to
// reproduce CRIPEMD160 and the published KATs — a wrong table cannot pass.
constexpr uint8_t RL[80] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13};
constexpr uint8_t SL[80] = {
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6};
constexpr uint8_t RR[80] = {
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11};
constexpr uint8_t SR[80] = {
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11};

// Per round-group (g = round/16, 0..4) constants. Left uses f1..f5 in group order
// with KL[g]; right uses f5..f1 (group index 4-g) with KR[g].
constexpr uint32_t KL[5] = {0x00000000u, 0x5A827999u, 0x6ED9EBA1u, 0x8F1BBCDCu, 0xA953FD4Eu};
constexpr uint32_t KR[5] = {0x50A28BE6u, 0x5C4DD124u, 0x6D703EF3u, 0x7A6D76E9u, 0x00000000u};

// RIPEMD-160 IV (little-endian 32-bit words h0..h4).
constexpr uint32_t IV[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};

// ---------------------------- native round math -----------------------------
inline uint32_t Rol(uint32_t x, unsigned s) { return (x << s) | (x >> (32 - s)); }

// f(group, x, y, z): group 0 -> f1 ... group 4 -> f5 (the LEFT-line ordering; the
// right line calls this with group 4-g).
inline uint32_t FNative(unsigned group, uint32_t x, uint32_t y, uint32_t z)
{
    switch (group) {
    case 0: return x ^ y ^ z;              // f1
    case 1: return (x & y) | (~x & z);     // f2
    case 2: return (x | ~y) ^ z;           // f3
    case 3: return (x & z) | (y & ~z);     // f4
    default: return x ^ (y | ~z);          // f5
    }
}

// --------------------------- AIR column layout ------------------------------
// Per-row committed witness. Two identical LINE blocks (left, right), then the
// shared 16 message words, the 5 combine digest words and their 5 carries.
constexpr uint32_t W_A = 0, W_B = 1, W_C = 2, W_D = 3, W_E = 4; // state words
constexpr uint32_t BITS_B = 5;    // 32 bit cells of B
constexpr uint32_t BITS_C = 37;   // 32 bit cells of C
constexpr uint32_t BITS_D = 69;   // 32 bit cells of D
constexpr uint32_t BITS_RS = 101; // 32 bit cells of the reduced pre-rotate sum RS
constexpr uint32_t CADD1 = 133;   // carry of add-1 (A+f+X+K), value 0..3
constexpr uint32_t CADD2 = 134;   // carry of add-2 (rol(RS)+E), value 0..1
constexpr uint32_t LINE_STRIDE = 135;

constexpr uint32_t LEFT_BASE = 0;
constexpr uint32_t RIGHT_BASE = LINE_STRIDE;          // 135
constexpr uint32_t MSG_BASE = 2 * LINE_STRIDE;        // 270: X[0..15]
constexpr uint32_t DIG_BASE = MSG_BASE + 16;          // 286: dcol0..4
constexpr uint32_t CC_BASE = DIG_BASE + 5;            // 291: cc0..4
constexpr uint32_t NUM_COLUMNS = CC_BASE + 5;         // 296

constexpr uint32_t ROUND_ROWS = 80;
constexpr uint32_t NROWS = ROUND_ROWS + 1;            // 81 (final combine row 80)

using Row = std::array<Fp, NUM_COLUMNS>;
using Trace = std::vector<Row>;

// pow2[j] = 2^j as Fp (j = 0..32).
struct Pow2Tab {
    Fp v[33];
    Pow2Tab()
    {
        Fp f = Fp::One();
        for (int j = 0; j <= 32; ++j) { v[j] = f; f = f + f; }
    }
};
const Pow2Tab& Pows()
{
    static const Pow2Tab t;
    return t;
}

// ------------------- field-poly helpers (mirror sha_air) --------------------
inline Fp Xor2(Fp a, Fp b) { const Fp two(2); return a + b - two * (a * b); }
inline Fp Xor3(Fp a, Fp b, Fp c)
{
    const Fp two(2), four(4);
    return a + b + c - two * (a * b + a * c + b * c) + four * (a * b * c);
}
// OR(a,b) = a + b - a*b ; NOT(a) = 1 - a. Boolean f as a field poly of the bits.
inline Fp FBitPoly(unsigned group, Fp b, Fp c, Fp d)
{
    const Fp one = Fp::One();
    switch (group) {
    case 0: // f1: b ^ c ^ d
        return Xor3(b, c, d);
    case 1: // f2: (b & c) | (~b & d)  ==  b ? c : d
        return b * c + (one - b) * d;
    case 2: { // f3: (b | ~c) ^ d
        const Fp orv = b + (one - c) - b * (one - c); // b | ~c
        return Xor2(orv, d);
    }
    case 3: // f4: (b & d) | (c & ~d)  ==  d ? b : c
        return d * b + (one - d) * c;
    default: { // f5: b ^ (c | ~d)
        const Fp orv = c + (one - d) - c * (one - d); // c | ~d
        return Xor2(b, orv);
    }
    }
}

// A RowView over cur/next rows for one line (base = LEFT_BASE or RIGHT_BASE).
struct LineView {
    const Row* cur;
    const Row* nxt;
    uint32_t base;

    Fp W(uint32_t w) const { return (*cur)[base + w]; }
    Fp NW(uint32_t w) const { return (*nxt)[base + w]; }
    Fp Bbit(uint32_t bitbase, uint32_t i) const { return (*cur)[base + bitbase + i]; }
};

// Recompose 32 bit cells [bitbase..] into a word value.
inline Fp Recomp(const LineView& v, uint32_t bitbase)
{
    const Pow2Tab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.v[j] * v.Bbit(bitbase, j);
    return acc;
}
// Rotate-left by s: result bit j = source bit (j - s mod 32).
inline Fp RotLeft(const LineView& v, uint32_t bitbase, unsigned s)
{
    const Pow2Tab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.v[j] * v.Bbit(bitbase, (j + 32 - s) % 32);
    return acc;
}
// f(B,C,D) recomposed word from the B/C/D bit banks under `group`.
inline Fp FWord(const LineView& v, unsigned group)
{
    const Pow2Tab& pw = Pows();
    Fp acc = Fp::Zero();
    for (uint32_t j = 0; j < 32; ++j) {
        acc = acc + pw.v[j] * FBitPoly(group, v.Bbit(BITS_B, j), v.Bbit(BITS_C, j), v.Bbit(BITS_D, j));
    }
    return acc;
}

// ---------------------------- constraint emitter ----------------------------
// Emits (residual) terms that MUST be zero for a valid trace, in a fixed order.
// A CheckVisitor flags any non-zero residual. The per-row schedule (message
// index / shift / constant / function-group) is looked up from the fixed tables
// by round index `i` — the RIPEMD-160 public control.
struct CheckVisitor {
    bool ok{true};
    void operator()(Fp residual) { if (!residual.IsZero()) ok = false; }
};

// Emit the round constraints for ONE line at round `i` (0..79).
template <typename Emit>
void EmitLineRound(const Row& cur, const Row& nxt, uint32_t base, uint32_t i,
                   const uint8_t r_tab[80], const uint8_t s_tab[80],
                   const uint32_t k_tab[5], bool right_line, Emit&& emit)
{
    const Pow2Tab& pw = Pows();
    const Fp one = Fp::One();
    const Fp two32 = pw.v[32];
    const uint32_t g = i / 16;                          // round-group 0..4
    const unsigned group = right_line ? (4u - g) : g;   // right line runs f5..f1
    const Fp K(k_tab[g]);
    const unsigned s = s_tab[i];
    const uint32_t xidx = r_tab[i];

    LineView v{&cur, &nxt, base};

    // (1) booleanity of every B/C/D/RS bit.
    for (uint32_t bb : {BITS_B, BITS_C, BITS_D, BITS_RS}) {
        for (uint32_t j = 0; j < 32; ++j) {
            const Fp x = v.Bbit(bb, j);
            emit(x * (x - one));
        }
    }
    // (2) carry range: CADD1 in {0,1,2,3}; CADD2 in {0,1}.
    {
        const Fp c1 = cur[base + CADD1];
        emit(c1 * (c1 - one) * (c1 - Fp(2)) * (c1 - Fp(3)));
        const Fp c2 = cur[base + CADD2];
        emit(c2 * (c2 - one));
    }
    // (3) recomposition: word B,C,D == their bit banks.
    emit(v.W(W_B) - Recomp(v, BITS_B));
    emit(v.W(W_C) - Recomp(v, BITS_C));
    emit(v.W(W_D) - Recomp(v, BITS_D));

    // (4) add-1: A + f(B,C,D) + X[r] + K == RS + CADD1*2^32   (RS from its bits).
    const Fp RS = Recomp(v, BITS_RS);
    const Fp Fw = FWord(v, group);
    const Fp X = cur[MSG_BASE + xidx];
    emit(v.W(W_A) + Fw + X + K - RS - two32 * cur[base + CADD1]);

    // (5) add-2: rol_s(RS) + E == next.B + CADD2*2^32.
    const Fp ROT = RotLeft(v, BITS_RS, s);
    emit(ROT + v.W(W_E) - v.NW(W_B) - two32 * cur[base + CADD2]);

    // (6) state permutation to next row: A'=E, C'=B, D'=rol10(C), E'=D.
    emit(v.NW(W_A) - v.W(W_E));
    emit(v.NW(W_C) - v.W(W_B));
    emit(v.NW(W_D) - RotLeft(v, BITS_C, 10));
    emit(v.NW(W_E) - v.W(W_D));
}

// Emit the whole-trace constraints via `emit`. Also (when reading) fills digest.
template <typename Emit>
void EmitTrace(const Trace& t, Emit&& emit)
{
    // Boundary: row 0 both lines initialise to the IV chaining value.
    for (uint32_t w = 0; w < 5; ++w) {
        emit(t[0][LEFT_BASE + w] - Fp(IV[w]));
        emit(t[0][RIGHT_BASE + w] - Fp(IV[w]));
    }
    // Message consistency: the 16 block words are constant across round rows.
    for (uint32_t i = 0; i < ROUND_ROWS; ++i) {
        for (uint32_t w = 0; w < 16; ++w) emit(t[i + 1][MSG_BASE + w] - t[i][MSG_BASE + w]);
    }
    // Round rows.
    for (uint32_t i = 0; i < ROUND_ROWS; ++i) {
        EmitLineRound(t[i], t[i + 1], LEFT_BASE, i, RL, SL, KL, /*right=*/false, emit);
        EmitLineRound(t[i], t[i + 1], RIGHT_BASE, i, RR, SR, KR, /*right=*/true, emit);
    }
    // Combine (row 80): fold the two lines + IV into the 5 digest words.
    // d0=h1+CL+DR, d1=h2+DL+ER, d2=h3+EL+AR, d3=h4+AL+BR, d4=h0+BL+CR.
    const Pow2Tab& pw = Pows();
    const Fp two32 = pw.v[32];
    const Row& f = t[ROUND_ROWS];
    struct Comb { uint32_t iv, l, r; };
    const Comb cmb[5] = {
        {1, LEFT_BASE + W_C, RIGHT_BASE + W_D},
        {2, LEFT_BASE + W_D, RIGHT_BASE + W_E},
        {3, LEFT_BASE + W_E, RIGHT_BASE + W_A},
        {4, LEFT_BASE + W_A, RIGHT_BASE + W_B},
        {0, LEFT_BASE + W_B, RIGHT_BASE + W_C}};
    for (uint32_t d = 0; d < 5; ++d) {
        const Fp cc = f[CC_BASE + d];
        emit(cc * (cc - Fp(1)) * (cc - Fp(2)));                       // carry in {0,1,2}
        emit(Fp(IV[cmb[d].iv]) + f[cmb[d].l] + f[cmb[d].r] - f[DIG_BASE + d] - two32 * cc);
    }
}

// -------------------------------- readout -----------------------------------
// The digest word columns hold canonical < 2^32 values in a valid trace; read the
// low 32 bits little-endian (RIPEMD-160 emits h0..h4 as LE 32-bit words).
std::array<unsigned char, 20> ReadDigest(const Trace& t)
{
    std::array<unsigned char, 20> out{};
    const Row& f = t[ROUND_ROWS];
    for (uint32_t d = 0; d < 5; ++d) {
        const uint32_t w = static_cast<uint32_t>(f[DIG_BASE + d].m_val & 0xFFFFFFFFu);
        out[d * 4 + 0] = static_cast<unsigned char>(w & 0xFF);
        out[d * 4 + 1] = static_cast<unsigned char>((w >> 8) & 0xFF);
        out[d * 4 + 2] = static_cast<unsigned char>((w >> 16) & 0xFF);
        out[d * 4 + 3] = static_cast<unsigned char>((w >> 24) & 0xFF);
    }
    return out;
}

// ----------------------------- witness builder ------------------------------
// Pad `msg` (<= 55 bytes) into one 512-bit block and generate the full trace by
// running the canonical fixed-register RIPEMD-160 round for both lines.
bool BuildTrace(std::span<const unsigned char> msg, Trace& t)
{
    if (msg.size() > 55) return false;

    // MD padding into a single 64-byte block: msg || 0x80 || 0-pad || LE64(bitlen).
    unsigned char block[64] = {0};
    std::memcpy(block, msg.data(), msg.size());
    block[msg.size()] = 0x80;
    const uint64_t bitlen = static_cast<uint64_t>(msg.size()) * 8u;
    for (int b = 0; b < 8; ++b) block[56 + b] = static_cast<unsigned char>((bitlen >> (8 * b)) & 0xFF);

    uint32_t X[16];
    for (int w = 0; w < 16; ++w) {
        X[w] = static_cast<uint32_t>(block[4 * w]) | (static_cast<uint32_t>(block[4 * w + 1]) << 8) |
               (static_cast<uint32_t>(block[4 * w + 2]) << 16) | (static_cast<uint32_t>(block[4 * w + 3]) << 24);
    }

    t.assign(NROWS, Row{});
    // message words in every row.
    for (uint32_t i = 0; i < NROWS; ++i)
        for (int w = 0; w < 16; ++w) t[i][MSG_BASE + w] = Fp(X[w]);

    // per-line current state (canonical fixed-register form).
    uint32_t L[5], R[5];
    for (int j = 0; j < 5; ++j) { L[j] = IV[j]; R[j] = IV[j]; }

    auto put_word = [&](uint32_t row, uint32_t base, const uint32_t st[5]) {
        for (int j = 0; j < 5; ++j) t[row][base + j] = Fp(st[j]);
    };
    auto put_bits = [&](uint32_t row, uint32_t base, uint32_t bitbase, uint32_t val) {
        for (uint32_t j = 0; j < 32; ++j) t[row][base + bitbase + j] = Fp((val >> j) & 1u);
    };

    put_word(0, LEFT_BASE, L);
    put_word(0, RIGHT_BASE, R);

    for (uint32_t i = 0; i < ROUND_ROWS; ++i) {
        const uint32_t g = i / 16;
        // ---- left line ----
        {
            const uint32_t A = L[0], B = L[1], C = L[2], D = L[3], E = L[4];
            const uint32_t Fw = FNative(g, B, C, D);
            const uint64_t sum1 = static_cast<uint64_t>(A) + Fw + X[RL[i]] + KL[g];
            const uint32_t RS = static_cast<uint32_t>(sum1 & 0xFFFFFFFFu);
            const uint32_t c1 = static_cast<uint32_t>(sum1 >> 32);
            const uint32_t ROT = Rol(RS, SL[i]);
            const uint64_t sum2 = static_cast<uint64_t>(ROT) + E;
            const uint32_t T = static_cast<uint32_t>(sum2 & 0xFFFFFFFFu);
            const uint32_t c2 = static_cast<uint32_t>(sum2 >> 32);
            put_bits(i, LEFT_BASE, BITS_B, B);
            put_bits(i, LEFT_BASE, BITS_C, C);
            put_bits(i, LEFT_BASE, BITS_D, D);
            put_bits(i, LEFT_BASE, BITS_RS, RS);
            t[i][LEFT_BASE + CADD1] = Fp(c1);
            t[i][LEFT_BASE + CADD2] = Fp(c2);
            L[0] = E; L[1] = T; L[2] = B; L[3] = Rol(C, 10); L[4] = D;
        }
        // ---- right line ----
        {
            const uint32_t A = R[0], B = R[1], C = R[2], D = R[3], E = R[4];
            const unsigned group = 4u - g;
            const uint32_t Fw = FNative(group, B, C, D);
            const uint64_t sum1 = static_cast<uint64_t>(A) + Fw + X[RR[i]] + KR[g];
            const uint32_t RS = static_cast<uint32_t>(sum1 & 0xFFFFFFFFu);
            const uint32_t c1 = static_cast<uint32_t>(sum1 >> 32);
            const uint32_t ROT = Rol(RS, SR[i]);
            const uint64_t sum2 = static_cast<uint64_t>(ROT) + E;
            const uint32_t T = static_cast<uint32_t>(sum2 & 0xFFFFFFFFu);
            const uint32_t c2 = static_cast<uint32_t>(sum2 >> 32);
            put_bits(i, RIGHT_BASE, BITS_B, B);
            put_bits(i, RIGHT_BASE, BITS_C, C);
            put_bits(i, RIGHT_BASE, BITS_D, D);
            put_bits(i, RIGHT_BASE, BITS_RS, RS);
            t[i][RIGHT_BASE + CADD1] = Fp(c1);
            t[i][RIGHT_BASE + CADD2] = Fp(c2);
            R[0] = E; R[1] = T; R[2] = B; R[3] = Rol(C, 10); R[4] = D;
        }
        put_word(i + 1, LEFT_BASE, L);
        put_word(i + 1, RIGHT_BASE, R);
    }

    // combine at row 80.
    const Row& fin = t[ROUND_ROWS];
    (void)fin;
    struct Comb { uint32_t iv, l, r; };
    const Comb cmb[5] = {
        {1, LEFT_BASE + W_C, RIGHT_BASE + W_D},
        {2, LEFT_BASE + W_D, RIGHT_BASE + W_E},
        {3, LEFT_BASE + W_E, RIGHT_BASE + W_A},
        {4, LEFT_BASE + W_A, RIGHT_BASE + W_B},
        {0, LEFT_BASE + W_B, RIGHT_BASE + W_C}};
    for (uint32_t d = 0; d < 5; ++d) {
        const uint32_t lv = static_cast<uint32_t>(t[ROUND_ROWS][cmb[d].l].m_val & 0xFFFFFFFFu);
        const uint32_t rv = static_cast<uint32_t>(t[ROUND_ROWS][cmb[d].r].m_val & 0xFFFFFFFFu);
        const uint64_t s = static_cast<uint64_t>(IV[cmb[d].iv]) + lv + rv;
        t[ROUND_ROWS][DIG_BASE + d] = Fp(static_cast<uint32_t>(s & 0xFFFFFFFFu));
        t[ROUND_ROWS][CC_BASE + d] = Fp(static_cast<uint32_t>(s >> 32));
    }
    return true;
}

bool CheckTrace(const Trace& t)
{
    CheckVisitor cv;
    EmitTrace(t, [&](Fp r) { cv(r); });
    return cv.ok;
}

} // namespace

Ripemd160AirShape GetRipemd160AirShape()
{
    return Ripemd160AirShape{/*rows=*/NROWS, /*columns=*/NUM_COLUMNS, /*round_rows=*/ROUND_ROWS};
}

Ripemd160AirResult Ripemd160AirNativeCheck(std::span<const unsigned char> msg)
{
    Ripemd160AirResult res;
    res.rows = NROWS;
    res.columns = NUM_COLUMNS;

    Trace t;
    if (!BuildTrace(msg, t)) return res; // built=false (msg > 55 bytes)
    res.built = true;

    res.check_passed = CheckTrace(t);
    res.digest = ReadDigest(t);
    res.digest_matches_oracle = (res.digest == Ripemd160Oracle(msg));
    return res;
}

bool Ripemd160AirTamperRejected(std::span<const unsigned char> msg, uint32_t tamper_col, uint32_t tamper_row)
{
    if (tamper_col >= NUM_COLUMNS || tamper_row >= NROWS) return false;
    Trace t;
    if (!BuildTrace(msg, t)) return false;
    if (!CheckTrace(t)) return false; // control must start valid
    t[tamper_row][tamper_col] = t[tamper_row][tamper_col] + Fp::One();
    return !CheckTrace(t); // tampered trace MUST be rejected
}

// ============================================================================
// Perfect-ZK STARK prover & verifier for single-block RIPEMD-160 (N=128).
// Reuses the exact 296-column layout and round/combine equations with
// public schedule selectors (61 control columns), trace masking (B=64),
// and FRI randomizer R(X) of degree < 8*N = 1024.
// ============================================================================
namespace {

using stark::FiatShamirChannel;
using stark::FriQueryLayer;
using stark::MerklePath;
using stark::MerkleTree;
using stark::PoseidonHash;
using stark::QueryProof;

constexpr uint8_t kRotShifts[10] = {5, 6, 7, 8, 9, 11, 12, 13, 14, 15};
constexpr uint32_t CT_SEL_ROUND = 0;
constexpr uint32_t CT_SEL_COMB = 1;
constexpr uint32_t CT_KL = 2;
constexpr uint32_t CT_KR = 3;
constexpr uint32_t CT_GRP_BASE = 4;    // 5 cols (g = 0..4)
constexpr uint32_t CT_XL_BASE = 9;     // 16 cols
constexpr uint32_t CT_XR_BASE = 25;    // 16 cols
constexpr uint32_t CT_ROTL_BASE = 41;  // 10 cols
constexpr uint32_t CT_ROTR_BASE = 51;  // 10 cols
static_assert(CT_ROTR_BASE + 10 == RIPEMD160_NUM_CTRL);

constexpr char RIPEMD_TRANSCRIPT_TAG[] = "QSAVE/v1/ripemd160-air-stark-transcript";
constexpr size_t RIPEMD_MAX_PROOF_BYTES = 1u << 22;
const Fp R_TWO_INV = Fp::FromRaw(Fp::TWO_INV_RAW);

inline bool IsPow2(uint64_t x) { return x != 0 && (x & (x - 1)) == 0; }
inline uint32_t Log2Exact(uint64_t x) { uint32_t r = 0; while (x > 1) { x >>= 1; ++r; } return r; }
inline uint32_t CanonicalFriLayers(uint32_t N) { return (N <= 16) ? 1 : (Log2Exact(N) - 1); }

template <typename Fn>
void ParallelFor(uint64_t count, uint64_t min_chunk, Fn&& fn)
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

void BatchInverse(std::span<Fp> vals)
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

MerkleTree BuildMerkleParallel(const std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>>& leaves)
{
    MerkleTree tree;
    tree.num_leaves = static_cast<uint32_t>(leaves.size());
    if (tree.num_leaves == 0 || (tree.num_leaves & (tree.num_leaves - 1)) != 0) { tree.num_leaves = 0; return tree; }
    tree.nodes.resize(2 * static_cast<size_t>(tree.num_leaves));
    ParallelFor(tree.num_leaves, 1u << 12, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) tree.nodes[tree.num_leaves + i] = leaves[i];
    });
    for (uint32_t level = tree.num_leaves / 2; level >= 1; level /= 2) {
        ParallelFor(level, 512, [&](uint64_t b, uint64_t e) {
            for (uint64_t i = b; i < e; ++i) {
                const size_t idx = level + static_cast<size_t>(i);
                tree.nodes[idx] = stark::PoseidonMerkleHash(tree.nodes[2 * idx], tree.nodes[2 * idx + 1]);
            }
        });
        if (level == 1) break;
    }
    return tree;
}

bool VerifyMerklePathLocal(const std::array<Fp, stark::POSEIDON_CAPACITY>& root, uint64_t leaf_index,
                           const std::array<Fp, stark::POSEIDON_CAPACITY>& leaf_hash, const MerklePath& path)
{
    auto cur = leaf_hash;
    uint64_t idx = leaf_index;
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

struct RipeReader {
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

// Emit all RIPEMD-160 transition constraints for ONE row using public schedule controls.
// Max algebraic degree = 4 (booleanity deg 2, CADD1 deg 4, selGrp * Xor3 deg 4).
template <typename Emit>
void EmitRowConstraints(const Fp* cur, const Fp* nxt, const Fp* ctrl, Emit&& emit)
{
    const Pow2Tab& pw = Pows();
    const Fp one = Fp::One();
    const Fp two32 = pw.v[32];
    const Fp selR = ctrl[CT_SEL_ROUND];
    const Fp selC = ctrl[CT_SEL_COMB];

    // 1. Message word constancy across round rows 0..79.
    for (uint32_t w = 0; w < 16; ++w) emit(selR * (nxt[MSG_BASE + w] - cur[MSG_BASE + w]));

    // 2. Both lines (left=0, right=1).
    for (int line = 0; line < 2; ++line) {
        const uint32_t base = (line == 0) ? LEFT_BASE : RIGHT_BASE;
        const Fp K = (line == 0) ? ctrl[CT_KL] : ctrl[CT_KR];
        const uint32_t xbase = (line == 0) ? CT_XL_BASE : CT_XR_BASE;
        const uint32_t rbase = (line == 0) ? CT_ROTL_BASE : CT_ROTR_BASE;

        // Unconditional booleanity of B, C, D, RS bit banks (0 satisfies on padding).
        for (uint32_t bb : {BITS_B, BITS_C, BITS_D, BITS_RS}) {
            for (uint32_t j = 0; j < 32; ++j) {
                const Fp x = cur[base + bb + j];
                emit(x * (x - one));
            }
        }
        // Unconditional carry range checks (0 satisfies on padding).
        {
            const Fp c1 = cur[base + CADD1];
            emit(c1 * (c1 - one) * (c1 - Fp(2)) * (c1 - Fp(3)));
            const Fp c2 = cur[base + CADD2];
            emit(c2 * (c2 - one));
        }
        // Recomposition helpers.
        auto recomp = [&](uint32_t bb) {
            Fp acc = Fp::Zero();
            for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.v[j] * cur[base + bb + j];
            return acc;
        };
        auto rotl = [&](uint32_t bb, unsigned s) {
            Fp acc = Fp::Zero();
            for (uint32_t j = 0; j < 32; ++j) acc = acc + pw.v[j] * cur[base + bb + ((j + 32 - s) % 32)];
            return acc;
        };
        // Word recomposition (gated by selRound).
        emit(selR * (cur[base + W_B] - recomp(BITS_B)));
        emit(selR * (cur[base + W_C] - recomp(BITS_C)));
        emit(selR * (cur[base + W_D] - recomp(BITS_D)));

        // f(B, C, D) weighted by group selectors (selGrp is 0 outside rows 0..79; deg <= 4).
        Fp Fw = Fp::Zero();
        for (uint32_t g = 0; g < 5; ++g) {
            const unsigned fgrp = (line == 0) ? g : (4u - g);
            Fp word_g = Fp::Zero();
            for (uint32_t j = 0; j < 32; ++j) {
                word_g = word_g + pw.v[j] * FBitPoly(fgrp, cur[base + BITS_B + j], cur[base + BITS_C + j], cur[base + BITS_D + j]);
            }
            Fw = Fw + ctrl[CT_GRP_BASE + g] * word_g;
        }
        // Selected message word X[r] (selXL/R is 0 outside rows 0..79; deg 2).
        Fp Xw = Fp::Zero();
        for (uint32_t m = 0; m < 16; ++m) Xw = Xw + ctrl[xbase + m] * cur[MSG_BASE + m];

        // add-1: selR*(A + K - RS - 2^32*c1) + Fw + Xw == 0 (total deg <= 4).
        const Fp RS = recomp(BITS_RS);
        emit(selR * (cur[base + W_A] + K - RS - two32 * cur[base + CADD1]) + Fw + Xw);

        // add-2: sum_s selRot[s]*rotl(RS, s) + selR*(E - nxt.B - 2^32*c2) == 0 (deg 2).
        Fp ROT = Fp::Zero();
        for (uint32_t si = 0; si < 10; ++si) ROT = ROT + ctrl[rbase + si] * rotl(BITS_RS, kRotShifts[si]);
        emit(ROT + selR * (cur[base + W_E] - nxt[base + W_B] - two32 * cur[base + CADD2]));

        // State permutation to next row (gated by selRound).
        emit(selR * (nxt[base + W_A] - cur[base + W_E]));
        emit(selR * (nxt[base + W_C] - cur[base + W_B]));
        emit(selR * (nxt[base + W_D] - rotl(BITS_C, 10)));
        emit(selR * (nxt[base + W_E] - cur[base + W_D]));
    }

    // 3. Combine at row 80 (gated by selCombine).
    struct Comb { uint32_t iv, l, r; };
    const Comb cmb[5] = {
        {1, LEFT_BASE + W_C, RIGHT_BASE + W_D},
        {2, LEFT_BASE + W_D, RIGHT_BASE + W_E},
        {3, LEFT_BASE + W_E, RIGHT_BASE + W_A},
        {4, LEFT_BASE + W_A, RIGHT_BASE + W_B},
        {0, LEFT_BASE + W_B, RIGHT_BASE + W_C}};
    for (uint32_t d = 0; d < 5; ++d) {
        const Fp cc = cur[CC_BASE + d];
        emit(cc * (cc - one) * (cc - Fp(2))); // unconditional (0 satisfies on padding)
        emit(selC * (Fp(IV[cmb[d].iv]) + cur[cmb[d].l] + cur[cmb[d].r] - cur[DIG_BASE + d] - two32 * cc));
    }
}

void RipeDeriveKey(const char* tag, size_t tag_len, std::span<const unsigned char> binding32,
                   std::span<const unsigned char> msg, unsigned char out64[64])
{
    CSHA512 h;
    h.Write(reinterpret_cast<const unsigned char*>(tag), tag_len);
    h.Write(binding32.data(), binding32.size());
    h.Write(msg.data(), msg.size()); // secret witness LAST
    h.Finalize(out64);
}

void RipeBlindColumn(std::vector<Fp>& coeffs, uint32_t N, const unsigned char blind_key[64], uint32_t col)
{
    const uint32_t B = RIPEMD160_BLIND_DEGREE;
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

void RipeGenerateFriRandomizer(const unsigned char rand_key[64], uint32_t deg_bound, std::vector<Fp>& coeffs)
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

struct RipeBoundary { uint32_t row; uint32_t col; Fp expected; Fp coeff; };

std::vector<RipeBoundary> BuildRipeBoundary(std::span<const unsigned char> digest20, const std::vector<Fp>& bc)
{
    std::vector<RipeBoundary> out;
    out.reserve(15);
    size_t k = 0;
    for (uint32_t w = 0; w < 5; ++w) {
        out.push_back({0, LEFT_BASE + w, Fp(IV[w]), bc[k++]});
        out.push_back({0, RIGHT_BASE + w, Fp(IV[w]), bc[k++]});
    }
    for (uint32_t d = 0; d < 5; ++d) {
        const uint32_t w = static_cast<uint32_t>(digest20[4 * d]) |
                           (static_cast<uint32_t>(digest20[4 * d + 1]) << 8) |
                           (static_cast<uint32_t>(digest20[4 * d + 2]) << 16) |
                           (static_cast<uint32_t>(digest20[4 * d + 3]) << 24);
        out.push_back({ROUND_ROWS, DIG_BASE + d, Fp(w), bc[k++]});
    }
    return out;
}

std::vector<unsigned char> ProveRipemd160Core(std::span<const unsigned char> msg,
                                              std::span<const unsigned char> binding32,
                                              std::array<unsigned char, 20>& digest_out,
                                              bool blind)
{
    if (binding32.size() != 32 || msg.size() > 55) return {};
    constexpr uint32_t N = RIPEMD160_TRACE_LENGTH;
    constexpr uint32_t W = RIPEMD160_NUM_COLUMNS;
    constexpr uint32_t NC = RIPEMD160_NUM_CTRL;
    const uint32_t FRI_LAYERS = CanonicalFriLayers(N);
    const uint64_t LDE = static_cast<uint64_t>(N) * RIPEMD160_BLOWUP_FACTOR;

    std::vector<std::vector<Fp>> trace, ctrl;
    if (!Ripemd160BuildPaddedTrace(msg, N, trace, digest_out)) return {};
    Ripemd160BuildControls(N, ctrl);

    // Native self-check over all N rows.
    {
        std::vector<Fp> cur(W), nxt(W), ctv(NC);
        for (uint32_t r = 0; r < N; ++r) {
            const uint32_t nr = (r + 1) % N;
            for (uint32_t c = 0; c < W; ++c) { cur[c] = trace[c][r]; nxt[c] = trace[c][nr]; }
            for (uint32_t c = 0; c < NC; ++c) ctv[c] = ctrl[c][r];
            bool ok = true;
            EmitRowConstraints(cur.data(), nxt.data(), ctv.data(), [&](Fp res) { if (!res.IsZero()) ok = false; });
            if (!ok) return {};
        }
    }

    unsigned char blind_key[64], rand_key[64];
    if (blind) {
        static constexpr char kBlindTag[] = "QSAVE/v1/ripemd160-air-blind/v1";
        static constexpr char kRandTag[] = "QSAVE/v1/ripemd160-air-frirand/v1";
        RipeDeriveKey(kBlindTag, sizeof(kBlindTag) - 1, binding32, msg, blind_key);
        RipeDeriveKey(kRandTag, sizeof(kRandTag) - 1, binding32, msg, rand_key);
    }

    const Fp omega_trace = Fp::RootOfUnity(N);
    const Fp coset_shift = Fp(Fp::GENERATOR);
    std::vector<std::vector<Fp>> trace_polys(W), lde(W);
    ParallelFor(W, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            trace_polys[col] = trace[col];
            stark::INTT(trace_polys[col], omega_trace);
            if (blind) RipeBlindColumn(trace_polys[col], N, blind_key, static_cast<uint32_t>(col));
            lde[col] = stark::EvaluateOnCoset(trace_polys[col], static_cast<uint32_t>(LDE), coset_shift);
        }
    });
    if (blind) memory_cleanse(blind_key, 64);

    std::vector<std::vector<Fp>> ctrl_lde(NC);
    ParallelFor(NC, 2, [&](uint64_t cb, uint64_t ce) {
        for (uint64_t col = cb; col < ce; ++col) {
            std::vector<Fp> poly = ctrl[col];
            stark::INTT(poly, omega_trace);
            ctrl_lde[col] = stark::EvaluateOnCoset(poly, static_cast<uint32_t>(LDE), coset_shift);
        }
    });

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> trace_leaves(LDE);
    ParallelFor(LDE, 1u << 12, [&](uint64_t b, uint64_t e) {
        std::vector<Fp> leaf(W);
        for (uint64_t i = b; i < e; ++i) {
            for (uint32_t c = 0; c < W; ++c) leaf[c] = lde[c][i];
            trace_leaves[i] = PoseidonHash(leaf.data(), W);
        }
    });
    MerkleTree trace_tree = BuildMerkleParallel(trace_leaves);
    trace_leaves.clear(); trace_leaves.shrink_to_fit();

    FiatShamirChannel channel;
    channel.Absorb(reinterpret_cast<const unsigned char*>(RIPEMD_TRANSCRIPT_TAG), sizeof(RIPEMD_TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    channel.Absorb(digest_out.data(), 20);
    channel.AbsorbDigest(trace_tree.Root());

    const uint32_t NT = Ripemd160NumTransitionConstraints();
    std::vector<Fp> tc(NT), bc(15);
    for (auto& v : tc) v = channel.SqueezeField();
    for (auto& v : bc) v = channel.SqueezeField();
    const std::vector<RipeBoundary> boundary = BuildRipeBoundary(digest_out, bc);

    const Fp omega_lde = Fp::RootOfUnity(LDE);
    std::vector<Fp> zh_inv(RIPEMD160_BLOWUP_FACTOR);
    {
        const Fp shift_n = coset_shift.Pow(N), w_n = omega_lde.Pow(N);
        Fp acc = shift_n;
        for (uint32_t k = 0; k < RIPEMD160_BLOWUP_FACTOR; ++k) { zh_inv[k] = acc - Fp::One(); acc = acc * w_n; }
        BatchInverse(zh_inv);
    }

    std::vector<Fp> constraint_lde(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 12;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 1, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> xs(CHUNK), denom(CHUNK), cur(W), nxt(W), ctv(NC);
            for (uint64_t ci = cb; ci < ce; ++ci) {
                const uint64_t begin = ci * CHUNK, end = std::min(LDE, begin + CHUNK), n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                for (uint64_t j = 0; j < n; ++j) { xs[j] = x; x = x * omega_lde; }
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j, next_i = (i + RIPEMD160_BLOWUP_FACTOR) % LDE;
                    for (uint32_t c = 0; c < W; ++c) { cur[c] = lde[c][i]; nxt[c] = lde[c][next_i]; }
                    for (uint32_t c = 0; c < NC; ++c) ctv[c] = ctrl_lde[c][i];
                    const Fp acc = Ripemd160EvalTransitionComposition(cur.data(), nxt.data(), ctv.data(), tc.data());
                    constraint_lde[i] = acc * zh_inv[i % RIPEMD160_BLOWUP_FACTOR];
                }
                for (const RipeBoundary& bp : boundary) {
                    const Fp pt = omega_trace.Pow(bp.row);
                    for (uint64_t j = 0; j < n; ++j) denom[j] = xs[j] - pt;
                    BatchInverse(std::span<Fp>(denom.data(), n));
                    for (uint64_t j = 0; j < n; ++j) {
                        const uint64_t i = begin + j;
                        constraint_lde[i] = constraint_lde[i] + bp.coeff * (lde[bp.col][i] - bp.expected) * denom[j];
                    }
                }
            }
        });
    }

    std::vector<Fp> rand_lde;
    if (blind) {
        std::vector<Fp> rand_coeffs;
        RipeGenerateFriRandomizer(rand_key, stark::MAX_CONSTRAINT_DEGREE * N, rand_coeffs);
        memory_cleanse(rand_key, 64);
        rand_lde = stark::EvaluateOnCoset(rand_coeffs, static_cast<uint32_t>(LDE), coset_shift);
        memory_cleanse(rand_coeffs.data(), rand_coeffs.size() * sizeof(Fp));
    } else {
        rand_lde.assign(LDE, Fp::Zero());
    }

    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> constraint_leaves(LDE);
    ParallelFor(LDE, 1u << 12, [&](uint64_t b, uint64_t e) {
        for (uint64_t i = b; i < e; ++i) {
            Fp pair[2] = {constraint_lde[i], rand_lde[i]};
            constraint_leaves[i] = PoseidonHash(pair, 2);
        }
    });
    MerkleTree constraint_tree = BuildMerkleParallel(constraint_leaves);
    constraint_leaves.clear(); constraint_leaves.shrink_to_fit();

    channel.AbsorbDigest(constraint_tree.Root());
    const Fp z = channel.SqueezeField();
    const Fp z_g = z * omega_trace;

    std::vector<std::vector<Fp>> ood_trace(2, std::vector<Fp>(W));
    ParallelFor(W, 2, [&](uint64_t cb, uint64_t ce) {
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

    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W; ++c) channel.AbsorbFp(ood_trace[f][c]);
    channel.AbsorbFp(ood_constraint);

    std::vector<Fp> alphas(W), betas(W);
    for (auto& v : alphas) v = channel.SqueezeField();
    for (auto& v : betas) v = channel.SqueezeField();
    const Fp gamma = channel.SqueezeField();
    const Fp delta = channel.SqueezeField();
    if (delta.IsZero()) return {};

    std::vector<Fp> deep_evals(LDE, Fp::Zero());
    {
        constexpr uint64_t CHUNK = 1u << 13;
        const uint64_t num_chunks = (LDE + CHUNK - 1) / CHUNK;
        ParallelFor(num_chunks, 1, [&](uint64_t cb, uint64_t ce) {
            std::vector<Fp> dz(CHUNK), dzg(CHUNK);
            for (uint64_t ci = cb; ci < ce; ++ci) {
                const uint64_t begin = ci * CHUNK, end = std::min(LDE, begin + CHUNK), n = end - begin;
                Fp x = coset_shift * omega_lde.Pow(begin);
                bool ok = true;
                for (uint64_t j = 0; j < n; ++j) { dz[j] = x - z; dzg[j] = x - z_g; if (dz[j].IsZero() || dzg[j].IsZero()) ok = false; x = x * omega_lde; }
                if (!ok) continue;
                BatchInverse(std::span<Fp>(dz.data(), n));
                BatchInverse(std::span<Fp>(dzg.data(), n));
                for (uint64_t j = 0; j < n; ++j) {
                    const uint64_t i = begin + j;
                    Fp val = Fp::Zero();
                    for (uint32_t c = 0; c < W; ++c) {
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
        ParallelFor(half, 1u << 12, [&](uint64_t b, uint64_t e) {
            for (uint64_t j = b; j < e; ++j) { Fp pr[2] = {cur_evals[j], cur_evals[j + half]}; pair_leaves[j] = PoseidonHash(pr, 2); }
        });
        fri_trees.push_back(BuildMerkleParallel(pair_leaves));
        fri_roots.push_back(fri_trees.back().Root());
        channel.AbsorbDigest(fri_roots.back());
        const Fp alpha = channel.SqueezeField();
        fri_alphas.push_back(alpha);
        std::vector<Fp> next_evals(half);
        const Fp s_inv = fri_shift.Inv(), g_inv = fri_g.Inv();
        ParallelFor(half, 1u << 12, [&](uint64_t b, uint64_t e) {
            Fp xi = s_inv * g_inv.Pow(b);
            for (uint64_t j = b; j < e; ++j) {
                const Fp fx = cur_evals[j], fnx = cur_evals[j + half];
                next_evals[j] = (fx + fnx) * R_TWO_INV + alpha * ((fx - fnx) * R_TWO_INV * xi);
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
    if (!stark::FinalFriPolynomialLength(static_cast<uint32_t>(cur_size), RIPEMD160_BLOWUP_FACTOR, final_poly_len)) return {};
    std::vector<Fp> fri_final = cur_evals;
    stark::INTT(fri_final, Fp::RootOfUnity(cur_size));
    for (uint32_t i = 0; i < final_poly_len; ++i) channel.AbsorbFp(fri_final[i]);

    uint64_t grinding_nonce = 0;
    while (channel.GrindingZeroBits(grinding_nonce) < RIPEMD160_GRINDING_BITS) ++grinding_nonce;
    channel.AbsorbGrindingNonce(grinding_nonce);

    std::vector<uint64_t> query_indices;
    query_indices.reserve(RIPEMD160_NUM_QUERIES);
    while (query_indices.size() < RIPEMD160_NUM_QUERIES) {
        const uint64_t idx = channel.SqueezeIndex(LDE);
        bool dup = false;
        for (uint64_t prev : query_indices) if (prev == idx) { dup = true; break; }
        if (!dup) query_indices.push_back(idx);
    }

    std::vector<unsigned char> proof;
    for (uint8_t b : RIPEMD160_PROOF_MAGIC) proof.push_back(b);
    WriteU8(proof, RIPEMD160_PROOF_VERSION);
    WriteU32LE(proof, N);
    WriteU32LE(proof, W);
    WriteU32LE(proof, RIPEMD160_BLOWUP_FACTOR);
    WriteU32LE(proof, RIPEMD160_NUM_QUERIES);
    WriteU32LE(proof, FRI_LAYERS);
    WriteU64LE(proof, grinding_nonce);
    proof.insert(proof.end(), digest_out.begin(), digest_out.end());
    WriteDigest(proof, trace_tree.Root());
    WriteDigest(proof, constraint_tree.Root());
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W; ++c) WriteFp(proof, ood_trace[f][c]);
    WriteFp(proof, ood_constraint);
    for (uint32_t i = 0; i < FRI_LAYERS; ++i) WriteDigest(proof, fri_roots[i]);
    for (uint32_t i = 0; i < final_poly_len; ++i) WriteFp(proof, fri_final[i]);
    for (uint32_t q = 0; q < RIPEMD160_NUM_QUERIES; ++q) {
        const uint64_t idx = query_indices[q];
        for (uint32_t c = 0; c < W; ++c) WriteFp(proof, lde[c][idx]);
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
    return proof;
}

struct RipeStarkProof {
    uint32_t N{0}, W{0}, blowup{0}, num_queries{0}, fri_layers{0};
    uint64_t grinding_nonce{0};
    std::array<unsigned char, 20> digest{};
    std::array<Fp, stark::POSEIDON_CAPACITY> trace_root{}, constraint_root{};
    std::vector<std::vector<Fp>> ood_trace;
    Fp ood_constraint{};
    std::vector<std::array<Fp, stark::POSEIDON_CAPACITY>> fri_roots;
    std::vector<Fp> fri_final;
    std::vector<QueryProof> queries;
    std::vector<Fp> rand_vals;
};

bool DeserializeRipeProof(std::span<const unsigned char> data, RipeStarkProof& pr)
{
    if (data.size() > RIPEMD_MAX_PROOF_BYTES || data.size() < 64) return false;
    RipeReader r{data, 0};
    unsigned char magic[4];
    if (!r.ReadBytes(magic, 4) || std::memcmp(magic, RIPEMD160_PROOF_MAGIC, 4) != 0) return false;
    uint8_t ver = 0;
    if (!r.ReadU8(ver) || ver != RIPEMD160_PROOF_VERSION) return false;
    if (!r.ReadU32LE(pr.N) || !r.ReadU32LE(pr.W) || !r.ReadU32LE(pr.blowup) ||
        !r.ReadU32LE(pr.num_queries) || !r.ReadU32LE(pr.fri_layers) || !r.ReadU64LE(pr.grinding_nonce)) return false;
    if (pr.N != RIPEMD160_TRACE_LENGTH || pr.W != RIPEMD160_NUM_COLUMNS ||
        pr.blowup != RIPEMD160_BLOWUP_FACTOR || pr.num_queries != RIPEMD160_NUM_QUERIES ||
        pr.fri_layers != CanonicalFriLayers(RIPEMD160_TRACE_LENGTH)) return false;
    if (!r.ReadBytes(pr.digest.data(), 20)) return false;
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

uint32_t Ripemd160NumTransitionConstraints()
{
    uint32_t count = 0;
    std::vector<Fp> z(NUM_COLUMNS, Fp::Zero()), zc(RIPEMD160_NUM_CTRL, Fp::Zero());
    EmitRowConstraints(z.data(), z.data(), zc.data(), [&](Fp) { ++count; });
    return count;
}

bool Ripemd160BuildPaddedTrace(std::span<const unsigned char> msg, uint32_t target_rows,
                               std::vector<std::vector<Fp>>& trace_cols,
                               std::array<unsigned char, 20>& digest_out)
{
    if (target_rows < NROWS || !IsPow2(target_rows)) return false;
    Trace t;
    if (!BuildTrace(msg, t)) return false;
    if (!CheckTrace(t)) return false;
    digest_out = ReadDigest(t);
    trace_cols.assign(NUM_COLUMNS, std::vector<Fp>(target_rows, Fp::Zero()));
    for (uint32_t r = 0; r < NROWS; ++r)
        for (uint32_t c = 0; c < NUM_COLUMNS; ++c)
            trace_cols[c][r] = t[r][c];
    return true;
}

void Ripemd160BuildControls(uint32_t target_rows, std::vector<std::vector<Fp>>& ctrl_cols)
{
    ctrl_cols.assign(RIPEMD160_NUM_CTRL, std::vector<Fp>(target_rows, Fp::Zero()));
    for (uint32_t r = 0; r < ROUND_ROWS; ++r) {
        const uint32_t g = r / 16;
        ctrl_cols[CT_SEL_ROUND][r] = Fp::One();
        ctrl_cols[CT_KL][r] = Fp(KL[g]);
        ctrl_cols[CT_KR][r] = Fp(KR[g]);
        ctrl_cols[CT_GRP_BASE + g][r] = Fp::One();
        ctrl_cols[CT_XL_BASE + RL[r]][r] = Fp::One();
        ctrl_cols[CT_XR_BASE + RR[r]][r] = Fp::One();
        for (uint32_t si = 0; si < 10; ++si) {
            if (SL[r] == kRotShifts[si]) ctrl_cols[CT_ROTL_BASE + si][r] = Fp::One();
            if (SR[r] == kRotShifts[si]) ctrl_cols[CT_ROTR_BASE + si][r] = Fp::One();
        }
    }
    ctrl_cols[CT_SEL_COMB][ROUND_ROWS] = Fp::One();
}

Fp Ripemd160EvalTransitionComposition(const Fp* cur, const Fp* nxt, const Fp* ctrl, const Fp* tc)
{
    Fp acc = Fp::Zero();
    uint32_t idx = 0;
    EmitRowConstraints(cur, nxt, ctrl, [&](Fp res) { acc = acc + tc[idx++] * res; });
    return acc;
}

std::vector<unsigned char> ProveRipemd160Stark(std::span<const unsigned char> msg,
                                               std::span<const unsigned char> binding32,
                                               std::array<unsigned char, 20>& digest_out)
{
    return ProveRipemd160Core(msg, binding32, digest_out, /*blind=*/true);
}

std::vector<unsigned char> ProveRipemd160StarkUnblinded_TESTONLY(std::span<const unsigned char> msg,
                                                                 std::span<const unsigned char> binding32,
                                                                 std::array<unsigned char, 20>& digest_out)
{
    return ProveRipemd160Core(msg, binding32, digest_out, /*blind=*/false);
}

bool VerifyRipemd160Stark(std::span<const unsigned char> proof_bytes,
                          std::span<const unsigned char> expected_digest20,
                          std::span<const unsigned char> binding32)
{
    if (expected_digest20.size() != 20 || binding32.size() != 32) return false;
    RipeStarkProof pr;
    if (!DeserializeRipeProof(proof_bytes, pr)) return false;
    if (std::memcmp(pr.digest.data(), expected_digest20.data(), 20) != 0) return false;

    const uint32_t N = pr.N, W = pr.W;
    std::vector<std::vector<Fp>> ctrl;
    Ripemd160BuildControls(N, ctrl);

    FiatShamirChannel channel;
    channel.Absorb(reinterpret_cast<const unsigned char*>(RIPEMD_TRANSCRIPT_TAG), sizeof(RIPEMD_TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    channel.Absorb(pr.digest.data(), 20);
    channel.AbsorbDigest(pr.trace_root);

    const uint32_t NT = Ripemd160NumTransitionConstraints();
    std::vector<Fp> tc(NT), bc(15);
    for (auto& v : tc) v = channel.SqueezeField();
    for (auto& v : bc) v = channel.SqueezeField();
    const std::vector<RipeBoundary> boundary = BuildRipeBoundary(pr.digest, bc);

    channel.AbsorbDigest(pr.constraint_root);
    const Fp z = channel.SqueezeField();
    const Fp g = Fp::RootOfUnity(N);
    const Fp z_g = z * g;
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W; ++c) channel.AbsorbFp(pr.ood_trace[f][c]);
    channel.AbsorbFp(pr.ood_constraint);

    std::vector<Fp> ctrl_at_z(RIPEMD160_NUM_CTRL);
    for (uint32_t c = 0; c < RIPEMD160_NUM_CTRL; ++c) {
        std::vector<Fp> poly = ctrl[c];
        stark::INTT(poly, g);
        ctrl_at_z[c] = stark::EvaluatePolynomial(poly, z);
    }
    {
        const Fp acc = Ripemd160EvalTransitionComposition(pr.ood_trace[0].data(), pr.ood_trace[1].data(),
                                                          ctrl_at_z.data(), tc.data());
        const Fp zh = z.Pow(N) - Fp::One();
        if (zh.IsZero()) return false;
        Fp expected = acc * zh.Inv();
        for (const RipeBoundary& bp : boundary) {
            const Fp denom = z - g.Pow(bp.row);
            if (denom.IsZero()) return false;
            expected = expected + bp.coeff * (pr.ood_trace[0][bp.col] - bp.expected) * denom.Inv();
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
    if (channel.GrindingZeroBits(pr.grinding_nonce) < RIPEMD160_GRINDING_BITS) return false;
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
        if (!VerifyMerklePathLocal(pr.trace_root, idx, tleaf, qp.trace_path)) return false;
        Fp pair[2] = {qp.constraint_value, pr.rand_vals[q]};
        const auto cleaf = PoseidonHash(pair, 2);
        if (!VerifyMerklePathLocal(pr.constraint_root, idx, cleaf, qp.constraint_path)) return false;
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
            if (!VerifyMerklePathLocal(pr.fri_roots[l], small_idx, PoseidonHash(pr2, 2), fl.path)) return false;
            const Fp x_l = cs * cg.Pow(small_idx);
            cur_val = (left + right) * R_TWO_INV + fri_alphas[l] * ((left - right) * R_TWO_INV * x_l.Inv());
            fi = small_idx; fd = half; cs = cs * cs; cg = cg * cg;
        }
        const Fp xf = cg.Pow(fi);
        Fp expected_final = Fp::Zero();
        for (size_t i = pr.fri_final.size(); i-- > 0;) expected_final = expected_final * xf + pr.fri_final[i];
        if (cur_val != expected_final) return false;
    }
    return true;
}

bool Ripemd160OodQueryPoints_TESTONLY(std::span<const unsigned char> proof_bytes,
                                      std::span<const unsigned char> binding32,
                                      Ripemd160OodQueryPoints& out)
{
    if (binding32.size() != 32) return false;
    RipeStarkProof pr;
    if (!DeserializeRipeProof(proof_bytes, pr)) return false;
    const uint32_t N = pr.N, W = pr.W;
    FiatShamirChannel channel;
    channel.Absorb(reinterpret_cast<const unsigned char*>(RIPEMD_TRANSCRIPT_TAG), sizeof(RIPEMD_TRANSCRIPT_TAG) - 1);
    channel.Absorb(binding32.data(), binding32.size());
    channel.Absorb(pr.digest.data(), 20);
    channel.AbsorbDigest(pr.trace_root);
    const uint32_t NT = Ripemd160NumTransitionConstraints();
    for (uint32_t i = 0; i < NT + 15; ++i) (void)channel.SqueezeField();
    channel.AbsorbDigest(pr.constraint_root);
    const Fp z = channel.SqueezeField(), g = Fp::RootOfUnity(N), z_g = z * g;
    for (int f = 0; f < 2; ++f) for (uint32_t c = 0; c < W; ++c) channel.AbsorbFp(pr.ood_trace[f][c]);
    channel.AbsorbFp(pr.ood_constraint);
    for (uint32_t i = 0; i < 2 * W + 1; ++i) (void)channel.SqueezeField();
    const Fp delta = channel.SqueezeField();
    for (uint32_t i = 0; i < pr.fri_layers; ++i) { channel.AbsorbDigest(pr.fri_roots[i]); (void)channel.SqueezeField(); }
    for (const Fp& c : pr.fri_final) channel.AbsorbFp(c);
    if (channel.GrindingZeroBits(pr.grinding_nonce) < RIPEMD160_GRINDING_BITS) return false;
    channel.AbsorbGrindingNonce(pr.grinding_nonce);

    const uint64_t lde = static_cast<uint64_t>(N) * pr.blowup;
    const Fp g_lde = Fp::RootOfUnity(lde), coset_shift = Fp::FromRaw(stark::COSET_SHIFT);
    out = Ripemd160OodQueryPoints{};
    out.z = z; out.z_g = z_g; out.omega_trace = g; out.delta = delta;
    out.rand_vals = pr.rand_vals; out.fri_final_coeffs = pr.fri_final;
    std::vector<uint64_t> qidx;
    while (qidx.size() < pr.num_queries) {
        const uint64_t idx = channel.SqueezeIndex(lde);
        bool dup = false;
        for (uint64_t prev : qidx) if (prev == idx) { dup = true; break; }
        if (!dup) { qidx.push_back(idx); out.query_x.push_back(coset_shift * g_lde.Pow(idx)); }
    }
    return true;
}

} // namespace QSAVE::seedproof::ripemd160air
