// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE QD4 seed<->authority binding — the SHARED in-circuit C_seed GADGET
// arithmetization (Poseidon SPONGE sub-trace). Extracted VERBATIM from ckd_air's
// clause-2 half so BOTH clause-2 (ckd_air) and clause-1 (hkdf_air) call ONE
// byte-identical implementation of the CLAUSE-INDEPENDENT gadget (a hand-copied second gadget is the
// drift anti-pattern; a shared module is byte-identical by construction).
//
// These four functions operate ONLY on the C_seed input vector and the decoupled
// Poseidon sponge sub-trace; they NEVER touch a per-clause AIR trace/column. The
// PER-CLAUSE live-wire bindings (input_bound / length_tie, which read a specific
// AIR's own seed register at that AIR's own seed row) stay in each caller. This
// reproduces the standalone native reference ComputeCseed(wallet_seed) (cseed.h)
// EXACTLY; see cseed.h for the construction and soundness argument.

#include <test/util/qsave_cseed_air.h>

#include <test/util/qsave_cseed.h>
#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/poseidon.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::cseedair {

using stark::Fp;

namespace {

// Poseidon-sponge AIR parameters (IDENTICAL to the C_k gadget / commit_air:
// rate 8 / capacity 4, 30 rounds = 4 full / 22 partial / 4 full, x^7, RC every lane).
constexpr uint32_t CS_WIDTH     = stark::POSEIDON_WIDTH;         // 12
constexpr uint32_t CS_RATE      = stark::POSEIDON_RATE;          // 8
constexpr uint32_t CS_TROUNDS   = stark::POSEIDON_TOTAL_ROUNDS;  // 30
constexpr uint32_t CS_HALFF     = stark::POSEIDON_HALF_FULL;     // 4
constexpr uint32_t CS_BLK_ROWS  = 32;                            // 30 rounds + output + inert (pow2)
constexpr uint32_t CS_NUM_COLS  = 2 * stark::POSEIDON_WIDTH;     // 24 (STATE 12 + SBOX 12)
constexpr uint32_t CS_COL_STATE = 0;
constexpr uint32_t CS_COL_SBOX  = stark::POSEIDON_WIDTH;         // 12
constexpr uint32_t CS_OUT_LR    = CS_TROUNDS;                    // 30 (per-block output local row)

bool CseedIsFull(uint32_t lr) { return lr < CS_HALFF || lr >= CS_TROUNDS - CS_HALFF; }

const std::array<Fp, stark::POSEIDON_TOTAL_ROUNDS * stark::POSEIDON_WIDTH>& CseedRC()
{
    static const auto rc = stark::LoadRoundConstants();
    return rc;
}
const std::array<Fp, stark::POSEIDON_WIDTH * stark::POSEIDON_WIDTH>& CseedMDS()
{
    static const auto mds = stark::LoadMDSMatrix();
    return mds;
}

} // namespace

//! Assemble the C_seed input vector [ DOMAIN_TAG_CSEED, Fp(seed_len), <BE-32 seed
//! lanes> ] — byte-for-byte IDENTICAL to ComputeCseed's packing (cseed.cpp): each
//! lane packs 4 seed bytes big-endian, the final PARTIAL lane zero-padding the
//! missing LOW bytes (indices >= seed_len contribute 0, NOT b1's 0x80 sha-pad byte).
std::vector<Fp> CseedAssembleInput(std::span<const unsigned char> seed)
{
    const size_t len = seed.size();
    const size_t nlanes = (len + 3) / 4;
    std::vector<Fp> input;
    input.reserve(2 + nlanes);
    input.push_back(QSAVE::seedproof::DomainTagCseed());
    input.push_back(Fp(static_cast<uint64_t>(len)));
    for (size_t i = 0; i < nlanes; ++i) {
        uint32_t v = 0;
        for (int b = 0; b < 4; ++b) {
            const size_t idx = 4 * i + static_cast<size_t>(b);
            const unsigned char byte = (idx < len) ? seed[idx] : 0; // final lane zero-pads (NOT 0x80)
            v |= static_cast<uint32_t>(byte) << (24 - 8 * b);
        }
        input.push_back(Fp(static_cast<uint64_t>(v)));
    }
    return input;
}

//! Build the C_seed sub-trace as a rate-8 Poseidon SPONGE, one 32-row block per rate
//! chunk (the FIRST-BLOCK architecture; NBLK == 1 for the 16B TV1, extensible to N).
//! Row (b*32+0) is block b's absorbed input state; rows +0..+29 are the 30 rounds
//! (STATE + (state+RC)^7 SBOX lanes, FED transition); row +30 is the block output;
//! row +31 is inert. Between blocks the sponge carries the state and absorbs the next
//! rate chunk (state[i] += input; length-domain-sep into capacity lane 11 at init).
//! Serializes C_seed (LE of the final output lanes 0..3) and cross-locks the whole
//! result against stark::PoseidonHash — fail-closed on any divergence.
bool CseedBuildSubTrace(const std::vector<Fp>& input,
                        std::vector<std::vector<Fp>>& sub, uint32_t& nblk_out,
                        unsigned char cseed_out[32])
{
    const auto& rc = CseedRC();
    const auto& mds = CseedMDS();
    const size_t nin = input.size();
    if (nin == 0) return false;
    const uint32_t nblk = static_cast<uint32_t>((nin + CS_RATE - 1) / CS_RATE);
    nblk_out = nblk;
    sub.assign(CS_NUM_COLS, std::vector<Fp>(static_cast<size_t>(nblk) * CS_BLK_ROWS, Fp::Zero()));

    // Sponge state; length-domain-separation (field addition) into the last capacity
    // lane, EXACTLY as stark::PoseidonHash does before the first absorption.
    std::array<Fp, CS_WIDTH> st{};
    st[CS_WIDTH - 1] = st[CS_WIDTH - 1] + Fp(static_cast<uint64_t>(nin));

    for (uint32_t b = 0; b < nblk; ++b) {
        // Absorb this block's rate chunk into the (carried) state.
        const size_t base = static_cast<size_t>(b) * CS_RATE;
        const size_t chunk = std::min<size_t>(CS_RATE, nin - base);
        for (size_t i = 0; i < chunk; ++i) st[i] = st[i] + input[base + i];

        // Run the 32-row Poseidon block on the absorbed state (mirror the existing
        // permutation cell-for-cell, as KgCkBuildSubTrace does).
        for (uint32_t lr = 0; lr < CS_BLK_ROWS; ++lr) {
            const uint32_t row = b * CS_BLK_ROWS + lr;
            if (lr > CS_TROUNDS) { // inert tail (lr == 31): STATE + SBOX pinned to 0
                for (uint32_t i = 0; i < CS_WIDTH; ++i) { sub[CS_COL_STATE + i][row] = Fp::Zero(); sub[CS_COL_SBOX + i][row] = Fp::Zero(); }
                continue;
            }
            const bool is_round = lr < CS_TROUNDS;
            const bool is_full = is_round && CseedIsFull(lr);
            std::array<Fp, CS_WIDTH> arc{}, sb{};
            for (uint32_t i = 0; i < CS_WIDTH; ++i) {
                sub[CS_COL_STATE + i][row] = st[i];
                const Fp rc_i = is_round ? rc[lr * CS_WIDTH + i] : Fp::Zero();
                arc[i] = st[i] + rc_i;
                sb[i] = arc[i].PowSeven();
                sub[CS_COL_SBOX + i][row] = sb[i];
            }
            if (is_round) {
                std::array<Fp, CS_WIDTH> ns{};
                for (uint32_t i = 0; i < CS_WIDTH; ++i) {
                    Fp acc = Fp::Zero();
                    for (uint32_t j = 0; j < CS_WIDTH; ++j) {
                        const Fp fed = (j == 0) ? sb[0] : (is_full ? sb[j] : arc[j]);
                        acc = acc + mds[i * CS_WIDTH + j] * fed;
                    }
                    ns[i] = acc;
                }
                st = ns;
            }
        }
        // st now holds block b's output state (row b*32+30) — carried into block b+1's
        // absorption (its rate lanes get the next chunk added; capacity carries).
    }

    // Output = the 4 squeezed words of the final state, serialized LE (== ComputeCseed).
    for (int i = 0; i < 4; ++i) st[i].Serialize(cseed_out + 8 * i);

    // Ground-truth cross-lock against the shared existing sponge (the exact call
    // ComputeCseed makes) — any divergence in the sub-trace fails closed here.
    const std::array<Fp, 4> ref = stark::PoseidonHash(input.data(), input.size());
    for (int i = 0; i < 4; ++i) if (ref[i] != st[i]) return false;
    return true;
}

//! In-circuit C_seed round + sponge constraints: (a) every block's 30 round
//! transitions + local SBOX[i] == (STATE[i]+RC_lr[i])^7 (mirror KgCkRoundsHold, per
//! block, NO cross-block wrap); (b) the inter-block sponge ABSORPTION — block b's
//! row-0 STATE == (b==0 ? length-sep : block b-1 output) with the rate lanes of this
//! block's input chunk added; (c) the inert tail zero. All == hold.
bool CseedRoundsHold(const std::vector<std::vector<Fp>>& sub, uint32_t nblk,
                     const std::vector<Fp>& input)
{
    const auto& rc = CseedRC();
    const auto& mds = CseedMDS();
    const size_t nin = input.size();
    for (uint32_t b = 0; b < nblk; ++b) {
        const uint32_t rbase = b * CS_BLK_ROWS;
        for (uint32_t lr = 0; lr < CS_BLK_ROWS; ++lr) {
            const uint32_t r = rbase + lr;
            const bool is_round = lr < CS_TROUNDS;
            const bool is_full = is_round && CseedIsFull(lr);
            for (uint32_t i = 0; i < CS_WIDTH; ++i) {
                const Fp rc_i = is_round ? rc[lr * CS_WIDTH + i] : Fp::Zero();
                if (sub[CS_COL_SBOX + i][r] != (sub[CS_COL_STATE + i][r] + rc_i).PowSeven()) return false;
            }
            if (is_round) { // transition into local row lr+1 (<= 30, WITHIN the block)
                const uint32_t rn = rbase + lr + 1;
                for (uint32_t i = 0; i < CS_WIDTH; ++i) {
                    Fp acc = Fp::Zero();
                    for (uint32_t j = 0; j < CS_WIDTH; ++j) {
                        Fp fed;
                        if (j == 0) fed = sub[CS_COL_SBOX + 0][r];
                        else { const Fp arc = sub[CS_COL_STATE + j][r] + rc[lr * CS_WIDTH + j]; fed = is_full ? sub[CS_COL_SBOX + j][r] : arc; }
                        acc = acc + mds[i * CS_WIDTH + j] * fed;
                    }
                    if (sub[CS_COL_STATE + i][rn] != acc) return false;
                }
            }
            if (lr == CS_BLK_ROWS - 1) // inert tail: STATE all zero
                for (uint32_t i = 0; i < CS_WIDTH; ++i) if (!sub[CS_COL_STATE + i][r].IsZero()) return false;
        }
        // (b) absorption into block b's row-0 state.
        const size_t base = static_cast<size_t>(b) * CS_RATE;
        const size_t chunk = std::min<size_t>(CS_RATE, nin - base);
        for (uint32_t i = 0; i < CS_WIDTH; ++i) {
            Fp prev; // carried state entering the absorption
            if (b == 0) prev = (i == CS_WIDTH - 1) ? Fp(static_cast<uint64_t>(nin)) : Fp::Zero();
            else prev = sub[CS_COL_STATE + i][(b - 1) * CS_BLK_ROWS + CS_OUT_LR];
            Fp expect = prev;
            if (i < chunk) expect = expect + input[base + i]; // absorb the rate lane
            if (sub[CS_COL_STATE + i][b * CS_BLK_ROWS] != expect) return false;
        }
    }
    return true;
}

//! C_seed output-boundary: the LAST block's output-row STATE[0..3] == fp4(journal
//! C_seed) (Poseidon OUTPUT, not a free field) + its inert-tail zeroing.
bool CseedOutputBound(const std::vector<std::vector<Fp>>& sub, uint32_t nblk, const unsigned char cseed[32])
{
    if (nblk == 0) return false;
    const uint32_t out_row = (nblk - 1) * CS_BLK_ROWS + CS_OUT_LR;
    for (int i = 0; i < 4; ++i) {
        Fp jf;
        if (!Fp::Deserialize(cseed + 8 * i, jf)) return false;
        if (sub[CS_COL_STATE + i][out_row] != jf) return false;
    }
    const uint32_t inert = (nblk - 1) * CS_BLK_ROWS + CS_BLK_ROWS - 1;
    for (uint32_t i = 0; i < CS_WIDTH; ++i) if (!sub[CS_COL_STATE + i][inert].IsZero()) return false;
    return true;
}

} // namespace QSAVE::seedproof::cseedair
