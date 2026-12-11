// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// TEST-ONLY dishonest prover for the QSAVE unified seed proof.
//
// Everything declared here is DEFINED only when the macro
// QSAVE_SEEDPROOF_DISHONEST_PROVER is set, and that macro is set in exactly one
// place: src/test/qsave_seedproof_dishonest_prover.cpp, which re-compiles the
// engine and statement sources into the test binary. The node libraries are
// compiled without the macro, so they contain no code path that skips the
// prover's native check or its composition degree check, and no symbol declared
// in this header.
//
// The verifier under test is always the production one from the node library
// (unified::VerifyUnifiedSeedStark / ustark::VerifyUnified).

#ifndef BITCOIN_TEST_QSAVE_SEEDPROOF_DISHONEST_PROVER_H
#define BITCOIN_TEST_QSAVE_SEEDPROOF_DISHONEST_PROVER_H

#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <consensus/qsave/seedproof/unified_stark_engine.h>
#include <consensus/qsave/stark/field.h>

#include <array>
#include <atomic>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace QSAVE::seedproof::ustark {

//! Malformed FRI in the test-only prover; see g_fri_tamper_TESTONLY in the engine. 0 = honest.
void SetFriTamper_TESTONLY(int mode);

//! ProveUnified without the composition degree check (and nothing else changed).
ProveResult ProveUnifiedDishonest_TESTONLY(const EngineParams& P,
                                           const AirCallbacks& air,
                                           std::vector<std::vector<stark::Fp>> main_trace,
                                           std::span<const uint8_t> rand_seed32);

//! The honest prover (both checks on), which also copies out the random tail rows it
//! gave main column 0. With `capture_only` it stops after filling the tail rows.
ProveResult ProveUnifiedCapture_TESTONLY(const EngineParams& P, const AirCallbacks& air,
                                        std::vector<std::vector<stark::Fp>> main_trace,
                                        std::span<const uint8_t> rand_seed32,
                                        std::vector<stark::Fp>* tail0, bool capture_only);

//! Run the verifier's checks on `proof`; on acceptance report the out-of-domain point,
//! the DEEP challenge and the query positions it derived.
bool ReplayChallenges_TESTONLY(const EngineParams& P, const AirCallbacks& air, std::span<const uint8_t> proof,
                               Fe& z, Fe& gamma, std::vector<size_t>& positions);

} // namespace QSAVE::seedproof::ustark

namespace QSAVE::seedproof::unified::testonly {

using Trace = std::vector<std::vector<stark::Fp>>;

//! Faults INSIDE a band (WitnessFaults::inband). One intermediate value is made wrong
//! where it is computed and every later value is computed from the wrong one, so that
//! exactly the relation that should have produced it is false.
enum InBand : int {
    IB_NONE = 0,
    IB_SHA512_ROUND,   //!< new `a` of round `step` of the block at `base` is one too large
    IB_SHA512_SCHED,   //!< schedule word W[step] (16..79) of that block is one too large
    IB_SHA512_FF,      //!< feed-forward word `step` (0..7) of that block is one too large
    IB_POSEIDON_ROUND, //!< state[0] after round `step` is one too large
    IB_MODN_SUM,       //!< child key of the mod-n addition at `base` has its lowest bit flipped
    IB_LADDER_POINT,   //!< result of chain (step % 18) of bit (step / 18) has its lowest bit flipped
    IB_LADDER_BIT,     //!< at bit `step` the ladder uses the opposite of the scalar's bit
    IB_SHA256_ROUND,   //!< new `a` of round `step` is one too large
    IB_SHA256_SCHED,   //!< schedule word W[step] (16..63) is one too large
    IB_SHA256_FF,      //!< feed-forward word `step` (0..7) is one too large
    IB_RIPEMD_ROUND,   //!< round step / 2, line step % 2: the new B word is one too large
    IB_RIPEMD_FF,      //!< combined output word `step` (0..4) is one too large
};

//! Faults injected while the witness is built. The named booleans change a value at
//! the moment it is handed from one band to the next, so that every band stays
//! internally consistent and only the join (or hold) constraint is violated.
struct WitnessFaults {
    int inband{IB_NONE};             //!< an InBand fault ...
    uint32_t inband_base{0};         //!< ... in the band instance starting on this row ...
    uint32_t inband_step{0};         //!< ... at this step
    bool two_seed{false};            //!< clause 2 (BIP32 master) runs on seed2, clause 1 on the real seed
    std::array<uint8_t, 64> seed2{};
    bool qd4_root{false};            //!< HKDF-Extract output -> BUS_C / HKDF-Expand key
    bool auth_secret{false};         //!< HKDF-Expand output -> Poseidon input
    bool master_k_bank{false};       //!< BIP32 master I_L -> master check row
    bool master_k_bus{false};        //!< master check row -> BUS_K
    bool master_c{false};            //!< BIP32 master I_R -> BUS_C
    int ckd_step{-1};                //!< which CKD step (0..4) the ckd_* faults apply to
    bool ckd_kmsg{false};            //!< key material in the CKD message != bus (BUS_K hardened / BUS_SERP_X normal)
    bool ckd_prefix{false};          //!< normal CKD: serP prefix byte != 2 + BUS_SERP_PAR
    bool ckd_ckey{false};            //!< CKD HMAC key != BUS_C chain code
    bool ckd_il{false};              //!< CKD HMAC I_L -> mod-n addition
    bool ckd_cout{false};            //!< CKD HMAC I_R -> BUS_C
    bool modn_kout{false};           //!< mod-n result -> BUS_K
    int ladder{-1};                  //!< which ladder (0..2) the ladder_* faults apply to
    bool ladder_k{false};            //!< ladder scalar != BUS_K
    bool ladder_x{false};            //!< ladder affine x -> BUS_SERP_X
    bool ladder_par{false};          //!< ladder y parity -> BUS_SERP_PAR
    bool sha_in{false};              //!< SHA-256 input x bytes != BUS_SERP_X
    bool sha_in_prefix{false};       //!< SHA-256 input prefix byte != 2 + BUS_SERP_PAR
    bool sha_out{false};             //!< SHA-256 output -> BUS_C
    bool ripe_in{false};             //!< RIPEMD-160 input != BUS_C
    // P2SH-P2WPKH only:
    bool redeem_in{false};           //!< the 20 bytes of the redeem script != the first RIPEMD-160 output
    bool redeem_prefix{false};       //!< the redeem script starts 0x00 0x15 instead of 0x00 0x14
    bool sha2_out{false};            //!< SHA-256 of the redeem script -> BUS_C
    bool ripe2_in{false};            //!< second RIPEMD-160 input != BUS_C
    // P2TR only (provisional). The fourth ladder is `ladder == 3`, the tweak
    // addition is `ckd_step == 5` for ladder_k, ladder_x and modn_kout.
    bool tap_x_bytes{false};         //!< the 32 bytes of the load row (and the hash input) != x(P) on the bus
    bool tap_x_in{false};            //!< tweak hash input != the 32 bytes of the load row
    bool tap_init{false};            //!< the tweak hash starts from a state that is not the TapTweak midstate
    bool tap_t_out{false};           //!< tweak hash output -> BUS_C
    bool tap_neg_wrong{false};       //!< the secret is negated when y(P) is even and kept when it is odd
    bool tap_t_bank{false};          //!< first addend of the tweak addition != t on BUS_C
    uint32_t hmac_base{0xFFFFFFFFu}; //!< first row of the HMAC the hmac_* faults apply to
    bool hmac_ipad{false};           //!< first inner-block word != (key XOR ipad) from the key bits
    bool hmac_opad{false};           //!< first outer-block word != (key XOR opad) from the key bits
    bool hmac_inner_alt{false};      //!< the outer hash of that HMAC runs on a value that is not its inner hash
    //! NOT a false computation: on the feed-forward row of the SHA-512
    //! block starting on row ff_alt_base, output word w is written with the other value of
    //! its low carry bit when bit w of ff_alt_lo is set (low limb off by 2^32, high limb by
    //! one), and of its high carry bit when bit w of ff_alt_hi is set (high limb off by
    //! 2^32). The 64-bit value is unchanged and both feed-forward equations still hold; the
    //! limbs are a second encoding of the word. When the block is the last one of
    //! HKDF-Expand the Poseidon band is computed from the limbs as written.
    uint32_t ff_alt_base{0xFFFFFFFFu};
    uint32_t ff_alt_lo{0};
    uint32_t ff_alt_hi{0};
    //! NOT a false computation: in the ladder starting on row alt_p_ladder_base every chain
    //! result v that is below 2^256 - p is written as v + p (same residue, second encoding).
    //! alt_p_applied counts how many results were written that way.
    uint32_t alt_p_ladder_base{0xFFFFFFFFu};
    mutable uint32_t alt_p_applied{0};
};

//! Column and row positions a test needs to write a false witness by hand.
struct ForgeLayout {
    uint32_t N, R, W, K;
    uint32_t col_bus_seed, col_bus_k, col_bus_c, col_bus_serp_par, col_bus_serp_x, col_lu_mult;
    uint32_t col_bytes;      //!< E_BYTES (48 LogUp byte slots)
    uint32_t col_bank;       //!< E_BANK_BASE (14 banks x 16 limbs)
    uint32_t col_p_st;       //!< Poseidon state (12)
    uint32_t col_r_base;     //!< RIPEMD-160 band base
    uint32_t col_e_bit;      //!< E_BIT (ladder scalar bit / mod-n quotient bit)
    uint32_t col_e_c;        //!< E_C (32 carry cells)
    uint32_t col_h_bits;     //!< H_BITS (4 x 64 SHA-512 bit banks)
    uint32_t col_h_is, col_h_os, col_h_w, col_h_t2, col_h_carry, col_h_hin, col_h_inner; //!< SHA-512 band
    uint32_t col_e_sbl, col_e_q;                      //!< ladder scalar limbs, quotient limbs
    uint32_t col_s_base, col_s_wsr, col_s_out, col_s_ffc; //!< SHA-256 band
    uint32_t ctl_h_chain_blk;                         //!< control column: last row of blocks 0 and 2 of an HMAC
    uint32_t ctl_h_ff, ctl_h_wseed;                   //!< control columns: SHA-512 feed-forward row, seed word load (8)
    uint32_t stage_hmac0, stage_hmac1, stage_poseidon, stage_hmac2, stage_master_chk;
    uint32_t stage_hmac[5], stage_modn[5], stage_ladder[3];
    uint32_t stage_sha256_load, stage_sha256, stage_swap, stage_ripemd, row_active_end;
    uint32_t stage_load2, stage_sha256b, stage_swap2, stage_ripemd2; //!< P2SH-P2WPKH: hash of the redeem script
    uint32_t hmac_rows, ladder_rows;
    // P2TR shape (provisional): 2^17 rows; after the third ladder its own stages.
    uint32_t n_p2tr, row_active_end_p2tr;
    uint32_t stage_t_load, stage_t_sha, stage_t_neg, stage_t_modn, stage_t_ladder, stage_t_pin;
    uint16_t n_limbs[16];                             //!< the group order, 16 limbs of 16 bits, least significant first
    uint32_t taptweak_mid[8];                         //!< SHA-256 state after the TapTweak tag block
    uint16_t comp_n[16], comp_p[16];                  //!< the constants the circuit adds in its "less than n" and "less than p" checks
};
ForgeLayout GetForgeLayout();

//! Build the (possibly faulted) main trace for `pub`. No constraint check.
bool BuildTrace(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub,
                const WitnessFaults& faults, Trace& T, std::string& why);

//! Read the Cx (row STAGE_POSEIDON + 30) and the public 20 bytes (last row of the RIPEMD-160 that
//! the family of `pub` makes public) the trace computes.
void ReadTraceOutputs(const UnifiedSeedPublicInputs& pub, const Trace& T, std::array<uint8_t, 32>& cx, std::array<uint8_t, 20>& h160);
//! P2TR: the x coordinate of the output key the trace computes (BUS_SERP_X on the pin row).
void ReadTraceOutputKey(const Trace& T, std::array<uint8_t, 32>& xq);

//! Static audit of the public selector columns for the shared working area
//! (cols WORK_BASE..): returns one line per problem found, empty when clean.
//!  (a) every row on which a constraint reads the E_BYTES slots as bytes has
//!      the lookup active, so those slots are range-checked there;
//!  (b) no row has the row selectors of two different bands set, so no cell of
//!      the shared area is given two meanings on one row.
std::vector<std::string> SelectorAudit(const UnifiedSeedPublicInputs& pub);

struct Violation { uint32_t row; uint32_t constraint; };
//! Every (row, constraint index) the native AIR check finds non-zero, up to `max`.
std::vector<Violation> ListViolations(const UnifiedSeedPublicInputs& pub, const Trace& T, size_t max);

//! Changes the auxiliary (lookup) columns after the honest ones are built from the
//! committed main trace. Rows 0..N-R-1 of aux[k]; columns 0..23 are the pair terms,
//! 24 the table term, 25 the running sum.
using AuxMutator = std::function<void(std::vector<std::vector<ustark::Fe>>& aux, const ustark::Fe& beta)>;

//! The honest auxiliary columns of `T` for lookup challenge `beta`.
bool BuildAux(const UnifiedSeedPublicInputs& pub, const Trace& T, const ustark::Fe& beta,
              std::vector<std::vector<ustark::Fe>>& aux);

//! ListViolations with the auxiliary columns changed by `mutate`.
std::vector<Violation> ListViolationsAux(const UnifiedSeedPublicInputs& pub, const Trace& T,
                                         const AuxMutator& mutate, size_t max);

//! Number of constraints the AIR emits for one row.
uint32_t CountConstraints(const UnifiedSeedPublicInputs& pub);

//! Push `T` through the prover with BOTH the native check and the composition
//! degree check bypassed. Returns whatever proof comes out.
UnifiedSeedProofResult ProveFromTrace(std::span<const uint8_t> seed64,
                                      const UnifiedSeedPublicInputs& pub, Trace T);

//! ProveFromTrace with the auxiliary columns changed by `mutate` (may be empty) and
//! the FRI phase malformed as `fri_mode` says (0 = honest; see the engine).
UnifiedSeedProofResult ProveFromTraceTampered(std::span<const uint8_t> seed64,
                                              const UnifiedSeedPublicInputs& pub, Trace T,
                                              const AuxMutator& mutate, int fri_mode);

//! Which constraint reads which cell. Produced mechanically from the constraint
//! evaluator itself; nothing in it is written by hand.
struct CellAuditData {
    uint32_t rows{0}, main_cols{0}, aux_cols{0}, num_ctrl{0}, n_constraints{0}, n_lookup{0}, set_words{0};
    std::vector<std::pair<uint32_t, std::string>> stages; //!< (first row, name)
    //! One byte per cell, [row * (main_cols + aux_cols) + col], rows 0..rows-1, on an honest witness:
    //!   1  the honest value is non-zero
    //!   2  replacing the value by a random one violates a constraint other than the lookup's
    //!   4  ... violates a lookup constraint (index < n_lookup)
    //!   8  the value is 0 or 1 and the cell is noticed (2 or 4): the other of 0, 1 was tried
    //!  16  ... and that violates a constraint other than the lookup's
    //!  32  ... and that violates a lookup constraint
    std::vector<uint8_t> flags;
    //! Bit sets of constraint indices, [((stage * cols + col) * 2 + role) * set_words]: the
    //! constraints that noticed a random change of that column on some row of that stage,
    //! reading the cell as the current row (role 0) or as the next row (role 1).
    std::vector<uint64_t> stage_sets;
    //! [role * cols + col]: constraints whose value depends on that variable at a random point
    //! with random control values (what the evaluator reads at all, on any row).
    std::vector<std::vector<uint32_t>> static_reads;
    //! [constraint]: the control columns its value depends on.
    std::vector<std::vector<uint32_t>> ctrl_deps;
    //! [control]: runs of rows (first, last) on which it is non-zero.
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> ctrl_rows;
    uint64_t ctrl_nonzero_after_end{0}; //!< control cells non-zero after the last active row
};
bool CellAudit(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub, unsigned threads, CellAuditData& D);

//! Structure of the constraints on each row, independent of any witness. On a row
//! with its real control values and random values in every cell, a variable is
//!   read       if some constraint's value depends on it, and
//!   connected  if some constraint that depends on it also depends on another variable.
//! A cell that is not connected, as the current row of its own row and as the next row
//! of the row before, is related to nothing: no value put there can matter.
struct CellConnectivityData {
    uint32_t rows{0}, vars{0}, n_classes{0}, wrap_class{0};
    std::vector<uint32_t> row_class;  //!< [row] -> class of rows with the same control pattern
    //! [class * vars + role * (main + aux columns) + col]: bit 0 read, bit 1 connected;
    //! role 0 = the cell as the current row, role 1 = as the next row.
    std::vector<uint8_t> class_bits;
    uint32_t classes_checked{0};      //!< classes with two or more rows: a second row was analysed too
    uint32_t check_mismatches{0};     //!< ... and gave a different answer (must be 0)
};
bool CellConnectivity(const UnifiedSeedPublicInputs& pub, unsigned threads, CellConnectivityData& D);

//! Multi-cell rank test. The constraints are linearised at the
//! honest witness (their Jacobian comes from the constraint evaluator itself, run over
//! testonly SparseDual values), and the kernel of the whole system, all active rows
//! together, is computed exactly by block elimination row after row. A kernel vector is
//! a direction in which several cells can move together with every (kept) constraint
//! still satisfied to first order.
//!
//! What is kept and what is dropped:
//!  - the lookup's own constraints are replaced by "this cell does not move" for the 48
//!    byte slots on rows where the lookup is active and for the multiplicity column on
//!    the table rows (a byte, or a count of bytes, cannot move a little);
//!  - with relax_small_domain, every constraint that reads ONE cell non-linearly (a
//!    booleanity or a three-value check) is dropped, except for the bit columns that
//!    decompose a word (SHA-512, SHA-256 and RIPEMD-160 bit banks). Carry cells may then
//!    move, which is how a limb gets a second encoding; bits of a
//!    decomposition may not, because another bit pattern is another number;
//!  - with free_public, the Cx and HASH160 boundary constraints are dropped, so a
//!    direction that reaches a public output is reported instead of being cut there;
//!  - `skip` lists constraint indices to ignore (the system as it was before a fix).
struct KernelOptions {
    bool relax_small_domain{false};
    bool free_public{false};
    std::vector<uint32_t> skip;
    unsigned threads{6};
    uint32_t max_instances{3}; //!< directions of each shape tried as a real step on the witness
    uint32_t row_limit{0};     //!< stop after this many rows (0 = all active rows); for quick runs
};
struct KernelCell { uint32_t row, col; stark::Fp coef; };
//! Directions of one shape: the same cells relative to the last row, the same coefficients.
struct KernelKind {
    std::string shape;                  //!< "(row offset, cell name, coefficient) ..." relative to the last row
    uint64_t count{0};
    uint32_t first_end_row{0}, last_end_row{0};
    std::map<std::string, uint64_t> by_stage;
    std::vector<KernelCell> example;    //!< absolute rows, normalised coefficients
    bool touches_public{false};         //!< moves a Cx or HASH160 output cell
    bool touches_bus{false};            //!< moves a persistent bus cell
    bool touches_poseidon{false};       //!< moves a cell of the Poseidon band
    uint32_t tried{0};                  //!< instances stepped on the witness (T + v and T - v)
    uint32_t realised{0};               //!< ... for which every constraint of every touched row still held
};
struct KernelData {
    uint32_t rows{0}, n_constraints{0};
    uint64_t jacobian_rows{0};          //!< non-zero constraint rows kept
    uint64_t nonzero_on_witness{0};     //!< constraints not zero on the witness (must be 0)
    uint64_t lookup_rows_dropped{0}, membership_rows_dropped{0}, membership_rows_kept{0};
    uint64_t public_rows_dropped{0}, skipped_rows{0}, byte_pins{0};
    uint64_t free_unread{0};            //!< cells no kept constraint reads on any row
    uint64_t free_single{0};            //!< read cells free on their own (direction = that one cell)
    std::map<std::string, uint64_t> free_single_by_cell; //!< "stage | cell name" -> count
    uint64_t free_multi{0};             //!< kernel directions with two or more cells
    std::vector<KernelKind> kinds;
    std::vector<uint32_t> public_constraints; //!< indices of the boundary constraints found
    std::map<std::string, uint64_t> relaxed_by_cell; //!< cells whose single-cell constraint was dropped
};
bool KernelSweep(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub, const KernelOptions& opt, KernelData& D);

//! Backward-link audit.
//! A cell is "linked" when some constraint on the row before it constrains it as a
//! next-row cell (a hold, a copy, a shift, a load). A cell that a constraint reads and
//! that is NOT linked is "fresh": its value has to be fixed by the constraints of its own
//! row (a bit of a decomposition, a carry, an intermediate) or it is an input the prover
//! chooses. The audit lists every fresh cell, grouped by stage kind, kind of row and cell
//! name, so that each group can be accounted for. A register that is fresh on a row that
//! does not load it is a missing hold: without their hold, the sixteen H_INNER cells
//! on the first row of block 3 of every HMAC would be such a group.
//! Dependence is taken from the derivative at the honest witness; a cell that a
//! constraint reads only through a product that is zero there can be missed as "read".
//! The ladder step is a fixed list of 18 multiplications ("chains"), each reading banks
//! and writing one. The banks other than the accumulator are not tied to the step before
//! (the backward-link audit lists them as fresh on the first row of a step), so a chain
//! that read one before a chain of the same step had written it would read a value the
//! prover chooses. Returns one line per such read; empty when there is none.
std::vector<std::string> LadderProgramAudit();

struct FreshCellClass { uint64_t count{0}; uint32_t first_row{0}, last_row{0}; };
bool BackwardLinkAudit(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub, unsigned threads,
                       std::map<std::string, FreshCellClass>& out, uint64_t& cells_read, uint64_t& cells_linked);

//! Indices of the constraints whose value depends on any of the given cells of the
//! current row (main trace columns) or on any of the given control columns, at a random
//! point with random control values.
std::vector<uint32_t> ConstraintsReading(const UnifiedSeedPublicInputs& pub, const std::vector<uint32_t>& cur_cols,
                                         const std::vector<uint32_t>& ctrl_cols = {});

//! The engine's challenges for an accepted proof of `pub`, with the parameters the
//! hiding argument is stated in.
struct ProofChallenges {
    ustark::Fe z, gamma;
    std::vector<size_t> positions; //!< query positions in the evaluation domain of size N * blowup
    uint32_t logN, logB, q, R, chunk_blind;
};
bool ReplayProofChallenges(const UnifiedSeedPublicInputs& pub, std::span<const uint8_t> proof, ProofChallenges& out);

//! An honest proof of `pub` under a chosen parameter set: `q` queries
//! (0 = the production value), the Clause-2-only circuit or the full one, and the given
//! 32 bytes of prover entropy. `tail0` receives the random tail rows of main column 0.
//! With `capture_only` no proof is made (ok = false, error "capture only").
struct ProveVariant {
    uint32_t q{0};
    bool clause2_only{false};
    std::array<uint8_t, 32> entropy{};
    bool capture_only{false};
};
UnifiedSeedProofResult ProveVariantCapture(std::span<const uint8_t> seed64, const UnifiedSeedPublicInputs& pub,
                                           const ProveVariant& v, std::vector<stark::Fp>& tail0);
//! The verifier for a proof made by ProveVariantCapture with the same `v`
//! (the production verifier has no such switch; with clause2_only this one does
//! not check Cx, which is why it lives here).
bool VerifyVariant(std::span<const uint8_t> proof, const UnifiedSeedPublicInputs& pub, const ProveVariant& v, std::string& why);
//! ReplayProofChallenges for a proof made by ProveVariantCapture with the same `v`.
bool ReplayVariantChallenges(const UnifiedSeedPublicInputs& pub, std::span<const uint8_t> proof,
                             const ProveVariant& v, ProofChallenges& out);

//! Compare EvalUnifiedControlsAtZ(z) against BuildUnifiedControls + INTT + Horner at `z`.
bool VerifyControlsEquivalence(const UnifiedSeedPublicInputs& pub, const ustark::Fe& z,
                               size_t& num_ctrl_out, size_t& mismatches_out);

// Checks of the direct control evaluation.
// Independent of VerifyControlsEquivalence: these hand out the raw pieces, and the test
// (int10_* in qsave_seedproof_dishonest_tests.cpp) does the interpolation itself.

//! The control columns as the assigning builder makes them, all N rows of each.
bool ControlColumns(const UnifiedSeedPublicInputs& pub, bool without_cx_check,
                    std::vector<std::vector<stark::Fp>>& cols, uint32_t& active_end);
//! The direct evaluator at `z`: 1 evaluated, 0 refused, -1 the public inputs do not decode.
int ControlsAtZ(const UnifiedSeedPublicInputs& pub, bool without_cx_check, const ustark::Fe& z,
                std::vector<ustark::Fe>& out);

//! One walk of the visitor that the builder and the evaluator share, with every call checked.
struct ControlVisitAudit {
    uint32_t N{0}, active_end{0}, num_ctrl{0};
    uint64_t n_set1{0}, n_setv{0}, n_setfp{0}, n_clear{0}, n_range{0};
    uint64_t n_zero_value{0};          //!< setV or setFp with value zero (the evaluator adds nothing for it)
    uint64_t n_double{0};              //!< a write to a cell already written, by a point or by a range
    uint64_t n_clear_bad{0};           //!< clear1 on a cell not set exactly once by a range and not yet cleared
    uint64_t n_out_of_rows{0};         //!< a point visit above active_end, or a range past active_end + 1
    uint64_t n_out_of_cols{0};
    uint64_t n_range_repeat{0};        //!< a second range on one column
    uint64_t n_range_to_active_end{0}; //!< ranges with r_end == active_end
    uint64_t n_range_to_hold_end{0};   //!< ranges with r_end == active_end - 1
    uint64_t n_range_other{0};         //!< any other range end
    uint64_t nonzero_after_end{0};     //!< builder cells that are not zero at a row above active_end
    uint64_t cells_differ{0};          //!< cells where "assign" and "accumulate" differ, over all N rows
    uint64_t columns_never_visited{0};
    std::vector<uint32_t> range_end;   //!< per column, 0 where there is no range
    std::string first;                 //!< the first offending call
};
bool AuditControlVisits(const UnifiedSeedPublicInputs& pub, bool without_cx_check, ControlVisitAudit& out);

} // namespace QSAVE::seedproof::unified::testonly

#endif // BITCOIN_TEST_QSAVE_SEEDPROOF_DISHONEST_PROVER_H
