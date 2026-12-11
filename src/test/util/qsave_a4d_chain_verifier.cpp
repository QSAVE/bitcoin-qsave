// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

#include <test/util/qsave_a4d_chain_verifier.h>

#include <test/util/qsave_a4c2_verifier.h>
#include <test/util/qsave_ckd_air.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>

#include <array>
#include <cstdint>

namespace QSAVE::seedproof::a4d {

using a4c2::SegmentResult;
using a4c2::SegmentKind;
using a4c2::LinkResult;
using a4c2::BuildSeg1KG;
using a4c2::BuildSeg2CKD;
using a4c2::VerifyA4c2Link;
using ckdair::HardenedCkEndsResult;
using ckdair::SelfCheckHardenedCkEnds_TESTONLY;
using ckdair::CseedB1Result;
using ckdair::SelfCheckCseedOverB1_TESTONLY;
using ckdair::Seg2hNativeResult;
using ckdair::SelfCheckSeg2hHardened_TESTONLY;
using ckdair::Seg2BothEndsResult;
using ckdair::SelfCheckSeg2BothEnds_TESTONLY;
using eccomplete::ComputeCk;

namespace {

//! The k*G ladder width the non-hardened parent segment (seg-1) is proven at.
constexpr uint32_t A4D_KG_NBITS = 256;

//! BIP32 Test Vector 1 master private key I_L (seed 000102..0f) — the fixture
//! master. The seed-side EXPECTED-VALUE anchor is ComputeCk of THIS scalar.
//! (Chosen constant, not secret: it is a public BIP32 test vector.)
constexpr std::array<unsigned char, 32> kFixtureMaster = {
    0xe8, 0xf3, 0x2e, 0x72, 0x3d, 0xec, 0xf4, 0x05,
    0x1a, 0xef, 0xac, 0x8e, 0x2c, 0x93, 0xc9, 0xc5,
    0xb2, 0x14, 0x31, 0x38, 0x17, 0xcd, 0xb0, 0x1a,
    0x14, 0x94, 0xb9, 0x17, 0xc8, 0x43, 0x6b, 0x35,
};

//! Is `child_priv` a non-zero scalar? (The leaf endpoint's settled C_k must commit
//! a real child key; an all-zero child is a degenerate leaf and REJECTS.)
bool NonZero32(const std::array<unsigned char, 32>& v)
{
    for (unsigned char b : v) {
        if (b != 0) return true;
    }
    return false;
}

} // namespace

std::array<unsigned char, 32> ExpectedSeedCk()
{
    // The seed anchor is the EXPECTED-VALUE ComputeCk(fixture master). It is a
    // redundant native value-check: the first step's own verification already proves
    // the master is derived from the private wallet seed (see the header).
    return ComputeCk(kFixtureMaster);
}

SeedEndpoint DefaultSeedEndpoint()
{
    return SeedEndpoint{ExpectedSeedCk()};
}

ChainStep BuildHardenedStep(std::span<const unsigned char> wallet_seed,
                            std::span<const unsigned char> binding32,
                            uint32_t index)
{
    ChainStep step;
    step.index = index;
    step.kind = StepKind::Hardened;

    // The hardened master circuit's HARDENED both-ends C_k journal (read-only reuse). Exposes
    // ck_parent = Poseidon(pack8_BE(master)), ck_child = Poseidon(pack8_BE(k_i)),
    // and the in-trace child key k_i.
    const HardenedCkEndsResult r =
        SelfCheckHardenedCkEnds_TESTONLY(wallet_seed, binding32, index);

    step.ck_parent = r.ck_parent;
    step.ck_child = r.ck_child;
    step.child_priv = r.child_ki;

    // own_ok: the hardened master circuit's whole native both-ends check reproduced its journal AND the
    // index is genuinely hardened (a non-hardened index dispatched here is a
    // routing error the KIND check would also catch). Fail-closed.
    step.own_ok =
        (index & A4D_HARDENED_BIT) != 0u &&
        r.built && r.sha_check_passed &&
        r.p_rounds_ok && r.p_input_bound && r.p_output_bound && r.p_matches_ref &&
        r.c_rounds_ok && r.c_input_bound && r.c_output_bound && r.c_matches_ref;

    // SEED COMMITMENT (ADDITIVE; SEED-BEARING master/step[0] ONLY). The SAME
    // hardened ckd_air proof that journals ck_parent/ck_child ALSO journals
    // C_seed = ComputeCseed(wallet_seed) over its LIVE b1 wallet-seed block (b1 ==
    // wallet_seed, master = HMAC("Bitcoin seed", wallet_seed)). This helper builds
    // the SEED-BEARING master step — it takes wallet_seed and derives the master —
    // so c_seed IS meaningful here and is bound to the SAME seed as ck_parent ==
    // ComputeCk(master). GENERAL MULTI-HARDENED-STEP PATH (future): a DEEPER hardened
    // step derives from a parent KEY (its b1 holds no wallet_seed) and MUST leave
    // c_seed ABSENT (all-zero, seed_len 0). Fail-closed: only surface the journaled
    // C_seed if the existing C_seed gadget reproduced it (rounds + live-wire seed binding
    // + length tie + output boundary + ground truth); otherwise leave c_seed zero so
    // a bad seed cannot silently pass the QD4 seed<->authority equality.
    //
    // NATIVE CROSS-CHECK (CHAIN/CLAUSE-2 SIDE) — `cs.cseed_matches_ref` in the
    // cseed_ok gate below is a VERIFIER-SIDE NATIVE RECOMPUTE (ckd_air's
    // SelfCheckCseedOverB1 calls ComputeCseed(wallet_seed) over the SECRET seed and
    // byte-compares the journal). It is SUBSUMED IN-CIRCUIT by the four in-circuit terms
    // already ANDed here — `cs.rounds_ok` (the Poseidon sponge holds), `cs.input_bound`
    // (the LIVE-WIRE binding of the seed lanes to ckd_air's OWN b1 master-derivation seed
    // register at row 143, master == HMAC("Bitcoin seed", wallet_seed)), `cs.length_tie`
    // and `cs.output_bound`. Those PROVE step[0]'s journaled C_seed == Poseidon over the
    // REAL b1 wallet-seed the seed-anchored master consumes; the native cross-check adds
    // nothing they do not already enforce. The decoupled-C_seed negative
    // (ckdair::CseedWrongSeedRejected_TESTONLY) proves the LIVE-WIRE `input_bound`, NOT
    // `cseed_matches_ref`, is what rejects a self-consistent decoupled seed. It is kept
    // at native scope as a free belt-and-suspenders check. It cannot be part of a
    // blinded proof: once the seed is masked ComputeCseed can no longer be recomputed,
    // and the in-circuit terms are the SOLE enforcer. The CLAUSE-1 side carries the
    // same cross-check (qd4_verifier.cpp own_ok): gate #1 compares TWO
    // INDEPENDENTLY-DERIVED in-circuit C_seed's.
    const CseedB1Result cs =
        SelfCheckCseedOverB1_TESTONLY(wallet_seed, binding32, index);
    const bool cseed_ok = cs.built && cs.sha_check_passed && cs.rounds_ok &&
                          cs.input_bound && cs.length_tie && cs.output_bound &&
                          cs.cseed_matches_ref;
    if (cseed_ok) {
        step.c_seed = cs.cseed;
        step.seed_len = cs.seed_len;
    }

    return step;
}

ChainStep BuildDeeperHardenedStep(std::span<const unsigned char> k_par32,
                                  std::span<const unsigned char> c_par32,
                                  uint32_t index)
{
    ChainStep step;
    step.index = index;
    step.kind = StepKind::DeeperHardened;

    // seg-2H's WITNESSED-PARENT HARDENED both-ends C_k journal (existing; read-only
    // reuse). Exposes ck_parent = Poseidon(pack8_BE(k_par)) input-bound to COL_KPAR,
    // ck_child = Poseidon(pack8_BE(k_i)) input-bound to COL_C2_KI (BOTH ends IN-CIRCUIT,
    // like the hardened master circuit), and the in-trace child key k_i. NO seed / master in scope.
    const Seg2hNativeResult r =
        SelfCheckSeg2hHardened_TESTONLY(k_par32, c_par32, index);

    step.ck_parent = r.ck_parent;
    step.ck_child = r.ck_child;
    step.child_priv = r.child_priv;

    // own_ok: seg-2H's whole native check reproduced its journal (built + SHA +
    // hardened byte-shift message binding + BOTH C_k gadgets rounds/input/output/ref +
    // the child-derivation oracle/invalid-child rule) AND the index is genuinely
    // hardened. Fail-closed.
    step.own_ok =
        (index & A4D_HARDENED_BIT) != 0u &&
        r.built && r.sha_check_passed && r.hard_msg_bound && r.child_derived &&
        r.p_rounds_ok && r.p_input_bound && r.p_output_bound && r.p_matches_ref &&
        r.c_rounds_ok && r.c_input_bound && r.c_output_bound && r.c_matches_ref;

    // C_seed ABSENT (CRITICAL SOUNDNESS): a DeeperHardened step is WITNESSED-PARENT —
    // its b1/s1 block holds no wallet_seed, so there is nothing to commit. c_seed is
    // left all-zero / seed_len 0 (absent). C_seed lives ONLY on the SEED-ANCHORED
    // master (BuildHardenedStep, step[0]); the QD4 fold's gate #1 (clause1.C_seed ==
    // chain.step[0].c_seed) is what enforces step[0] = the seed-anchored master. If a
    // DeeperHardened (no-seed) step could carry c_seed / occupy step[0], the chain
    // could start from an un-seed-anchored parent and gate #1 would be bypassed.

    return step;
}

ChainStep BuildNonHardenedStep(std::span<const unsigned char> k_par32,
                               std::span<const unsigned char> c_par32,
                               uint32_t index)
{
    ChainStep step;
    step.index = index;
    step.kind = StepKind::NonHardened;

    // The non-hardened seg-1(k*G) + seg-2(CKD) pair (read-only reuse) and its
    // 2-way link verdict.
    const SegmentResult seg1 = BuildSeg1KG(k_par32, A4D_KG_NBITS);
    const SegmentResult seg2 = BuildSeg2CKD(k_par32, c_par32, index);
    const LinkResult link = VerifyA4c2Link(seg1, seg2);

    // PARENT-side C_k = seg-1.C_k (== seg-2.C_k, forced equal by the link). The
    // CHILD/leaf-side C_k is ComputeCk of the settled child key seg-2 produced.
    step.ck_parent = seg1.ck;
    step.child_priv = seg2.child_priv;
    step.ck_child = ComputeCk(seg2.child_priv);

    // own_ok: the non-hardened link holds (both segments own-verified, C_k equal, serP
    // byte-equal) AND the index is genuinely non-hardened. Fail-closed.
    step.own_ok = link.linked && ((index & A4D_HARDENED_BIT) == 0u);

    return step;
}

ChainStep BuildNonHardenedStepBothEnds(std::span<const unsigned char> k_par32,
                                       std::span<const unsigned char> c_par32,
                                       uint32_t index)
{
    ChainStep step;
    step.index = index;
    step.kind = StepKind::NonHardened;

    // PARENT-side + own-link: SAME as BuildNonHardenedStep — the non-hardened seg-1(k*G) +
    // seg-2(CKD) pair. ck_parent = seg-1.C_k (== seg-2.C_k, forced equal by the link).
    const SegmentResult seg1 = BuildSeg1KG(k_par32, A4D_KG_NBITS);
    const SegmentResult seg2 = BuildSeg2CKD(k_par32, c_par32, index);
    const LinkResult link = VerifyA4c2Link(seg1, seg2);
    step.ck_parent = seg1.ck;
    step.child_priv = seg2.child_priv;

    // CHILD-side C_k: IN-CIRCUIT. Runs the seg-2 BOTH-ENDS variant, which forms the
    // child C_k via the EXISTING Poseidon gadget over the LIVE child-key output register
    // COL_C2_KI (constraint (i)). ck_child is SOURCED FROM that in-circuit journal value —
    // NOT ComputeCk(seg2.child_priv). At the prove pass child_priv is masked; the
    // verifier can no longer recompute, so the recompute is DELIBERATELY absent from this
    // handoff path. The step[3]->step[4] boundary (steps[i].ck_child == steps[i+1].ck_parent,
    // a4d VerifyChain [2]) then compares this IN-CIRCUIT child against the next step's
    // IN-CIRCUIT parent (constraint (ii)).
    const Seg2BothEndsResult be = SelfCheckSeg2BothEnds_TESTONLY(k_par32, c_par32, index);
    step.ck_child = be.ck_child; // <-- the boundary/handoff consumes THIS in-circuit value

    // own_ok: the non-hardened link holds AND the IN-CIRCUIT child C_k gadget verified (rounds +
    // LIVE-WIRE input binding to COL_C2_KI + output boundary + ground truth) AND the seg-2
    // both-ends native trace passed AND the index is non-hardened. A decoupled child C_k
    // (c_input_bound false) or a tampered k_i (sha_check_passed false) drops own_ok, so the
    // in-circuit child C_k is LOAD-BEARING for the step's acceptance. Fail-closed.
    step.own_ok = link.linked &&
                  be.built && be.sha_check_passed && be.serp_msg_bound &&
                  be.p_rounds_ok && be.p_input_bound && be.p_output_bound && be.p_matches_ref &&
                  be.c_rounds_ok && be.c_input_bound && be.c_output_bound && be.c_matches_ref &&
                  be.child_locked &&
                  ((index & A4D_HARDENED_BIT) == 0u);

    return step;
}

ChainResult VerifyChain(const std::vector<ChainStep>& steps,
                        const std::vector<uint32_t>& registered_path,
                        const SeedEndpoint& seed)
{
    ChainResult out;

    // An empty chain (or a path/step length mismatch) is not a chain -> REJECT.
    if (steps.empty()) return out;

    // [1] PER-STEP OWN verification: every step reproduced its own journal.
    bool steps_own_ok = true;
    for (const ChainStep& s : steps) {
        if (!s.own_ok) steps_own_ok = false;
    }
    out.steps_own_ok = steps_own_ok;

    // [2] PER-BOUNDARY C_k EQUALITY: steps[i].ck_child == steps[i+1].ck_parent,
    // byte-equal, for every one of the N-1 boundaries (vacuous-true for N == 1).
    // A single unequal boundary REJECTS (arbitrary-key-splice defense).
    bool boundaries_ok = true;
    for (size_t i = 0; i + 1 < steps.size(); ++i) {
        if (steps[i].ck_child != steps[i + 1].ck_parent) boundaries_ok = false;
    }
    out.boundaries_ok = boundaries_ok;

    // [3] INDEX SEQUENCE + KIND + POSITION: the sequence must == the registered path
    // AND each step is routed to the correct circuit. Routing has TWO parts, because
    // TWO kinds (Hardened, DeeperHardened) share the hardened index bit:
    //   (a) KIND TOP-BIT CONSISTENCY: a hardened index must be a hardened KIND
    //       ({Hardened, DeeperHardened}); a non-hardened index must be NonHardened.
    //       (Routing a hardened step through seg-2, or vice-versa, mismatches here.)
    //   (b) POSITIONAL RULE (Hardened <=> step[0]): the SEED-ANCHORED master step
    //       (the hardened master circuit, kind Hardened, the C_seed bearer) is the UNIQUE ROOT and may appear
    //       ONLY at step[0]; every deeper hardened step is DeeperHardened (seg-2H,
    //       witnessed-parent, no seed). This makes the seed anchor structural: a
    //       witnessed-parent step cannot masquerade as the root, and there cannot be a
    //       second seed-anchored master mid-chain.
    bool index_ok = (steps.size() == registered_path.size());
    for (size_t i = 0; index_ok && i < steps.size(); ++i) {
        if (steps[i].index != registered_path[i]) { index_ok = false; break; }
        const bool idx_hardened = (steps[i].index & A4D_HARDENED_BIT) != 0u;
        const StepKind kind = steps[i].kind;
        const bool kind_hardened =
            (kind == StepKind::Hardened) || (kind == StepKind::DeeperHardened);
        if (idx_hardened != kind_hardened) { index_ok = false; break; } // (a)
        // (b) Hardened <=> step[0]: the seed-anchored master is the unique root.
        const bool is_root = (i == 0);
        if ((kind == StepKind::Hardened) != is_root) { index_ok = false; break; }
    }
    out.index_ok = index_ok;

    // [4] BOTH ENDPOINTS.
    //  SEED-side (SWAPPABLE): the first step's parent C_k == the expected seed C_k.
    out.seed_bound = (steps.front().ck_parent == seed.expected_seed_ck);
    //  LEAF-side (settled -> leaf binding): the last step's child-side C_k is the handoff; it
    //  must be well-formed (== ComputeCk(child) and the child a non-zero scalar).
    //
    //  NATIVE CROSS-CHECK — the two halves of the `out.leaf_settled = ...` assignment
    //  below are a
    //  VERIFIER-SIDE RECOMPUTE over the SECRET leaf key (leaf.child_priv). When the leaf step
    //  is built by BuildNonHardenedStepBothEnds, BOTH halves are SUBSUMED IN-CIRCUIT
    //  by the seg-2 both-ends gadget over COL_C2_KI @ S2_ROW_CHILD:
    //    * `leaf.ck_child == ComputeCk(leaf.child_priv)` is proven by the both-ends CHILD
    //      binding (ckd_air Seg2BothEndsResult: c_rounds_ok / c_input_bound LIVE-WIRE to
    //      COL_C2_KI / c_output_bound / c_matches_ref), ANDed into leaf.own_ok, which [1]
    //      already enforces; leaf.ck_child is SOURCED FROM that in-circuit journal.
    //    * `NonZero32(leaf.child_priv)` is proven by the seg-2 mod-n NONZERO gadget over k_i
    //      (ckd_air.cpp G8: S=sum_k COL_C2_KI[k], S*Ninv[0]-1=0 at selMODN/S2_ROW_CHILD —
    //      k_i invertible <=> k_i != 0), also inside leaf.own_ok's CheckTrace.
    //  REDUNDANT here (leaf.child_priv is byte-== the in-circuit k_i these bind;
    //  see qsave_a4d_chain_verifier_tests a4d_p1a_leaf_*). It is kept at native scope as a
    //  free belt-and-suspenders check. It cannot be part of a blinded proof: once
    //  leaf.child_priv is masked the verifier can no longer recompute, and the in-circuit
    //  gadget is the SOLE enforcer.
    const ChainStep& leaf = steps.back();
    out.leaf_ck = leaf.ck_child;
    out.leaf_settled = NonZero32(leaf.child_priv) &&
                       (leaf.ck_child == ComputeCk(leaf.child_priv));
    out.endpoints_ok = out.seed_bound && out.leaf_settled;

    // chain_ok = AND of the four.
    out.chain_ok = out.steps_own_ok && out.boundaries_ok && out.index_ok && out.endpoints_ok;
    return out;
}

} // namespace QSAVE::seedproof::a4d
