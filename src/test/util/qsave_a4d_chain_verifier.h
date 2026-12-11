// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE seed-derivation clause-2: the CHAIN VERIFIER.
//
// The chain verifier proves the FULL BIP32 derivation path as per-step SEGMENT proofs bound by
// PUBLIC C_k equalities. It walks the CONTIGUOUS chain from the SEED endpoint to
// the LEAF endpoint and enforces the links. For the fixture path
//
//     master  --(hardened  m/0')-->  m/0'  --(non-hardened  m/0'/1)-->  m/0'/1
//
// there are TWO steps and ONE boundary. This module is written for that 2-step
// fixture but structured to GENERALIZE to N segments / N-1 boundaries (VerifyChain
// takes a std::vector<ChainStep>).
//
// The two steps it composes already exist and are reused, not reinvented:
//
//   step-1  HARDENED (master -> m/0'): the hardened CKD segment of ckd_air. Its both-ends
//           C_k journal (ckd_air::SelfCheckHardenedCkEnds_TESTONLY ->
//           HardenedCkEndsResult) exposes C_k_parent = Poseidon(pack8_BE(master))
//           AND C_k_child = Poseidon(pack8_BE(m/0')) — both ends, input-bound to
//           the LIVE derivation wires — plus its own native check. Its PUBLIC index
//           is the hardened 0x80000000 (= 0').
//   step-2  NON-HARDENED (m/0' -> m/0'/1): the non-hardened link, verified by
//           a4c2::VerifyA4c2Link(seg1, seg2) (seg-1 k*G + seg-2 CKD). seg-1.C_k
//           (== seg-2.C_k) is the PARENT-side C_k; seg-2's public index is 1.
//
// ============================== THE CHAIN AND =============================
//
// VerifyChain is a FAIL-CLOSED AND of FOUR over the contiguous seed->leaf chain:
//
//   [1] PER-STEP OWN verification. Each step verified against its OWN circuit —
//       step-1 = the hardened master circuit's native both-ends check reproduced its journal (built +
//       sha_check + parent gadget + child gadget); step-2 = VerifyA4c2Link.linked
//       (seg-1 & seg-2 each dispatched to their own circuit, C_k equal, serP
//       byte-equal). ChainStep::own_ok carries the per-step verdict.
//
//   [2] PER-BOUNDARY C_k EQUALITY. For every boundary i: steps[i].ck_child ==
//       steps[i+1].ck_parent, BYTE-equal (for the fixture both ==
//       cb58b41a2541b6d4033973a7982d7d391ea577406e0bc7a8211c1fe9419dcf6e). Equal
//       C_k => equal key by Poseidon collision-resistance, so the child that the hardened master circuit
//       produced IS the parent the non-hardened step consumed. A single unequal boundary
//       REJECTS (arbitrary-key-splice defense). Structured as an N-1 boundary loop.
//
//   [3] INDEX SEQUENCE + KIND. Each step's PUBLIC index (step-1 hardened
//       0x80000000|0 = 0'; step-2 non-hardened 1) is read: the SEQUENCE must ==
//       the registered path, AND each step's DISPATCHED KIND must == its index's
//       top bit (hardened index -> the hardened master circuit; non-hardened index ->
//       The non-hardened pair). Routing a hardened index to the non-hardened pair (or
//       vice-versa), or a reordered / wrong path, REJECTS.
//
//   [4] BOTH ENDPOINTS.
//        * LEAF-side (settled, -> leaf binding): the chain ends HOLDING the leaf C_k (the
//          m/0'/1 child C_k / a4c2's child-side, == ComputeCk(child key)); it is
//          journaled as the handoff value to the leaf binding (ChainResult::leaf_ck).
//          No leaf k*G is done here — that is the leaf binding's obligation.
//        * SEED-side: steps.front().ck_parent == expected_seed_ck. NOTE:
//          the derivation chain is ALREADY SEED-SOUND — the first (hardened) step's
//          own verification proves master = HMAC-SHA512("Bitcoin seed", wallet_seed)
//          with wallet_seed a PRIVATE witness (ckd_air master node, master
//          validated <n/≠0), so ck_parent commits an IN-PROOF seed-derived master,
//          NOT an arbitrary key. `expected_seed_ck` (= ComputeCk(fixture master)) is
//          therefore a REDUNDANT native value-check the STARK discharges via the
//          first segment's own validity. It is NOT an anchor taken from hkdf_air.
//
//   chain_ok = [1] && [2] && [3] && [4]. Deterministic, fail-closed.
//
// ================================ HONEST SCOPE ===========================
//
// SEED-SOUNDNESS: the derivation chain IS SEED-SOUND. ckd_air
// proves seed->master->child in ONE proof — master = HMAC("Bitcoin seed",
// wallet_seed), wallet_seed a PRIVATE witness, master validated <n/≠0 — and the
// first step's own_ok verifies it. So ck_parent is an in-proof seed-derived-master
// commitment; expected_seed_ck is a redundant native stand-in the STARK subsumes.
// hkdf_air supplies no master anchor: it is the AUTHORITY-Cx commitment, a
// DIFFERENT derivation with no BIP32 master output.
//
// The seed binding between the two clauses is a SEPARATE construct of the top-level
// composition (qd4_verifier) — NOT part of the chain verifier: clause-1 (hkdf_air
// authority) and clause-2 (ckd_air derivation) take wallet_seed as SEPARATE private
// witnesses; binding them equal (a shared C_seed=Poseidon(wallet_seed) journaled by
// both, checked equal at the QD4 fold) proves the DERIVATION seed IS the REGISTERED
// seed (anti-splice). Every chain-verifier link (per-step own, every
// boundary, leaf endpoint, index sequence/kind) is enforced here.
//
// DEFERRAL (STARK-prove-pass obligation, not a native blocker): the
// NON-HARDENED step's ck_child is ComputeCk(seg2.child_priv) — a VERIFIER-SIDE
// recompute over the SECRET child. Fine natively (value in hand); at the prove
// pass child_priv is masked, so the non-hardened child C_k must be materialized
// IN-CIRCUIT (the leaf binding — or the seg-2 both-ends variant for a mid-chain
// non-hardened step — produces C_k(leaf), and the chain verifier binds the equality). Corollary: leaf_settled
// (ck_child == ComputeCk(child)) is VACUOUS at native scope (BuildNonHardenedStep
// SET ck_child to exactly that); it becomes a real check only once leaf_ck is an
// independent in-circuit journal.
//
// A MID-CHAIN NON-HARDENED BOUNDARY. The 5-step wallet path
// m/84'/0'/0'/0/0 chains TWO adjacent non-hardened steps (step3 m/84'/0'/0'->.../0
// and step4 .../0->.../0/0). step3 is NOW MID-CHAIN, so its ck_child sits on a REAL
// boundary (step3.ck_child == step4.ck_parent), not just the leaf handoff. Per the
// deferral above it is kept as the SAME verifier-side recompute ComputeCk(step3.child):
// SOUND at native scope because step3.child_priv is in hand and DeriveBip32Path builds
// step3.child == step4's k_par consistently, so ComputeCk(step3.child) == seg-1's
// in-circuit ck_parent for step4 binds step3.child == step4.parent. The IN-CIRCUIT
// seg-2 child C_k (a seg-2-both-ends variant, the hardened analog of which is
// seg-2H) is the DEFERRED prove-pass obligation — NOT built by these two builders.
// Both non-hardened children (step3 mid-chain + step4 leaf) use
// the recompute; both hardened boundaries (step0->1 master->seg-2H, step1->2 seg-2H->seg-2H) and
// the step2->3 boundary (seg-2H child -> seg-1 parent) use IN-CIRCUIT journal C_k values.
//
// ================================== SCOPE / BLINDING ========================
//
// ADDITIVE, READ-ONLY. Like a4c2_verifier, this module operates ENTIRELY on the
// PUBLIC journal fields of the existing steps (C_k_parent, C_k_child, indices)
// plus each step's own native result. (NOTE: the child PRIVATE key is SECRET —
// NOT a public field; the public commitment to the child is C_k(child). The
// child_priv member below is held only for the NATIVE-scope leaf-C_k recompute;
// see the honest-scope note.) It reuses the existing
// pieces (ckd_air::SelfCheckHardenedCkEnds_TESTONLY, a4c2::VerifyA4c2Link,
// eccomplete::ComputeCk) and does NOT modify the hardened master circuit's hardened path, a4c2_verifier,
// ec_complete_air, ckd_air, or any frozen file (secp_air, hkdf_air, stark/,
// statement, commit_air) or verify.cpp.
//
// BLINDING: NOT NEEDED here. The chain verifier reads PUBLIC journal
// fields only — it introduces NO new SECRET witness lanes (the per-step secret
// lanes are masked inside the segment AIRs at prove time). There is therefore no
// zero-knowledge blinding in this module.

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_A4D_CHAIN_VERIFIER_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_A4D_CHAIN_VERIFIER_H

#include <test/util/qsave_a4c2_verifier.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::a4d {

//! The KIND of a chain step. Two of the three kinds share the HARDENED index bit
//! (top bit set) — they are distinguished by WHICH hardened circuit proves them and
//! by their POSITION: `Hardened` is the SEED-ANCHORED master step and is the UNIQUE
//! ROOT (step[0]); `DeeperHardened` is a witnessed-parent hardened step at any
//! deeper position. The index SEQUENCE+KIND check ([3]) requires each step's kind to
//! match its index top-bit AND enforces the positional rule (Hardened <=> step[0]).
enum class StepKind {
    Hardened,        //!< index >= 2^31 AND step[0]: the SEED-ANCHORED master->first-hardened-child step, proven by the hardened master circuit (ckd_air, seed a PRIVATE witness). Carries C_seed; the UNIQUE chain root.
    DeeperHardened,  //!< index >= 2^31 AND step > 0: a WITNESSED-PARENT hardened step (k_par,c_par private, NO seed), proven by seg-2H (ckd_air::SelfCheckSeg2hHardened). Both-ends C_k in-circuit; NO C_seed.
    NonHardened,     //!< index <  2^31: proven by the non-hardened seg-1(k*G) + seg-2(CKD) pair (a4c2_verifier). PARENT C_k in-circuit; CHILD C_k is a verifier-side recompute (deferred in-circuit obligation).
};

//! Hardened-bit mask: an index with this bit set is a hardened BIP32 child (i').
constexpr uint32_t A4D_HARDENED_BIT = 0x80000000u;

//! ONE STEP of the contiguous derivation chain, as PUBLIC journal fields only:
//! its BIP32 index, its dispatched KIND, its OWN-verification verdict, and the two
//! C_k endpoints it exposes (parent-side chains BACK, child-side chains FORWARD),
//! plus the child key material for the leaf endpoint's settled C_k. Populated by
//! BuildHardenedStep / BuildNonHardenedStep. No secret lanes (trace blinding not needed).
struct ChainStep {
    uint32_t index{0};                            //!< the step's PUBLIC BIP32 index
    StepKind kind{StepKind::Hardened};            //!< the circuit this step was dispatched to
    bool own_ok{false};                           //!< [1] the step's OWN native verification reproduced its journal
    std::array<unsigned char, 32> ck_parent{};    //!< PARENT-side C_k (== ComputeCk(parent key)); chains BACK
    std::array<unsigned char, 32> ck_child{};     //!< CHILD-side C_k (== ComputeCk(child key)); chains FORWARD
    std::array<unsigned char, 32> child_priv{};   //!< the step's SECRET child private key (NOT public) — held only for the NATIVE-scope leaf-C_k recompute; at prove pass the leaf C_k is an in-circuit journal (see honest scope)

    // SEED COMMITMENT (ADDITIVE; SEED-BEARING master/step[0] ONLY). c_seed =
    // ComputeCseed(wallet_seed), journaled by the SAME ckd_air hardened proof that
    // gives ck_parent/ck_child (its C_seed gadget over the LIVE b1 wallet-seed
    // block). It is meaningful ONLY where b1 holds the wallet_seed — i.e. the master
    // step, master = HMAC("Bitcoin seed", wallet_seed). A DEEPER hardened step
    // derives from a parent KEY (no wallet_seed to commit), so the GENERAL
    // multi-hardened-step path MUST leave c_seed ABSENT (all-zero, seed_len 0) for
    // every step past step[0]. Populated by BuildHardenedStep for the master step;
    // consumed by the QD4 fold's seed<->authority bind (clause1.C_seed ==
    // chain.step[0].c_seed). All-zero c_seed / seed_len 0 == ABSENT.
    std::array<unsigned char, 32> c_seed{};       //!< C_seed over the master b1 seed (step[0] ONLY; all-zero == absent)
    uint32_t seed_len{0};                         //!< the C_seed seed length (step[0] ONLY; 0 == absent)
};

//! Build a HARDENED chain step (index >= 2^31) from the hardened master circuit's both-ends C_k journal:
//! runs ckd_air::SelfCheckHardenedCkEnds_TESTONLY(wallet_seed, binding32, index)
//! and reads its PUBLIC journal — ck_parent = Poseidon(pack8_BE(master)), ck_child
//! = Poseidon(pack8_BE(child k_i)), child_priv = k_i — with own_ok true iff the hardened master circuit's
//! whole native both-ends check passed (built + sha_check + parent gadget rounds/
//! input/output/ref + child gadget rounds/input/output/ref) AND index is hardened.
//! ALSO populates the C_seed journal (c_seed/seed_len) from the SAME hardened
//! ckd_air proof, over its LIVE b1 wallet-seed block — this builds the SEED-BEARING
//! master step (b1 == wallet_seed), so c_seed is meaningful and is bound to the same
//! seed as ck_parent == ComputeCk(master). NOTE (general multi-hardened-step path):
//! a DEEPER hardened step derives from a parent KEY, not the seed, so it has NO
//! wallet_seed to commit and MUST leave c_seed absent (all-zero, seed_len 0); only
//! the master/step[0] carries C_seed. Fail-closed (c_seed left zero if the C_seed gadget
//! did not reproduce its journal).
ChainStep BuildHardenedStep(std::span<const unsigned char> wallet_seed,
                            std::span<const unsigned char> binding32,
                            uint32_t index);

//! Build a DEEPER-HARDENED chain step (index >= 2^31, a step PAST step[0]) from
//! seg-2H's witnessed-parent hardened both-ends C_k journal: runs
//! ckd_air::SelfCheckSeg2hHardened_TESTONLY(k_par32, c_par32, index) and reads its
//! PUBLIC journal — ck_parent = Poseidon(pack8_BE(k_par)) (input-bound to COL_KPAR),
//! ck_child = Poseidon(pack8_BE(k_i)) (input-bound to COL_C2_KI), child_priv = k_i —
//! BOTH ends materialized IN-CIRCUIT (parallel to the hardened master circuit's hardened both-ends journal),
//! with own_ok true iff seg-2H's whole native check passed (built + sha_check +
//! hardened byte-shift message binding + parent gadget rounds/input/output/ref +
//! child gadget rounds/input/output/ref + child_derived) AND index is hardened.
//! WITNESSED-PARENT (NO seed in scope): k_par/c_par are direct private witnesses, so
//! there is NO wallet_seed to commit — this helper DELIBERATELY leaves c_seed ABSENT
//! (all-zero, seed_len 0). C_seed lives on the SEED-ANCHORED master (BuildHardenedStep,
//! step[0]) ONLY; the QD4 fold's gate #1 (clause1.C_seed == chain.step[0].c_seed) is
//! what enforces step[0] = the seed-anchored master, so a DeeperHardened step MUST NOT
//! carry c_seed or it could masquerade as the root. Fail-closed.
ChainStep BuildDeeperHardenedStep(std::span<const unsigned char> k_par32,
                                  std::span<const unsigned char> c_par32,
                                  uint32_t index);

//! Build a NON-HARDENED chain step (index < 2^31) from the non-hardened seg-1(k*G) +
//! seg-2(CKD) pair for parent (k_par32, c_par32) at `index`: runs
//! a4c2::BuildSeg1KG / BuildSeg2CKD and a4c2::VerifyA4c2Link, and reads the PUBLIC
//! journal — ck_parent = seg-1.C_k (the parent-side C_k, == seg-2.C_k), ck_child =
//! ComputeCk(seg-2.child_priv) (the settled leaf/child-side C_k), child_priv =
//! seg-2.child_priv — with own_ok = VerifyA4c2Link(seg1, seg2).linked AND index
//! non-hardened. Fail-closed.
ChainStep BuildNonHardenedStep(std::span<const unsigned char> k_par32,
                               std::span<const unsigned char> c_par32,
                               uint32_t index);

//! Build a MID-CHAIN NON-HARDENED chain step (index < 2^31) with its CHILD C_k
//! materialized IN-CIRCUIT. Same parent-side/own-link as BuildNonHardenedStep
//! (the non-hardened seg-1(k*G)+seg-2(CKD) pair: ck_parent = seg-1.C_k, own-verified by
//! VerifyA4c2Link), BUT ck_child is SOURCED FROM the EXISTING in-circuit C_k gadget over
//! the LIVE child-key output register COL_C2_KI (ckd_air::SelfCheckSeg2BothEnds_TESTONLY),
//! NOT the verifier-side ComputeCk(child_priv) recompute. CONSTRAINT (i) is enforced by
//! the seg-2-both-ends child binding (c_rounds_ok/c_input_bound/c_output_bound/
//! c_matches_ref); own_ok ANDs those in so a decoupled/tampered child C_k drops the step.
//! The step3->step4 handoff (step3.ck_child == step4.ck_parent) then compares two
//! IN-CIRCUIT values — the recompute is GONE from the trust path. Use this for a
//! mid-chain non-hardened step whose child sits on a REAL boundary AND for the LEAF
//! non-hardened step: wiring the leaf here makes chain.leaf_ck (the handoff to the
//! leaf binding and qd4_verifier) an IN-CIRCUIT journal, subsuming the VerifyChain
//! leaf_settled endpoint recompute (see the note at that assignment in
//! a4d_chain_verifier.cpp) once trace blinding masks the child lane.
ChainStep BuildNonHardenedStepBothEnds(std::span<const unsigned char> k_par32,
                                       std::span<const unsigned char> c_par32,
                                       uint32_t index);

//! The seed endpoint. `expected_seed_ck` is the C_k the FIRST step's parent (the
//! seed-derived master key) must commit. NOTE (corrected): the chain is ALREADY
//! seed-sound — the first step's own_ok proves master = HMAC("Bitcoin seed",
//! private wallet_seed), so this is a REDUNDANT native value-check the STARK
//! discharges via the first segment's own validity (NOT an anchor taken from hkdf_air;
//! hkdf_air has no BIP32 master output). Default = ComputeCk(fixture master) via
//! DefaultSeedEndpoint(). The separate seed<->authority binding (proving the
//! derivation seed == the registered-authority seed) is a COMPOSITION-STAGE
//! construct (a shared C_seed at the QD4 fold), NOT a swap of this field.
struct SeedEndpoint {
    std::array<unsigned char, 32> expected_seed_ck{};
};

//! The expected seed C_k: ComputeCk(fixture master e8f32e72..). This is a REDUNDANT
//! native value-check — the first segment's own validity already proves the master
//! is seed-derived (HMAC("Bitcoin seed", private wallet_seed)); the STARK subsumes
//! it. NOT an hkdf_air anchor. The real seed<->authority binding is a composition-stage
//! construct (see the honest-scope block), not a swap of this value.
std::array<unsigned char, 32> ExpectedSeedCk();

//! The default seed endpoint = { ExpectedSeedCk() }.
SeedEndpoint DefaultSeedEndpoint();

//! Outcome of the chain-verifier chain verification. `chain_ok` is the AND of the four.
struct ChainResult {
    bool steps_own_ok{false};    //!< [1] every step's OWN verification passed (and the chain is non-empty)
    bool boundaries_ok{false};   //!< [2] every boundary C_k equality held (N-1 boundaries; vacuous-true for N==1)
    bool index_ok{false};        //!< [3] index SEQUENCE == registered path AND every step's KIND is consistent (kind top-bit == index top-bit) AND the positional rule holds (Hardened <=> step[0]; DeeperHardened/NonHardened only past step[0])
    bool endpoints_ok{false};    //!< [4] seed-side (== expected_seed_ck) AND leaf-side (settled handoff well-formed)

    // Endpoint sub-verdicts (for diagnostics / the negatives).
    bool seed_bound{false};      //!< steps.front().ck_parent == expected_seed_ck (the SWAPPABLE seed anchor)
    bool leaf_settled{false};    //!< leaf C_k well-formed: steps.back().ck_child == ComputeCk(child) AND child != 0

    std::array<unsigned char, 32> leaf_ck{};  //!< the leaf-binding HANDOFF value: the leaf/settled child-side C_k

    bool chain_ok{false};        //!< [1] && [2] && [3] && [4] — deterministic, fail-closed
};

//! Verify the contiguous seed->leaf chain. `steps` are the ordered per-step
//! results (front = seed-adjacent step, back = leaf step); `registered_path` is
//! the PUBLIC BIP32 index sequence the chain must realize (same length as `steps`);
//! `seed` carries the SWAPPABLE seed-endpoint C_k. Runs [1] per-step own, [2] every
//! boundary C_k equality (N-1), [3] index sequence + per-step kind, [4] both
//! endpoints. `chain_ok` iff all four hold. Deterministic, fail-closed; operates
//! only on the public journal fields (no secret lanes). An empty `steps` REJECTS.
ChainResult VerifyChain(const std::vector<ChainStep>& steps,
                        const std::vector<uint32_t>& registered_path,
                        const SeedEndpoint& seed);

} // namespace QSAVE::seedproof::a4d

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_A4D_CHAIN_VERIFIER_H
