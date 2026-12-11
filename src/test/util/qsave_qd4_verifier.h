// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE QD4 — the TOP-LEVEL COMPOSITION VERIFIER (checks #1-#4 + the three #5
// PPIH bindings; the FULL recovery proof at native scope).
//
// The QD4 recovery statement is: "I know the wallet seed behind this authority
// registration, that seed controls THIS record's address key, and the authority
// I proved is the authority OF this specific record/leaf/transaction." This module
// is the FAIL-CLOSED AND over the PUBLIC journals of the three sub-proofs that make
// up that statement AND the RECORD-LAYER reconstruction that binds them to the
// on-chain record (the root of trust). The three sub-proofs are:
//
//   clause-1  AUTHORITY  (hkdf_air): Cx = COMMIT(HKDF(wallet_seed, leaf_context))
//             + the shared seed commitment C_seed = Poseidon([tag, len, seed lanes]).
//   clause-2  DERIVATION CHAIN (a4d):    the contiguous seed->leaf BIP32 path as
//             per-step C_k-bound segment proofs, ending on the leaf handoff leaf_ck.
//             The SAME shared C_seed is carried by the chain's FIRST (seed-bearing
//             master) step — chain.step[0].c_seed, journaled by the SAME ckd_air
//             hardened proof that carries that step's ck_parent, over its live b1
//             wallet-seed block. There is NO decoupled clause-2 seed input: the seed
//             is read FROM the chain, structurally forcing ONE seed.
//   leaf-bind LEAF BINDING   (leaf_binding): leaf_priv -> P2WPKH address, journaling
//             C_k(leaf_priv) — the in-circuit commitment the derivation chain binds.
//
// COMPOSITION HIERARCHY (this module MIRRORS how a4d_chain_verifier wraps
// a4c2::VerifyA4c2Link):  a4c2  ⊂  a4d  ⊂  THIS top-level.  VerifyQd4 CALLS
// a4d::VerifyChain for clause-2 exactly as a4d.cpp calls a4c2::VerifyA4c2Link
// inside its build helpers.
//
// ADDITIVE, READ-ONLY. This is a NEW module. It touches NO existing or frozen file:
// it reuses the existing sub-verifiers' PUBLIC results (a4d::VerifyChain,
// hkdfair/ckdair::SelfCheckCseedOverB1_TESTONLY, leafbinding::BuildLeafBinding +
// VerifyLeafBindingProgram, statement's DeriveAuthoritySecret/AuthorityCommitment
// ground truth) and does NOT modify a4d, a4c2, leaf_binding, ckd_air, hkdf_air,
// ec_complete_air, cseed_air, statement, or any frozen file (secp_air, stark/,
// commit_air) or verify.cpp.
//
// ==================== THE QD4 AND (checks #1-#4 + the #5 bindings) ===========
//
// VerifyQd4 is RECORD-DRIVEN: it takes the on-chain QD4 record (header_core,
// leaf_index, asset_descriptor, use_context — a Qd4Record) and RECONSTRUCTS the
// public record-layer values (asset_hash, leaf_context, use_authorization_message,
// and the locator's implied BIP32 path) via qd4_reconstruct, then binds the
// three sub-proofs to them. It returns a result whose `qd4_ok` is the FAIL-CLOSED
// AND of:
//
//   [#2] DERIVATION CHAIN VALID.  a4d::VerifyChain(steps, path, seed).chain_ok —
//        the per-step own verifications, every boundary C_k equality, the index
//        sequence + per-step kind, and both endpoints (seed anchor + leaf handoff).
//
//   clause-1 OWN-VERIFY.  the hkdf_air native check reproduced its journal
//        (Cx, C_seed, seed_len): the hkdf_air HKDF/Cx derivation trace (sha_check) AND
//        the shared C_seed gadget (rounds + live-wire input_bound + length_tie +
//        output_bound + cseed_matches_ref) all hold.
//
//   leaf-binding OWN-VERIFY.  the leaf-binding native check reproduced its journal
//        (C_k(leaf_priv), the P2WPKH address): own_check_ok (k*G point locked,
//        live-wire C_k, canonical serP, in-circuit RIPEMD-160).
//
//   [#1] SEED <-> AUTHORITY.  clause1.C_seed == chain.step[0].c_seed, BYTE-equal
//        (both == the shared C_seed bf9f6543..). This is the ANTI-SPLICE binding: the
//        seed the authority registration commits IS the seed the derivation chain
//        derives from. The chain seed is read FROM the chain's FIRST (seed-bearing
//        master) step — the SAME ckd_air hardened proof that carries that step's
//        ck_parent ALSO journals its C_seed over the live b1 wallet-seed block — so
//        there is ONE seed by construction, not a decoupled second one that could
//        disagree. (Belt-and-suspenders: seed_len(cl1) == seed_len(chain.step[0]).
//        REDUNDANT under Poseidon collision-resistance — seed_len is an absorbed lane
//        INSIDE C_seed, so equal C_seed already implies equal length; not
//        load-bearing.)
//
//   [#3] LEAF TIE.  a4d.leaf_ck == leaf_binding.C_k(leaf_priv), BYTE-equal (both ==
//        290c492a..). The chain's leaf IS the address's key: the derivation ends on
//        exactly the key the P2WPKH address commits.
//
//   [#4] ADDRESS.  leaf_binding's journaled P2WPKH witness program == the REGISTERED
//        address (the 20-byte v0 witness program; the scriptPubKey body 0x0014||prog
//        — a 1:1 bech32 encoding of the address). A tampered program/address REJECTS.
//
//   [#5(i)] RECORD LEAF-CONTEXT BIND.  hkdf_air proved authority over EXACTLY the
//        leaf_context the RECORD implies: clause1.leaf_context ==
//        ComputeLeafContext(header_core, leaf_index, ComputeAssetHash(asset_descriptor)),
//        reconstructed by VerifyQd4 from the record. leaf_context is the per-leaf
//        domain input of the authority-secret HKDF, so this pins hkdf_air's ctx to this
//        record's leaf/address rather than a free input — closing the leaf-swap gap
//        (Cx is derived from leaf_context, so binding leaf_context binds the authority
//        to this leaf). The asset_descriptor carries the leaf's exact scriptPubKey, so
//        the leaf-context is bound all the way to the address.
//
//   [#5(ii)] BINDING32 == USE-AUTHORIZATION MESSAGE.  clause1.binding32 (hkdf_air's
//        32-byte Fiat-Shamir binding slot) == ComputeUseAuthorizationMessage(use_context),
//        reconstructed by VerifyQd4. hkdf_air treats binding32 as OPAQUE — nothing inside
//        hkdf_air constrains it — so the COMPOSITION VERIFIER is the SOLE place that can
//        bind it, and this assertion IS that bind. use_authorization_message commits
//        action, record_hash, asset_hash, destination, nonce and policy_id, so
//        pinning binding32 to it makes the proven authority specific to THIS
//        transaction: a different nonce (anti-replay), a different asset_hash/
//        record_hash (anti-leaf-swap), or a different destination (anti-redirect) all
//        change use_authorization_message and REJECT.
//
//   [#5(iii)] PATH <-> LOCATOR.  the HD locator (header_core bytes [8..15], a
//        big-endian u64: family|account|change|item_index|revision) decodes to an
//        implied BIP32 path (family 2 -> m/84'/coin'/account'/change/item_index), and
//        that path == the REGISTERED (chain-derived) path VerifyQd4 hands a4d. A
//        locator naming a different family/account/branch/index than the derivation
//        chain realized REJECTS. The record's public locator and the private
//        derivation are thereby forced to agree.
//
//   qd4_ok = [#2] && clause-1 own && leaf own && [#1] && [#3] && [#4] && [#5(i)] &&
//   [#5(ii)] && [#5(iii)]. Deterministic, fail-closed: any false sub-verdict, an empty
//   chain, a short/absent registered address, a record whose reconstructed leaf_context/
//   use-authorization/locator-path does not match, or a malformed use_context REJECTS
//   the whole composition. All-or-nothing.
//
// ================================ HONEST SCOPE ==============================
//
// #5 IS NOW DISCHARGED AT NATIVE SCOPE (record-driven). The composition binds the
// three sub-proofs to the on-chain record: leaf_context, use_authorization_message
// and the locator-path are all reconstructed from the record and asserted equal
// to what the sub-proofs consumed. binding32 is NO LONGER an opaque fixture — it is
// BOUND to the reconstructed use_authorization_message (and, transitively, the
// nonce/asset_hash/destination roles that message carries); the earlier "binding32
// MUST NOT be read as bound" caveat is OBSOLETE, superseded by [#5(ii)].
//
//   DEFERRED TO THE STARK-PROVE PASS (not a native blocker; same posture as a4c2/a4d):
//     * PER-VK DISPATCH. Each sub-proof verified against its OWN verification key
//       (one VK per circuit). The native stand-in HERE is kind + shape identity
//       (as in a4c2's [#6] and a4d's per-step kind), plus each sub-check's own
//       native reproduction of its journal. The full per-VK dispatch + the STARK
//       round-trip (trace/boundary/FRI, DEEP composition) land with the prove pass.
//
// SEED-SOUNDNESS (clause2<->chain binding now CLOSED). #1's C_seed equality is a
// REAL anti-splice binding at native scope, and it now binds the AUTHORITY seed to
// the CHAIN's seed directly: clause-1 journals C_seed over hkdf_air's extract-inner
// HMAC seed block, and the OTHER side of the equality is read FROM the chain — the
// chain's FIRST (seed-bearing master) step carries chain.step[0].c_seed, journaled
// by the SAME ckd_air hardened proof that carries that step's ck_parent, over its
// live b1 wallet-seed block, input-bound to the seed message words. So equal C_seed
// => equal seed by Poseidon collision-resistance, over the SAME seed the derivation
// chain consumes — there is no longer a DECOUPLED clause-2 seed that could be a
// different seed from the chain's. (Earlier caveat REMOVED: a separate Clause2Journal
// took wallet_seed as its OWN private witness, so #1 proved clause1==clause2 but NOT
// clause2==chain; reading the seed from chain.step[0] eliminates that decoupling.)
// What #1 does NOT cover is the leaf coupling — that is #5's job (above), NOW
// discharged at native scope: [#5(i)] binds hkdf_air's leaf_context to the record's
// leaf/address and [#5(ii)] binds binding32 to the record's use-authorization
// message, so the authority proven is the authority OF this record's leaf and
// transaction, not merely of the shared seed.
//
// ================================ BLINDING =================================
//
// BLINDING: NOT NEEDED in this module. VerifyQd4 reads PUBLIC journal
// fields only (C_seed, C_k, leaf_ck, Cx, the witness program) — it introduces NO
// new SECRET witness lanes. (The Build* helpers run the existing sub-checks whose
// per-clause secret lanes — seed, leaf_priv, HKDF/CKD intermediates — are masked
// INSIDE those AIRs at their own prove pass; nothing new is added here.)

#ifndef BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_QD4_VERIFIER_H
#define BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_QD4_VERIFIER_H

#include <test/util/qsave_a4d_chain_verifier.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace QSAVE::seedproof::qd4 {

//! clause-1 (authority, hkdf_air) PUBLIC journal + own-verify verdict. Built by
//! BuildClause1Journal, which runs the existing hkdf_air native check. Carries no
//! secret witness.
struct Clause1Journal {
    bool own_ok{false};                          //!< hkdf_air native own-verify reproduced its journal (HKDF/Cx trace + shared C_seed gadget)
    std::array<unsigned char, 32> c_seed{};      //!< journaled C_seed (== the shared bf9f6543.. for TV1)
    uint32_t seed_len{0};                        //!< journaled seed length
    std::array<unsigned char, 32> cx{};          //!< journaled authority commitment Cx (derived from leaf_context; bound to the leaf via [#5(i)])
    uint32_t ctx_len{0};                         //!< leaf_context length
    std::vector<unsigned char> leaf_context{};   //!< the leaf_context bytes hkdf_air proved authority over — CARRIED so [#5(i)] can bind it == the reconstructed ComputeLeafContext(record)
    std::array<unsigned char, 32> binding32{};   //!< the 32-byte PPIH/Fiat-Shamir binding hkdf_air is bound to — CARRIED so [#5(ii)] can bind it == the reconstructed use_authorization_message (hkdf_air treats it opaque; the composition binds it)
};

//! NOTE: there is NO Clause2Journal any more. The shared C_seed the derivation chain
//! commits is carried by the chain's FIRST (seed-bearing master) step as
//! chain.step[0].c_seed (see a4d::ChainStep), journaled by the SAME ckd_air hardened
//! proof that carries that step's ck_parent. VerifyQd4 reads the chain seed FROM the
//! chain — a decoupled second seed input would let clause-2 disagree with the chain
//! (the gap #1 now closes structurally).

//! leaf-binding PUBLIC journal + own-verify verdict. Built by BuildLeafJournal,
//! which runs the existing leaf_binding native check. Carries no secret witness.
struct LeafJournal {
    bool own_ok{false};                          //!< leaf-binding native own-verify reproduced its journal
    std::array<unsigned char, 32> c_k{};         //!< journaled C_k(leaf_priv) (== the leaf handoff 290c492a..)
    std::array<unsigned char, 20> program{};     //!< journaled P2WPKH 20-byte v0 witness program (== the address)
    std::array<unsigned char, 22> script_pubkey{}; //!< journaled scriptPubKey (0x0014 || program)
};

//! Build the clause-1 journal by running the EXISTING hkdf_air native check
//! (hkdfair::SelfCheckCseedOverB1_TESTONLY) for `wallet_seed`/`leaf_context`/
//! `binding32`: own_ok iff the hkdf_air HKDF/Cx trace (sha_check) AND the shared C_seed
//! gadget (rounds + live-wire input_bound + length_tie + output_bound +
//! cseed_matches_ref) all held. c_seed/seed_len are the journal; cx is the ground
//! truth (statement AuthorityCommitment(DeriveAuthoritySecret(...)), the value the
//! hkdf_air trace pins). The `leaf_context` and `binding32` INPUTS are also stored in the
//! journal (carried, not otherwise gated by hkdf_air) so the composition's [#5(i)] and
//! [#5(ii)] can bind them to the reconstructed record values. Fail-closed. Secret
//! scratch is cleansed.
Clause1Journal BuildClause1Journal(std::span<const unsigned char> wallet_seed,
                                   std::span<const unsigned char> leaf_context,
                                   std::span<const unsigned char> binding32);

//! The on-chain QD4 record inputs that DRIVE the composition (the ROOT OF TRUST):
//! the record prefix header_core (carries network_id at byte 5 and the
//! locator at bytes [8..15]), the leaf_index, the canonical asset_descriptor
//! (carrying the leaf's exact scriptPubKey) and the recovery/migration
//! use_context. VerifyQd4 reconstructs asset_hash, leaf_context,
//! use_authorization_message and the locator-implied BIP32 path from THESE and binds
//! hkdf_air + the derivation chain to them ([#5]). No secret material.
struct Qd4Record {
    std::array<unsigned char, qd4recon::HEADER_CORE_SIZE> header_core{}; //!< record prefix (16 bytes)
    uint32_t leaf_index{0};                                             //!< the protected leaf's index within the record
    qd4recon::AssetDescriptor asset_descriptor{};                      //!< canonical asset (chain/network/family/path/scriptPubKey)
    qd4recon::UseContext use_context{};                                //!< recovery/migration use context
};

//! Build the leaf-binding journal by running the EXISTING leaf_binding native check
//! (leafbinding::BuildLeafBinding) for `leaf_priv32` (`nbits`-bit ladder): own_ok ==
//! the segment's own_check_ok; c_k/program/script_pubkey are the journal. Fail-closed.
LeafJournal BuildLeafJournal(std::span<const unsigned char> leaf_priv32, uint32_t nbits);

//! Outcome of the QD4 composition. `qd4_ok` is the FAIL-CLOSED AND of the nine.
struct Qd4Result {
    bool chain_ok{false};          //!< [#2] a4d::VerifyChain chain_ok (per-step own, boundaries, index/kind, endpoints)
    bool clause1_ok{false};        //!< clause-1 hkdf_air own-verify (HKDF/Cx trace + shared C_seed gadget)
    bool leaf_ok{false};           //!< leaf-binding own-verify
    bool seed_authority_ok{false}; //!< [#1] clause1.C_seed == chain.step[0].c_seed (+ redundant seed_len tie)
    bool leaf_tie_ok{false};       //!< [#3] chain.leaf_ck == leaf.C_k(leaf_priv), byte-equal
    bool address_ok{false};        //!< [#4] leaf program == registered address AND canonical P2WPKH header
    bool record_leaf_ctx_ok{false};//!< [#5(i)] clause1.leaf_context == reconstructed ComputeLeafContext(record) (record-bound hkdf_air ctx)
    bool binding32_bound_ok{false};//!< [#5(ii)] clause1.binding32 == reconstructed use_authorization_message (use_context well-formed AND equal)
    bool path_locator_ok{false};   //!< [#5(iii)] the locator's implied BIP32 path == registered_path

    // journaled handoffs / reconstructed values (diagnostics; only meaningful when the corresponding sub-verdict held):
    std::array<unsigned char, 32> shared_c_seed{};   //!< the agreed C_seed (clause1 == chain.step[0])
    std::array<unsigned char, 32> leaf_ck{};         //!< the agreed leaf key commitment (chain == leaf)
    std::array<unsigned char, 32> rec_leaf_context{};//!< reconstructed leaf_context from the record ([#5(i)] target)
    std::array<unsigned char, 32> rec_use_auth{};    //!< reconstructed use_authorization_message from the record ([#5(ii)] target)

    bool qd4_ok{false};            //!< the composition AND — deterministic, fail-closed
};

//! The TOP-LEVEL QD4 COMPOSITION VERIFIER (checks #1-#4 + the three #5 bindings —
//! the full recovery proof at native scope). `chain_steps`/`registered_path`/`seed`
//! are the clause-2 derivation inputs (VerifyQd4 CALLS a4d::VerifyChain on them for
//! [#2]); `clause1`/`leaf` are the PUBLIC journals of the other sub-proofs;
//! `registered_address20` is the registered P2WPKH 20-byte witness program the leaf
//! must realize ([#4]); `record` is the on-chain QD4 record that DRIVES the
//! composition — VerifyQd4 reconstructs leaf_context, use_authorization_message and
//! the locator-path from it and binds the sub-proofs to them ([#5(i)]/[#5(ii)]/
//! [#5(iii)]). The clause-2 seed is NOT a separate input — VerifyQd4 reads it FROM
//! chain_steps.front().c_seed (the seed-bearing master step's C_seed) for the
//! seed<->authority bind ([#1]). Runs the nine checks; `qd4_ok` iff all hold.
//! Deterministic, fail-closed; operates only on public journal + record fields (no
//! secret lanes). An empty chain, a non-20-byte registered address, a record whose
//! reconstructed leaf_context/use-authorization/locator-path does not match, or a
//! malformed use_context REJECTS.
Qd4Result VerifyQd4(const std::vector<a4d::ChainStep>& chain_steps,
                    const std::vector<uint32_t>& registered_path,
                    const a4d::SeedEndpoint& seed,
                    const Clause1Journal& clause1,
                    const LeafJournal& leaf,
                    std::span<const unsigned char> registered_address20,
                    const Qd4Record& record);

// ============================================================================
// MONOLITHIC END-TO-END (LEAF HANDOFF) — CLOSES the seed->address QD4
// recovery statement with EVERY boundary an IN-CIRCUIT REGISTER-EQUALITY.
//
// This composes the 5-step MONOLITHIC composite (ckd_air::
// SelfCheckMonolithic5StepFull_TESTONLY — the whole m/84'/0'/0'/0/0 path folded into
// ONE composite with all FOUR inter-step chain boundaries enforced as in-circuit
// register-equalities + the step0 C_seed anti-splice) with the leaf-binding (leaf_priv
// -> P2WPKH address) and enforces the FIFTH boundary — the LEAF-HANDOFF (step4 ->
// leaf-binding) — as an IN-CIRCUIT REGISTER-EQUALITY too:
//
//   leaf_binding.leaf_input_lanes  ==  composite.step4_child_input_lanes
//   (pack8_BE(leaf key), input-bound     (pack8_BE(COL_C2_KI @ S2_ROW_CHILD),
//    to the k*G ladder by ck_input_bound)  tied to the live register by s4_child_bound)
//
// Both sides are pack8_BE of a 32-byte key, so it is a STRAIGHT 8-lane equality (no
// cross-layout remap). This REPLACES the C_k VALUE leaf-tie (a4d chain.leaf_ck ==
// leaf.c_k) with a collision-immune register-equality, consistent with the four chain
// boundaries. ADDITIVE, ZERO new constraint in any existing AIR: both lane sets are the
// existing C_k gadget's OWN already-in-circuit, already-input-bound input_lanes, merely
// SURFACED. NATIVE-CheckTrace fast-loop only (no STARK round-trip).
// ============================================================================

//! Outcome of the MONOLITHIC end-to-end seed->address statement. `end_to_end_ok` is the
//! FAIL-CLOSED AND: the 5-step composite is native-green (four in-circuit boundaries +
//! C_seed), the leaf-binding own-verifies, the leaf-handoff register-equality holds, and
//! the leaf's P2WPKH program == the registered address. Carries no secret witness.
struct Qd4MonoEndToEndResult {
    bool built{false};                   //!< the 5-step composite AND the leaf-binding both built
    bool composite_ok{false};            //!< the 5-step native composite is native-green (four in-circuit chain boundaries + step0 C_seed)
    bool leaf_own_ok{false};             //!< leaf-binding own-verify (k*G point locked, live-wire C_k, canonical serP, in-circuit RIPEMD-160)
    bool leaf_ck_input_bound{false};     //!< leaf C_k gadget row-0 lanes input-bound to the k*G ladder (KG_COL_SBL_final) — makes leaf_input_lanes a genuine REGISTER
    bool leaf_handoff_in_circuit{false}; //!< THE FIFTH BOUNDARY: leaf_input_lanes == step4_child_input_lanes (in-circuit 8-lane register-equality)
    bool address_ok{false};              //!< leaf P2WPKH program == the registered 20-byte v0 witness program (canonical 0x0014 header)
    bool end_to_end_ok{false};           //!< composite_ok && leaf_own_ok && leaf_handoff_in_circuit && address_ok — the CLOSED seed->address recovery statement
    // measurement-only diagnostics (the values, NOT the enforcers)
    std::array<unsigned char, 32> leaf_priv{}; //!< the leaf-binding's leaf key (== the wallet leaf 8d98d2f7.. on the honest path)
    std::array<unsigned char, 32> leaf_ck{};   //!< C_k(leaf) (== 58ffae3f.. on the honest path)
    std::array<unsigned char, 20> program{};   //!< the leaf's P2WPKH witness program (== the registered address program)
};

//! TEST-ONLY FAST DEBUG LOOP (native, no STARK) — the MONOLITHIC end-to-end seed->address
//! statement. Runs ckd_air::SelfCheckMonolithic5StepFull_TESTONLY over the wallet path
//! (wallet_seed/binding32 at index0; the witnessed parents k_parN/c_parN at index1..4),
//! runs leafbinding::BuildLeafBinding(leaf_priv32, nbits) for the leaf/address, and enforces
//! the leaf-handoff register-equality (leaf's surfaced leaf_input_lanes == the composite's
//! step4_child_input_lanes) plus the P2WPKH address match against registered_program20.
//! `end_to_end_ok` requires ALL of it. Fail-closed. HONEST path: pass leaf_priv32 == the
//! derived wallet leaf (== the composite's step4 child); the register-equality holds and the
//! statement reaches the registered address.
Qd4MonoEndToEndResult VerifyQd4MonolithicEndToEnd_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    std::span<const unsigned char> leaf_priv32, uint32_t nbits,
    std::span<const unsigned char> registered_program20);

//! TEST-ONLY LEAF-HANDOFF SPLICE negative (SOUNDNESS-CRITICAL; the leaf analog of the
//! chain-boundary splice negatives). Confirms the honest end-to-end statement is green
//! (leaf_priv32 == honest_leaf_priv32), then rebuilds the leaf-binding over a DECOUPLED
//! leaf key (decoupled_leaf_priv32 — a real, self-consistent DIFFERENT leaf: valid k*G,
//! valid address, own-verify still passes) and checks the leaf-handoff register-equality
//! REJECTS in ISOLATION: the 5-step composite stays native-green AND the decoupled leaf
//! own-verifies, but leaf_input_lanes != step4_child_input_lanes, so ONLY the handoff (and
//! hence end_to_end_ok) fails. Returns true iff BOTH the honest green and the isolated
//! rejection hold. decoupled_leaf_priv32 must be a valid <n scalar != the honest leaf.
bool Qd4MonolithicLeafHandoffSpliceRejected_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    std::span<const unsigned char> honest_leaf_priv32,
    std::span<const unsigned char> decoupled_leaf_priv32, uint32_t nbits,
    std::span<const unsigned char> registered_program20);

} // namespace QSAVE::seedproof::qd4

#endif // BITCOIN_CONSENSUS_QSAVE_SEEDPROOF_QD4_VERIFIER_H
