// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

#include <test/util/qsave_qd4_verifier.h>

#include <test/util/qsave_a4d_chain_verifier.h>
#include <test/util/qsave_ckd_air.h>
#include <test/util/qsave_hkdf_air.h>
#include <test/util/qsave_leaf_binding.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/statement.h>

#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>

namespace QSAVE::seedproof::qd4 {

using QSAVE::seedproof::AuthorityCommitment;
using QSAVE::seedproof::DeriveAuthoritySecret;
using QSAVE::seedproof::leafbinding::BuildLeafBinding;
using QSAVE::seedproof::leafbinding::LeafBindingResult;
using QSAVE::seedproof::ckdair::Monolithic5StepResult;
using QSAVE::seedproof::ckdair::SelfCheckMonolithic5StepFull_TESTONLY;

Clause1Journal BuildClause1Journal(std::span<const unsigned char> wallet_seed,
                                   std::span<const unsigned char> leaf_context,
                                   std::span<const unsigned char> binding32)
{
    Clause1Journal j;

    // The EXISTING clause-1 hkdf_air native check (read-only reuse): builds the hkdf_air
    // authority-derivation trace (its sha_check reproduces the HKDF/Cx derivation,
    // whose boundary pins the output to fp4(Cx)) AND the shared C_seed gadget over
    // the LIVE b1 seed block. Journals C_seed + seed_len.
    const hkdfair::CseedB1Result r =
        hkdfair::SelfCheckCseedOverB1_TESTONLY(wallet_seed, leaf_context, binding32);

    j.c_seed = r.cseed;
    j.seed_len = r.seed_len;
    j.ctx_len = static_cast<uint32_t>(leaf_context.size());

    // CARRY the per-leaf INPUTS for the composition's #5 bindings (hkdf_air does not gate
    // them itself): leaf_context is the ctx hkdf_air's authority-secret HKDF consumed
    // ([#5(i)] binds it == the reconstructed record leaf_context); binding32 is hkdf_air's
    // opaque Fiat-Shamir slot ([#5(ii)] binds it == the reconstructed
    // use_authorization_message). Neither is a new hkdf_air output — both are inputs stored
    // for the composition to check.
    j.leaf_context.assign(leaf_context.begin(), leaf_context.end());
    if (binding32.size() == 32) {
        std::copy(binding32.begin(), binding32.end(), j.binding32.begin());
    }

    // own_ok: the hkdf_air HKDF/Cx trace (sha_check) reproduced its journal AND the shared
    // C_seed gadget's rounds / live-wire seed binding / length tie / output boundary /
    // ground truth all held. Fail-closed.
    //
    // NATIVE CROSS-CHECK (CLAUSE-1 SIDE) — `r.cseed_matches_ref` in the AND
    // below is a VERIFIER-SIDE NATIVE RECOMPUTE (hkdf_air's SelfCheckCseedOverB1 calls
    // ComputeCseed(wallet_seed) over the SECRET seed and byte-compares the journal). It
    // is SUBSUMED IN-CIRCUIT by the shared C_seed gadget's four in-circuit terms already
    // ANDed here — `r.rounds_ok` (the Poseidon sponge holds), `r.input_bound` (the
    // LIVE-WIRE binding of the seed lanes to hkdf_air's OWN b1 seed register at row 143,
    // the extract-inner HMAC seed block), `r.length_tie` (Fp(seed_len) tied to b1's
    // sha-pad length word M15) and `r.output_bound` (STATE[0..3] == fp4(journal C_seed)).
    // Those four PROVE journal C_seed == Poseidon over the REAL b1 seed the derivation
    // consumes; the native cross-check adds nothing they do not already enforce. The
    // decoupled-C_seed negative (qsave_qd4_verifier_tests a4d.. / hkdfair::
    // CseedWrongSeedRejected_TESTONLY) proves the LIVE-WIRE `input_bound`, NOT
    // `cseed_matches_ref`, is what rejects a self-consistent decoupled seed. It is
    // kept at native scope as a free belt-and-suspenders check. It cannot be part of
    // a blinded proof: once the seed is masked ComputeCseed can no longer be
    // recomputed, and the in-circuit terms are the SOLE enforcer.
    j.own_ok = r.built && r.sha_check_passed && r.rounds_ok && r.input_bound &&
               r.length_tie && r.output_bound && r.cseed_matches_ref;

    // Cx (CARRIED for check #5, NOT gated in #1-#4): the ground-truth value the hkdf_air
    // trace pins, via the FROZEN statement.cpp reference (the same DeriveAuthoritySecret/
    // AuthorityCommitment the hkdf_air AIR is locked to). Secret authority_secret scratch is
    // cleansed before return.
    unsigned char secret[32] = {0};
    unsigned char cx[32] = {0};
    DeriveAuthoritySecret(wallet_seed, leaf_context, secret);
    AuthorityCommitment(secret, cx);
    std::copy(std::begin(cx), std::end(cx), j.cx.begin());
    memory_cleanse(secret, sizeof(secret));

    return j;
}

LeafJournal BuildLeafJournal(std::span<const unsigned char> leaf_priv32, uint32_t nbits)
{
    LeafJournal j;

    // The EXISTING leaf-binding native check (read-only reuse): leaf_priv -> P_leaf ->
    // serP -> HASH160 -> P2WPKH, journaling C_k(leaf_priv) via the live-wire Poseidon
    // gadget.
    const LeafBindingResult seg = BuildLeafBinding(leaf_priv32, nbits);

    j.own_ok = seg.built && seg.own_check_ok;
    j.c_k = seg.ck;
    j.program = seg.hash160;
    j.script_pubkey = seg.script_pubkey;
    return j;
}

Qd4Result VerifyQd4(const std::vector<a4d::ChainStep>& chain_steps,
                    const std::vector<uint32_t>& registered_path,
                    const a4d::SeedEndpoint& seed,
                    const Clause1Journal& clause1,
                    const LeafJournal& leaf,
                    std::span<const unsigned char> registered_address20,
                    const Qd4Record& record)
{
    Qd4Result out;

    // [#2] DERIVATION CHAIN VALID — CALL the existing a4d chain verifier (this module
    // wraps a4d::VerifyChain exactly as a4d wraps a4c2::VerifyA4c2Link). An empty
    // chain REJECTS inside VerifyChain.
    const a4d::ChainResult chain = a4d::VerifyChain(chain_steps, registered_path, seed);
    out.chain_ok = chain.chain_ok;
    out.leaf_ck = chain.leaf_ck;

    // clause-1 hkdf_air own-verify and leaf-binding own-verify (public verdicts).
    out.clause1_ok = clause1.own_ok;
    out.leaf_ok = leaf.own_ok;

    // [#1] SEED <-> AUTHORITY: clause1.C_seed == the CHAIN's step[0] c_seed (the
    // seed-bearing master step's C_seed), byte-equal (both == the shared C_seed).
    // Reading the chain seed FROM the chain's FIRST step — the SAME ckd_air hardened
    // proof that carries that step's ck_parent ALSO journals its C_seed over the live
    // b1 wallet-seed block — binds authority-seed == chain-seed structurally: there is
    // no decoupled clause-2 seed that could disagree with the chain. An empty chain
    // leaves chain_c_seed all-zero (fail-closed: honest clause1.c_seed is non-zero),
    // and [#2] already REJECTS an empty chain. Belt-and-suspenders seed_len tie is
    // REDUNDANT under Poseidon-CR (seed_len is a lane inside C_seed) — asserted, not
    // load-bearing.
    std::array<unsigned char, 32> chain_c_seed{};
    uint32_t chain_seed_len = 0;
    if (!chain_steps.empty()) {
        chain_c_seed = chain_steps.front().c_seed;
        chain_seed_len = chain_steps.front().seed_len;
    }
    const bool cseed_equal = (clause1.c_seed == chain_c_seed);
    const bool seed_len_equal = (clause1.seed_len == chain_seed_len);
    out.seed_authority_ok = cseed_equal && seed_len_equal;
    if (cseed_equal) out.shared_c_seed = clause1.c_seed;

    // [#3] LEAF TIE: the chain's leaf handoff IS the address's key commitment.
    out.leaf_tie_ok = (chain.leaf_ck == leaf.c_k);

    // [#4] ADDRESS: the leaf's journaled P2WPKH witness program == the REGISTERED
    // address, AND the scriptPubKey is the canonical v0 P2WPKH header (0x0014||prog).
    bool address_ok = (registered_address20.size() == 20) &&
                      leaf.script_pubkey[0] == 0x00 && leaf.script_pubkey[1] == 0x14;
    if (address_ok) {
        for (int i = 0; i < 20; ++i) {
            if (leaf.program[i] != registered_address20[i]) { address_ok = false; break; }
            if (leaf.script_pubkey[2 + i] != registered_address20[i]) { address_ok = false; break; }
        }
    }
    out.address_ok = address_ok;

    // ===== [#5] PPIH BINDINGS — RECORD-DRIVEN (the on-chain record is the root of
    // trust). Reconstruct the record-layer public values from the canonical record
    // via qd4_reconstruct, then bind the sub-proofs to them. =====
    const auto asset_hash = qd4recon::ComputeAssetHash(record.asset_descriptor);
    const auto leaf_ctx_rec =
        qd4recon::ComputeLeafContext(record.header_core, record.leaf_index, asset_hash);
    const auto use_auth_rec = qd4recon::ComputeUseAuthorizationMessage(record.use_context);
    out.rec_leaf_context = leaf_ctx_rec;
    out.rec_use_auth = use_auth_rec;

    // [#5(i)] hkdf_air.ctx == record leaf_context. hkdf_air proved authority over EXACTLY the
    // leaf_context the record implies (the per-leaf domain input of the authority
    // secret HKDF, and Cx is derived from it) — so the authority is bound to THIS
    // record's leaf/address, not a free input. The asset_descriptor carries the leaf's
    // exact scriptPubKey, so leaf_context is bound all the way to the address.
    out.record_leaf_ctx_ok =
        (clause1.leaf_context.size() == leaf_ctx_rec.size()) &&
        std::equal(clause1.leaf_context.begin(), clause1.leaf_context.end(),
                   leaf_ctx_rec.begin());

    // [#5(ii)] binding32 == use_authorization_message. hkdf_air treats binding32 as an
    // OPAQUE Fiat-Shamir input, so the COMPOSITION is the SOLE place that can bind it;
    // this assertion IS that bind. use_authorization_message commits action,
    // record_hash, asset_hash, destination, nonce and policy_id, so a different
    // nonce (anti-replay), asset_hash/record_hash (anti-leaf-swap) or destination
    // (anti-redirect) changes the message and REJECTS. Also require the use_context to
    // be well-formed — a malformed context REJECTS fail-closed.
    out.binding32_bound_ok = qd4recon::ValidateUseContext(record.use_context) &&
                             (clause1.binding32 == use_auth_rec);

    // [#5(iii)] path <-> locator. The HD locator (header_core bytes [8..15], a
    // big-endian u64) decodes to the implied BIP32 path; it must EQUAL the registered
    // (chain-derived) path a4d verified. A locator naming a different family/account/
    // branch/index than the derivation realized REJECTS. Fail-closed on a short
    // header_core or a reserved/unknown source_family.
    std::vector<uint32_t> implied_path;
    const bool locator_ok = qd4recon::HeaderCoreToBip32Path(record.header_core, implied_path);
    out.path_locator_ok = locator_ok && (implied_path == registered_path);

    // ===== GATE #5 IS PUBLIC-RECORD-DRIVEN =====
    // The three reconstructions above (asset_hash, leaf_ctx_rec, use_auth_rec) and the
    // locator decode are PURE FUNCTIONS OF THE PUBLIC on-chain record (asset_descriptor,
    // header_core, leaf_index, use_context). They carry NO secret, so at the STARK-prove
    // pass they need NO blinding and NO in-circuit reconstruct gadget — the verifier
    // recomputes them from the public record. Gate #5 is already LOAD-BEARING at native
    // scope via the negatives in the tests (a wrong leaf_context REJECTS #5(i); a different
    // nonce (anti-replay) / asset_hash|record_hash (anti-leaf-swap) / destination
    // (anti-redirect) changes use_authorization_message and REJECTS #5(ii); a mismatched
    // locator REJECTS #5(iii)). Natively there is NO divergence to close: leaf_context is
    // the SAME variable fed to DeriveAuthoritySecret AND stored in clause1 AND compared
    // here — nothing to constrain in-circuit. Unlike C_seed/C_k, there is no secret
    // recompute to move in-circuit.
    //
    // PUBLIC-INPUT CONSISTENCY AT THE STARK-PROVE PASS (not an in-circuit live-wire): gate #5 is
    // the anti-leaf-swap tie (prove-authority-for-A, recover-B). THE HOLE to avoid: hkdf_air's STARK
    // commits to public input X, while gate #5 compares a SEPARATE value Y to
    // reconstruction(record); if X != Y is allowed, an attacker proves authority over
    // X (=leaf A) but the composite "recovers" Y (=leaf B). So the SINGLE-SOURCE requirement
    // is TWO-PART: (A) the leaf_context/binding32 that gate #5 ties to reconstruction MUST be
    // hkdf_air's ACTUAL STARK-COMMITTED public input — NOT a separately-carried journal field that
    // could diverge from what hkdf_air's proof used; AND (B) that value == reconstruction(record).
    // CLEANEST REALIZATION (recommended — closes the hole BY CONSTRUCTION): SUPPLY
    // CLEANEST REALIZATION (closes the hole BY CONSTRUCTION): SUPPLY
    // hkdf_air's proof is verified against the reconstruction, there is no free public input, and
    // nothing can diverge. (The alternative — verify hkdf_air against its claimed public input then
    // check == reconstruction — is sound ONLY if the checked value is genuinely hkdf_air's
    // committed input; direct-supply is safer.) This is CHEAPER than the secret C_seed/C_k
    // bindings (no live-wire, no in-circuit secret constraint) but EQUALLY load-bearing: a
    // composed prover must NOT skip it, and the negative — hkdf_air committed to a public input != the
    // reconstruction(record) → the composite REJECTS — MUST be exercised at the public-input-
    // SUPPLY level.

    // qd4_ok = FAIL-CLOSED AND of the nine. All-or-nothing.
    out.qd4_ok = out.chain_ok && out.clause1_ok && out.leaf_ok &&
                 out.seed_authority_ok && out.leaf_tie_ok && out.address_ok &&
                 out.record_leaf_ctx_ok && out.binding32_bound_ok && out.path_locator_ok;
    return out;
}

// ============================================================================
// MONOLITHIC END-TO-END (LEAF HANDOFF) — the CLOSED seed->address statement.
// ============================================================================
namespace {

//! THE LEAF-HANDOFF REGISTER-EQUALITY: the 8 pack8_BE leaf-key lanes == the 8 pack8_BE
//! step4 child-key lanes, lane-by-lane. Both are the EXISTING C_k gadget's OWN input_lanes
//! (leaf side: input-bound to the k*G ladder's KG_COL_SBL_final; step4 side: tied to the
//! LIVE COL_C2_KI register), so an all-lanes-equal result means the two IN-CIRCUIT key
//! registers hold the SAME 256-bit scalar — the derivation's leaf IS the address's key. A
//! single differing lane REJECTS. Straight compare (both are pack8_BE) — no cross-layout
//! remap. This is the fifth boundary, collision-immune, consistent with the four chain
//! boundaries; it REPLACES the C_k VALUE leaf-tie.
bool LeafHandoffRegEqual(const std::array<stark::Fp, 8>& leaf_lanes,
                         const std::array<stark::Fp, 8>& step4_lanes)
{
    for (uint32_t i = 0; i < 8; ++i)
        if (leaf_lanes[i] != step4_lanes[i]) return false;
    return true;
}

} // namespace

Qd4MonoEndToEndResult VerifyQd4MonolithicEndToEnd_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    std::span<const unsigned char> leaf_priv32, uint32_t nbits,
    std::span<const unsigned char> registered_program20)
{
    Qd4MonoEndToEndResult out;

    // (1) The 5-step MONOLITHIC composite: the whole m/84'/0'/0'/0/0 path folded
    //     into ONE composite, all FOUR inter-step chain boundaries enforced as in-circuit
    //     register-equalities + the step0 C_seed anti-splice. Surfaces step4's child key
    //     register lanes (pack8_BE(COL_C2_KI), tied to the live register by s4_child_bound,
    //     which composite_ok ANDs in).
    const Monolithic5StepResult mono = SelfCheckMonolithic5StepFull_TESTONLY(
        wallet_seed, binding32, index0, k_par1_32, c_par1_32, index1,
        k_par2_32, c_par2_32, index2, k_par3_32, c_par3_32, index3,
        k_par4_32, c_par4_32, index4);

    // (2) The leaf-binding: leaf_priv -> P2WPKH address, journaling C_k(leaf) via the
    //     live-wire gadget AND surfacing the leaf-key register lanes (pack8_BE(leaf key),
    //     input-bound to the k*G ladder by ck_input_bound).
    const LeafBindingResult leaf = BuildLeafBinding(leaf_priv32, nbits);

    out.built = mono.built && leaf.built;
    out.composite_ok = mono.composite_ok;
    out.leaf_own_ok = leaf.built && leaf.own_check_ok;
    out.leaf_ck_input_bound = leaf.ck_input_bound;
    if (leaf_priv32.size() == 32) std::copy(leaf_priv32.begin(), leaf_priv32.end(), out.leaf_priv.begin());
    out.leaf_ck = leaf.ck;
    out.program = leaf.hash160;

    // (3) THE FIFTH BOUNDARY — the LEAF-HANDOFF as an IN-CIRCUIT REGISTER-EQUALITY. The
    //     leaf lanes are input-bound to the k*G ladder (leaf.ck_input_bound, in leaf_own_ok);
    //     step4's lanes are tied to COL_C2_KI (mono s4_child_bound, in composite_ok). So equal
    //     lanes => equal in-circuit key register => the chain's leaf IS the address's key.
    out.leaf_handoff_in_circuit = out.built &&
        LeafHandoffRegEqual(leaf.leaf_input_lanes, mono.step4_child_input_lanes);

    // (4) ADDRESS: the leaf's P2WPKH witness program == the registered 20-byte program (and
    //     the canonical v0 header 0x0014). The end-to-end statement REACHES the address.
    bool address_ok = (registered_program20.size() == 20) &&
                      leaf.script_pubkey[0] == 0x00 && leaf.script_pubkey[1] == 0x14;
    if (address_ok) {
        for (int i = 0; i < 20; ++i) {
            if (leaf.hash160[i] != registered_program20[i]) { address_ok = false; break; }
        }
    }
    out.address_ok = address_ok;

    // The CLOSED seed->address statement: EVERY boundary in-circuit (four chain register-
    // equalities inside composite_ok + the leaf-handoff register-equality), the leaf own-
    // verifies (with its lanes input-bound to the ladder), and the leaf is the registered
    // address. FAIL-CLOSED AND.
    out.end_to_end_ok = out.composite_ok && out.leaf_own_ok && out.leaf_ck_input_bound &&
                        out.leaf_handoff_in_circuit && out.address_ok;
    return out;
}

bool Qd4MonolithicLeafHandoffSpliceRejected_TESTONLY(
    std::span<const unsigned char> wallet_seed, std::span<const unsigned char> binding32, uint32_t index0,
    std::span<const unsigned char> k_par1_32, std::span<const unsigned char> c_par1_32, uint32_t index1,
    std::span<const unsigned char> k_par2_32, std::span<const unsigned char> c_par2_32, uint32_t index2,
    std::span<const unsigned char> k_par3_32, std::span<const unsigned char> c_par3_32, uint32_t index3,
    std::span<const unsigned char> k_par4_32, std::span<const unsigned char> c_par4_32, uint32_t index4,
    std::span<const unsigned char> honest_leaf_priv32,
    std::span<const unsigned char> decoupled_leaf_priv32, uint32_t nbits,
    std::span<const unsigned char> registered_program20)
{
    // (1) HONEST end-to-end statement is native-green (handoff holds, address reached).
    const Qd4MonoEndToEndResult honest = VerifyQd4MonolithicEndToEnd_TESTONLY(
        wallet_seed, binding32, index0, k_par1_32, c_par1_32, index1,
        k_par2_32, c_par2_32, index2, k_par3_32, c_par3_32, index3,
        k_par4_32, c_par4_32, index4, honest_leaf_priv32, nbits, registered_program20);
    if (!honest.end_to_end_ok || !honest.leaf_handoff_in_circuit) return false;

    // (2) SPLICE: rebuild the leaf-binding over a DECOUPLED leaf key (a real, self-consistent
    //     DIFFERENT leaf). The 5-step composite is UNCHANGED (still native-green) AND the
    //     decoupled leaf own-verifies (valid k*G + valid address), but its leaf_input_lanes
    //     != step4_child_input_lanes, so the leaf-handoff register-equality REJECTS in
    //     ISOLATION: only the handoff (and hence end_to_end_ok) fails.
    const Qd4MonoEndToEndResult spliced = VerifyQd4MonolithicEndToEnd_TESTONLY(
        wallet_seed, binding32, index0, k_par1_32, c_par1_32, index1,
        k_par2_32, c_par2_32, index2, k_par3_32, c_par3_32, index3,
        k_par4_32, c_par4_32, index4, decoupled_leaf_priv32, nbits, registered_program20);

    const bool subchecks_valid = spliced.built && spliced.composite_ok && spliced.leaf_own_ok;
    const bool handoff_rejects = !spliced.leaf_handoff_in_circuit && !spliced.end_to_end_ok;
    return subchecks_valid && handoff_rejects;
}

} // namespace QSAVE::seedproof::qd4
