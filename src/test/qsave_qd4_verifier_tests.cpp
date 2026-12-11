// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE QD4 — the TOP-LEVEL COMPOSITION VERIFIER tests (checks #1-#4 + the three
// #5 PPIH bindings; native-green, no STARK round-trip). This is the native
// composition (the FULL recovery proof, native scope) over the REAL wallet record.
//
// COMPOSITION FIXTURE — the source-verified m/84'/0'/0'/0/0 BIP84 wallet record for
// the standard BIP32 TV1 seed 000102..0f:
//   record header_core 51443401410001010200000000000000 (locator 0200.. -> family2
//     P2WPKH, account0, change0, item_index0, revision0 -> m/84'/0'/0'/0/0)
//   asset_descriptor -> asset_hash 3b8b5676.., scriptPubKey 00140f0d117a..
//   leaf_index 0 -> leaf_context 0db58683..
//   use_context (recovery) -> use_authorization_message 66280e41..
//   5-step chain m -> m/84' -> m/84'/0' -> m/84'/0'/0' -> .../0 -> .../0/0
//   leaf priv 8d98d2f7.. -> P2WPKH bc1qpux3z758ulsxg69eptaakukraanqwtdxe5yy4c
//
// The composition proves the FULL chain, all bound to ONE seed and ONE record:
//   record -> reconstructed(asset_hash/leaf_context/use_authorization_message)
//          -> authority (seed-derived, ctx == leaf_context, binding32 == use-auth)
//          -> 5-step derivation (seed-anchored, reaching the leaf)
//          -> leaf -> address.
//
//   [#2] derivation chain valid   (a4d::VerifyChain over the five chain steps)
//   clause-1 authority own-verify  (hkdf_air: HKDF/Cx trace + shared C_seed gadget)
//   leaf-binding own-verify        (leaf_binding: leaf_priv -> P2WPKH + C_k)
//   [#1] seed<->authority           clause1.C_seed == chain.step[0].c_seed == bf9f6543..
//   [#3] leaf tie                   a4d.leaf_ck == leaf.C_k
//   [#4] address                   leaf program == the registered P2WPKH program
//   [#5(i)]   record leaf-context   clause1.leaf_context == reconstructed leaf_context
//   [#5(ii)]  binding32 == use-auth clause1.binding32 == reconstructed use_authorization_message
//   [#5(iii)] path <-> locator      the locator's implied path == registered_path
//
// Plus the negatives genuinely REJECTING (all-or-nothing): wrong leaf_context
// (record altered), binding32 != use-auth with ROLE-SPECIFIC variants (nonce =
// anti-replay, asset_hash/record_hash = anti-leaf-swap, destination = anti-redirect),
// locator not matching the derived path, and the #1-#4 negatives (seed/authority
// mismatch, broken chain, wrong leaf, wrong address, failing sub-proof, empty chain).

#include <test/util/qsave_qd4_verifier.h>
#include <test/util/qsave_a4d_chain_verifier.h>
#include <test/util/qsave_cseed.h>
#include <test/util/qsave_cseed_air.h>
#include <test/util/qsave_ckd_air.h>
#include <consensus/qsave/seedproof/ec_complete_air.h>
#include <test/util/qsave_hkdf_air.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/stark/field.h>

#include <addresstype.h>
#include <key_io.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <span>
#include <string>
#include <vector>

using namespace QSAVE::seedproof::qd4;
using QSAVE::seedproof::Bip32Node;
using QSAVE::seedproof::ComputeCseed;
using QSAVE::seedproof::DeriveBip32Path;
using QSAVE::seedproof::PathElement;
using QSAVE::seedproof::a4d::BuildDeeperHardenedStep;
using QSAVE::seedproof::a4d::BuildHardenedStep;
using QSAVE::seedproof::a4d::BuildNonHardenedStep;
using QSAVE::seedproof::a4d::ChainStep;
using QSAVE::seedproof::a4d::DefaultSeedEndpoint;
using QSAVE::seedproof::a4d::SeedEndpoint;
using QSAVE::seedproof::eccomplete::ComputeCk;
using QSAVE::seedproof::qd4recon::AssetDescriptor;
using QSAVE::seedproof::qd4recon::ComputeAssetHash;
using QSAVE::seedproof::qd4recon::ComputeLeafContext;
using QSAVE::seedproof::qd4recon::ComputeUseAuthorizationMessage;
using QSAVE::seedproof::qd4recon::UseContext;

BOOST_FIXTURE_TEST_SUITE(qsave_qd4_verifier_tests, BasicTestingSetup)

namespace {

std::array<unsigned char, 32> Hex32(const std::string& h)
{
    BOOST_REQUIRE_EQUAL(h.size(), 64U);
    std::array<unsigned char, 32> k{};
    for (size_t i = 0; i < 32; ++i)
        k[i] = static_cast<unsigned char>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    return k;
}
std::vector<unsigned char> HexV(const std::string& h)
{
    std::vector<unsigned char> v(h.size() / 2);
    for (size_t i = 0; i < v.size(); ++i)
        v[i] = static_cast<unsigned char>(std::stoul(h.substr(2 * i, 2), nullptr, 16));
    return v;
}
std::vector<unsigned char> ParseSeed(const std::string& h) { return ParseHex(h); }
std::vector<unsigned char> Bind() { return std::vector<unsigned char>(32, 0x5A); }
std::string Hex32Str(const std::array<unsigned char, 32>& v) { return HexStr(v); }

// ---- Fixture: TV1 seed 000102..0f, wallet record m/84'/0'/0'/0/0 ------------
constexpr const char* kSeedV1     = "000102030405060708090a0b0c0d0e0f";
constexpr const char* kHeaderCore = "51443401410001010200000000000000"; // record prefix
constexpr const char* kScriptPubKey = "00140f0d117a87e7e06468b90afbdb72c3ef66072da6";
constexpr const char* kProgram    = "0f0d117a87e7e06468b90afbdb72c3ef66072da6"; // 20-byte P2WPKH program
constexpr const char* kAssetHash  = "3b8b5676a6533d73904c8c9e87bc2fb7d221266460181b79786145a775a11e26";
constexpr const char* kLeafContext = "0db58683a0e366ee36ef82037a04f13d4ec125f09148439de168afbfc00853bf";
constexpr const char* kUseAuth    = "66280e41b5f68241c9b7bb46c0b3ef6b69bfd13bfd3ea679930bc607ac3f13da";
constexpr const char* kLeafPriv   = "8d98d2f794f9935b7fb57e18dfe8d9ae34149a58835c299f219ac5fa0bac739a";
constexpr const char* kAddress    = "bc1qpux3z758ulsxg69eptaakukraanqwtdxe5yy4c";
constexpr const char* kCseedTV1   = "bf9f6543bf0eb41d2aaf681b9b6d47238706f82101e2cd19afd26f59d02981f2";
constexpr const char* kForeignKey = "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"; // a foreign valid <n scalar

// use_context (recovery) inputs, source-verified synthetic record.
constexpr const char* kUA_recordHash = "72af60c73162069508e92ba63a8f2a5d9a9704dc053b2f8142f3df518ec50353";
constexpr const char* kUA_dest       = "00149999999999999999999999999999999999999999";
constexpr const char* kUA_nonce      = "4242424242424242424242424242424242424242424242424242424242424242";
constexpr const char* kUA_policy     = "51534156452f70726f746563746976652d7265636f766572792f706f6c6963792d7631"; // "QSAVE/protective-recovery/policy-v1"

// BIP84 indices + the full path prefixes.
constexpr uint32_t kIdx84h = 0x80000000u | 84u; // 84'
constexpr uint32_t kIdx0h  = 0x80000000u;       // 0'
constexpr uint32_t kIdx0   = 0u;                // 0

std::array<unsigned char, 16> HeaderCore(const std::string& h = kHeaderCore)
{
    const std::vector<unsigned char> v = HexV(h);
    BOOST_REQUIRE_EQUAL(v.size(), 16U);
    std::array<unsigned char, 16> a{};
    std::copy(v.begin(), v.end(), a.begin());
    return a;
}

AssetDescriptor FixtureAsset()
{
    AssetDescriptor d;
    d.chain = "bitcoin";
    d.network_id = 0;
    d.source_family = 2; // P2WPKH
    d.account = 0;
    d.change = 0;
    d.address_index = 0;
    d.script_pub_key = HexV(kScriptPubKey);
    d.scope = 0;
    return d;
}

UseContext FixtureUseContext()
{
    UseContext u;
    u.action = 0; // recovery
    u.record_hash = Hex32(kUA_recordHash);
    u.asset_hash = ComputeAssetHash(FixtureAsset()); // == 3b8b5676..
    u.destination = HexV(kUA_dest);
    u.nonce = Hex32(kUA_nonce);
    u.policy_id = HexV(kUA_policy);
    return u;
}

Qd4Record HonestRecord()
{
    Qd4Record r;
    r.header_core = HeaderCore();
    r.leaf_index = 0;
    r.asset_descriptor = FixtureAsset();
    r.use_context = FixtureUseContext();
    return r;
}

// Build a clause-1 authority journal CONSISTENT with a record: ctx = reconstructed
// leaf_context, binding32 = reconstructed use_authorization_message. This is what
// makes VerifyQd4 record-driven — the authority proof's ctx/binding are the record's values.
Clause1Journal Clause1For(const Qd4Record& rec)
{
    const auto asset_hash = ComputeAssetHash(rec.asset_descriptor);
    const auto lc = ComputeLeafContext(rec.header_core, rec.leaf_index, asset_hash);
    const auto ua = ComputeUseAuthorizationMessage(rec.use_context);
    return BuildClause1Journal(ParseSeed(kSeedV1), std::span<const unsigned char>(lc),
                               std::span<const unsigned char>(ua));
}

// Derive priv+chain at `path` over the BIP32 TV1 seed (statement.cpp ground truth).
bool DerivePath(const std::vector<PathElement>& path,
                std::array<unsigned char, 32>& priv,
                std::array<unsigned char, 32>& chain)
{
    Bip32Node node;
    if (!DeriveBip32Path(ParseSeed(kSeedV1), path, node)) return false;
    std::copy(node.private_key, node.private_key + 32, priv.begin());
    std::copy(node.chain_code, node.chain_code + 32, chain.begin());
    return true;
}

// The five chain steps for m/84'/0'/0'/0/0.
std::vector<ChainStep> BuildChain()
{
    std::array<unsigned char, 32> n84h_p{}, n84h_c{}, n0h_p{}, n0h_c{}, n0h0h_p{}, n0h0h_c{}, n0h0h0_p{}, n0h0h0_c{};
    BOOST_REQUIRE(DerivePath({{84u, true}}, n84h_p, n84h_c));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}}, n0h_p, n0h_c));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}, {0u, true}}, n0h0h_p, n0h0h_c));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}, {0u, true}, {0u, false}}, n0h0h0_p, n0h0h0_c));

    std::vector<ChainStep> steps(5);
    steps[0] = BuildHardenedStep(ParseSeed(kSeedV1), Bind(), kIdx84h);   // master step (seed-anchored)
    steps[1] = BuildDeeperHardenedStep(n84h_p, n84h_c, kIdx0h);          // deeper hardened step
    steps[2] = BuildDeeperHardenedStep(n0h_p, n0h_c, kIdx0h);            // deeper hardened step
    steps[3] = BuildNonHardenedStep(n0h0h_p, n0h0h_c, kIdx0);            // seg-2 (mid-chain)
    steps[4] = BuildNonHardenedStep(n0h0h0_p, n0h0h0_c, kIdx0);          // seg-2 (leaf)
    return steps;
}

struct Bundle {
    std::vector<ChainStep> steps;
    std::vector<uint32_t> path;
    SeedEndpoint seed;
    Clause1Journal cl1;
    LeafJournal leaf;
    std::vector<unsigned char> address;
    Qd4Record record;
};

Bundle HonestBundle()
{
    Bundle b;
    b.steps = BuildChain();
    b.path = {kIdx84h, kIdx0h, kIdx0h, kIdx0, kIdx0}; // == the locator's implied path
    b.seed = DefaultSeedEndpoint();
    b.record = HonestRecord();
    b.cl1 = Clause1For(b.record);
    b.leaf = BuildLeafJournal(Hex32(kLeafPriv), /*nbits=*/256);
    b.address = HexV(kProgram);
    return b;
}

Qd4Result RunHonest(const Bundle& b)
{
    return VerifyQd4(b.steps, b.path, b.seed, b.cl1, b.leaf, b.address, b.record);
}

} // namespace

// ---------------------------------------------------------------------------
// Happy path: the QD4 composition LOCKS the real m/84' wallet record end to end.
// All nine checks native-verified, qd4_ok == true.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(qd4_locks_real_wallet_record)
{
    const Bundle b = HonestBundle();

    // The record reconstructs the fixture ground truth (asset_hash / leaf_context / use-auth).
    const auto asset_hash = ComputeAssetHash(b.record.asset_descriptor);
    BOOST_CHECK_EQUAL(HexStr(asset_hash), std::string(kAssetHash));
    const auto lc = ComputeLeafContext(b.record.header_core, b.record.leaf_index, asset_hash);
    BOOST_CHECK_EQUAL(HexStr(lc), std::string(kLeafContext));
    const auto ua = ComputeUseAuthorizationMessage(b.record.use_context);
    BOOST_CHECK_EQUAL(HexStr(ua), std::string(kUseAuth));

    // Sub-proof journals reproduce the fixture ground truth.
    BOOST_REQUIRE(b.cl1.own_ok);
    BOOST_REQUIRE(b.leaf.own_ok);
    BOOST_CHECK_EQUAL(Hex32Str(b.cl1.c_seed), std::string(kCseedTV1));
    BOOST_CHECK_EQUAL(Hex32Str(b.steps[0].c_seed), std::string(kCseedTV1));
    BOOST_CHECK_EQUAL(b.cl1.seed_len, 16U);
    BOOST_CHECK_EQUAL(b.cl1.ctx_len, 32U);
    // The authority proof's ctx and binding32 ARE the record's reconstructed values (record-driven).
    BOOST_CHECK_EQUAL(HexStr(b.cl1.leaf_context), std::string(kLeafContext));
    BOOST_CHECK_EQUAL(Hex32Str(b.cl1.binding32), std::string(kUseAuth));
    // The leaf program is the record's scriptPubKey program, all the way to the address.
    BOOST_CHECK_EQUAL(HexStr(b.leaf.program), std::string(kProgram));
    BOOST_CHECK_EQUAL(HexStr(b.leaf.program),
                      HexStr(std::vector<unsigned char>(b.record.asset_descriptor.script_pub_key.begin() + 2,
                                                        b.record.asset_descriptor.script_pub_key.end())));

    const Qd4Result r = RunHonest(b);
    BOOST_CHECK(r.chain_ok);            // [#2]
    BOOST_CHECK(r.clause1_ok);          // clause-1 authority own-verify
    BOOST_CHECK(r.leaf_ok);             // leaf-binding own-verify
    BOOST_CHECK(r.seed_authority_ok);   // [#1]
    BOOST_CHECK(r.leaf_tie_ok);         // [#3]
    BOOST_CHECK(r.address_ok);          // [#4]
    BOOST_CHECK(r.record_leaf_ctx_ok);  // [#5(i)]
    BOOST_CHECK(r.binding32_bound_ok);  // [#5(ii)]
    BOOST_CHECK(r.path_locator_ok);     // [#5(iii)]
    BOOST_CHECK(r.qd4_ok);              // AND of all nine -> NATIVE GREEN

    // Reconstructed values in the result match ground truth.
    BOOST_CHECK_EQUAL(Hex32Str(r.rec_leaf_context), std::string(kLeafContext));
    BOOST_CHECK_EQUAL(Hex32Str(r.rec_use_auth), std::string(kUseAuth));
    BOOST_CHECK_EQUAL(Hex32Str(r.shared_c_seed), std::string(kCseedTV1));
    BOOST_CHECK(r.leaf_ck == ComputeCk(Hex32(kLeafPriv)));
    BOOST_CHECK(r.leaf_ck == b.leaf.c_k);

    // The 20-byte program bech32-encodes to the published wallet address.
    uint160 h160;
    std::copy(b.leaf.program.begin(), b.leaf.program.end(), h160.begin());
    const std::string addr = EncodeDestination(WitnessV0KeyHash(h160));
    BOOST_CHECK_EQUAL(addr, std::string(kAddress));

    BOOST_TEST_MESSAGE("QD4 (m/84'/0'/0'/0/0) qd4_ok=" << r.qd4_ok
                       << " leaf_ctx=" << Hex32Str(r.rec_leaf_context)
                       << " use_auth=" << Hex32Str(r.rec_use_auth)
                       << " C_seed=" << Hex32Str(r.shared_c_seed) << " addr=" << addr);
}

// ---------------------------------------------------------------------------
// [#5(i)] negative: the record is altered so the reconstructed leaf_context no
// longer equals the authority proof's ctx -> record_leaf_ctx_ok fails, REJECT.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(qd4_neg_record_leaf_context)
{
    BOOST_REQUIRE(RunHonest(HonestBundle()).qd4_ok);

    // (i.a) altered leaf_index: reconstructed leaf_context differs from the authority proof's honest ctx.
    {
        Bundle b = HonestBundle();
        b.record.leaf_index = 1; // authority was proved for leaf_index 0
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.record_leaf_ctx_ok); // record ctx != authority ctx
        BOOST_CHECK(r.binding32_bound_ok);  // use_context unchanged
        BOOST_CHECK(r.path_locator_ok);     // header_core locator unchanged
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (i.b) altered asset_descriptor (different scriptPubKey) -> different asset_hash
    //       -> different leaf_context -> record_leaf_ctx_ok fails.
    {
        Bundle b = HonestBundle();
        b.record.asset_descriptor.script_pub_key = HexV("00140f0d117a87e7e06468b90afbdb72c3ef66072db6"); // last byte flipped
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.record_leaf_ctx_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }
}

// ---------------------------------------------------------------------------
// [#5(ii)] negatives: binding32 != use_authorization_message. ROLE-SPECIFIC —
// each varies ONE use_context field, changing use_authorization_message, so the authority proof's
// binding32 (the honest use-auth) no longer matches -> binding32_bound_ok fails.
// This is exactly what #5 PPIH protects against.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(qd4_neg_binding32_use_auth)
{
    BOOST_REQUIRE(RunHonest(HonestBundle()).qd4_ok);

    // (ii.a) ANTI-REPLAY: a different nonce (not 0x42x32) -> different use-auth -> REJECT.
    {
        Bundle b = HonestBundle();
        b.record.use_context.nonce = Hex32("4343434343434343434343434343434343434343434343434343434343434343");
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.binding32_bound_ok); // use-auth changed; binding32 unchanged
        BOOST_CHECK(r.record_leaf_ctx_ok);  // leaf_context independent of use_context
        BOOST_CHECK(r.path_locator_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (ii.b) ANTI-LEAF-SWAP: a different asset_hash (key 2) -> different use-auth -> REJECT.
    {
        Bundle b = HonestBundle();
        auto ah = b.record.use_context.asset_hash; ah[0] ^= 0x01;
        b.record.use_context.asset_hash = ah;
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.binding32_bound_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }
    // (ii.b') ANTI-LEAF-SWAP: a different record_hash (key 1) -> different use-auth -> REJECT.
    {
        Bundle b = HonestBundle();
        auto rh = b.record.use_context.record_hash; rh[0] ^= 0x01;
        b.record.use_context.record_hash = rh;
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.binding32_bound_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (ii.c) ANTI-REDIRECT: a different destination -> different use-auth -> REJECT.
    {
        Bundle b = HonestBundle();
        b.record.use_context.destination = HexV("0014aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.binding32_bound_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (ii.d) GENERIC: the authority proof carries a binding32 that is NOT the record's use-auth (e.g. an
    //        opaque fixture 0x5Ax32) -> binding32_bound_ok fails even though the record
    //        is honest. Pins that the authority proof's FS slot must BE the use-authorization message.
    {
        Bundle b = HonestBundle();
        const auto lc = ComputeLeafContext(b.record.header_core, b.record.leaf_index,
                                           ComputeAssetHash(b.record.asset_descriptor));
        b.cl1 = BuildClause1Journal(ParseSeed(kSeedV1), std::span<const unsigned char>(lc), Bind());
        BOOST_REQUIRE(b.cl1.own_ok);
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.binding32_bound_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (ii.e) FAIL-CLOSED on a malformed use_context (empty destination) -> REJECT.
    {
        Bundle b = HonestBundle();
        b.record.use_context.destination.clear(); // the record format requires destination present
        // rebuild clause1 so its binding32 matches THIS malformed context's use-auth...
        b.cl1 = Clause1For(b.record);
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.binding32_bound_ok);  // ...ValidateUseContext still rejects it
        BOOST_CHECK(!r.qd4_ok);              // REJECT
    }
}

// ---------------------------------------------------------------------------
// [#5(iii)] negatives: the locator's implied BIP32 path does not equal the
// registered (chain-derived) path -> path_locator_ok fails, REJECT. clause1 is
// rebuilt over the mutated header_core so ONLY the locator check fails (isolation).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(qd4_neg_path_locator)
{
    BOOST_REQUIRE(RunHonest(HonestBundle()).qd4_ok);

    // (iii.a) locator says family2/account1 but the chain derived account0.
    {
        Bundle b = HonestBundle();
        b.record.header_core[10] = 0x01;    // locator account bits 47-40 -> account 1
        b.cl1 = Clause1For(b.record);       // keep #5(i) satisfied; isolate the path check
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(r.record_leaf_ctx_ok);  // rebuilt clause1 matches the mutated leaf_context
        BOOST_CHECK(r.binding32_bound_ok);  // use_context unchanged
        BOOST_CHECK(!r.path_locator_ok);    // implied m/84'/0'/1'/0/0 != registered m/84'/0'/0'/0/0
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (iii.b) a P2PKH-family (0x00 -> m/44') locator vs the m/84' derivation chain.
    {
        Bundle b = HonestBundle();
        b.record.header_core[8] = 0x00;     // source_family 0 = P2PKH -> purpose 44'
        b.cl1 = Clause1For(b.record);
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.path_locator_ok);    // implied m/44'/.. != registered m/84'/..
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (iii.c) a reserved/unknown source_family (0xff) has no standard path -> REJECT.
    {
        Bundle b = HonestBundle();
        b.record.header_core[8] = 0xff;     // reserved external profile
        b.cl1 = Clause1For(b.record);
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.path_locator_ok);    // HeaderCoreToBip32Path fails closed
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }
}

// ---------------------------------------------------------------------------
// #1-#4 negatives (still REJECTING over the 5-step real record) — all-or-nothing.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(qd4_neg_core_1234)
{
    BOOST_REQUIRE(RunHonest(HonestBundle()).qd4_ok);

    // (A) SEED<->AUTHORITY mismatch: the chain's master-step c_seed != clause1's C_seed
    //     (authority over seed_A, derivation chain over a DIFFERENT seed_B). The chain
    //     is otherwise valid; ONLY [#1] fails.
    {
        Bundle b = HonestBundle();
        b.steps[0].c_seed[0] ^= 0x01;
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(r.chain_ok);
        BOOST_CHECK(!r.seed_authority_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (B) BROKEN CHAIN: flip a boundary C_k so [#2] REJECTS.
    {
        Bundle b = HonestBundle();
        b.steps[0].ck_child[0] ^= 0x01;
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.chain_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (C) WRONG leaf_ck: a FOREIGN (valid) leaf commits a different C_k -> [#3] REJECTS.
    {
        Bundle b = HonestBundle();
        b.leaf = BuildLeafJournal(Hex32(kForeignKey), 256);
        BOOST_REQUIRE(b.leaf.own_ok);
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.leaf_tie_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
    }

    // (D) WRONG ADDRESS: a tampered registered program -> [#4] REJECTS; a short
    //     registered address also REJECTS (fail-closed).
    {
        Bundle b = HonestBundle();
        auto bad = b.address; bad[5] ^= 0x01;
        const Qd4Result r = VerifyQd4(b.steps, b.path, b.seed, b.cl1, b.leaf, bad, b.record);
        BOOST_CHECK(!r.address_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT
        std::vector<unsigned char> shortprog(19, 0x00);
        BOOST_CHECK(!VerifyQd4(b.steps, b.path, b.seed, b.cl1, b.leaf, shortprog, b.record).address_ok);
    }

    // (E) FAILING SUB-PROOF: clause-1 own-verify false, or a genuinely invalid leaf.
    {
        Bundle b = HonestBundle();
        b.cl1.own_ok = false;
        const Qd4Result r = RunHonest(b);
        BOOST_CHECK(!r.clause1_ok);
        BOOST_CHECK(!r.qd4_ok);             // REJECT

        Bundle b2 = HonestBundle();
        std::array<unsigned char, 32> bad_leaf; bad_leaf.fill(0xFF); // >= n
        b2.leaf = BuildLeafJournal(bad_leaf, 256);
        BOOST_CHECK(!b2.leaf.own_ok);
        const Qd4Result r2 = RunHonest(b2);
        BOOST_CHECK(!r2.leaf_ok);
        BOOST_CHECK(!r2.qd4_ok);            // REJECT
    }

    // (F) EMPTY chain is not a chain -> REJECT (fail-closed).
    {
        Bundle b = HonestBundle();
        const Qd4Result r = VerifyQd4({}, {}, b.seed, b.cl1, b.leaf, b.address, b.record);
        BOOST_CHECK(!r.chain_ok);
        BOOST_CHECK(!r.qd4_ok);
    }
}

// ---------------------------------------------------------------------------
// The C_seed (seed-commitment) ANTI-SPLICE binding IN-CIRCUIT at gate #1
// (test/util/qsave_qd4_verifier.cpp, clause1.C_seed == chain.step[0].c_seed). C_seed proves ONE
// seed drives BOTH the authority (clause-1) AND the derivation chain (step[0]).
// Four properties are checked in one case:
//   BAR 1  each C_seed is LIVE-WIRED to ITS OWN air's b1 seed register (not a free
//          witness): clause-1's to hkdf_air's b1 extract-inner seed block (row 143),
//          step[0]'s to ckd_air's b1 master-derivation seed block (row 143). Both are
//          already IN-CIRCUIT (rounds_ok + input_bound live-wire + length_tie +
//          output_bound), so this case is verify-live-wire + gate-#1-consumes-it + negative.
//   BAR 2  gate #1 compares TWO INDEPENDENT in-circuit C_seed's — clause-1 from
//          hkdf_air's OWN trace (HKDF_NUM_COLUMNS == 724) and step[0] from ckd_air's
//          OWN trace (CKD_NUM_COLUMNS == 1441). Two distinct AIRs, NOT one shared
//          sub-trace; gate #1 compares their VALUES. (The shared cseedair:: gadget is a
//          clause-INDEPENDENT arithmetization each air calls over ITS OWN seed — shared
//          CODE, independent TRACES/SEEDS. Sharing the value would ASSUME the very thing
//          gate #1 must PROVE, destroying the anti-splice property.)
//   BAR 3  the composite C_seed is MEASURED (ComputeCseed over the fixture's ACTUAL
//          seed, computed in-test) and byte-stability locked to it — not a carried
//          label. The m/84' composition fixture derives from the 16-byte BIP32 TV1 seed
//          kSeedV1 (000102..0f); the 64-byte a57ffced.. is a SEPARATE cseed unit fixture,
//          NOT used here. The carried kCseedTV1 constant is pinned to the live value.
//   BAR 4  a self-consistent-but-DECOUPLED C_seed is caught by the LIVE-WIRE input_bound
//          to the real b1 seed register — NOT by the native cseed_matches_ref recompute
//          — on BOTH sides; it ISOLATES (the honest composition stays green). This shows
//          that the native cseed_matches_ref recompute (clause-1 own_ok in
//          qsave_qd4_verifier.cpp, chain cseed_ok in qsave_a4d_chain_verifier.cpp) is
//          redundant with the in-circuit terms.
// NATIVE scope: CheckTrace / chain-verify only, no STARK round-trip.
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(qd4_p1b_cseed_anti_splice_in_circuit)
{
    namespace hkdfair = QSAVE::seedproof::hkdfair;
    namespace ckdair  = QSAVE::seedproof::ckdair;
    namespace cseedair = QSAVE::seedproof::cseedair;
    using QSAVE::stark::Fp;

    const Bundle b = HonestBundle();
    const Qd4Result r = RunHonest(b);
    BOOST_REQUIRE(r.qd4_ok);

    // The seed the m/84' composition ACTUALLY derives from (clause-1 AND every chain step
    // are built over ParseSeed(kSeedV1)); C_seed is seed-only.
    const std::vector<unsigned char> seed = ParseSeed(kSeedV1);
    const auto asset_hash = ComputeAssetHash(b.record.asset_descriptor);
    const auto lc = ComputeLeafContext(b.record.header_core, b.record.leaf_index, asset_hash);
    const auto ua = ComputeUseAuthorizationMessage(b.record.use_context);

    // --- BAR 3: MEASURE the composite C_seed (compute ComputeCseed over the fixture's
    //     ACTUAL seed IN-TEST; do NOT carry a label). Lock both in-circuit journals AND
    //     the gate-#1 output to the MEASURED value, and pin the carried kCseedTV1 constant
    //     to the live computation (a mislabel would fail here). ---
    unsigned char measured[32];
    ComputeCseed(seed, measured);
    std::array<unsigned char, 32> measured_arr{};
    std::copy(measured, measured + 32, measured_arr.begin());
    BOOST_CHECK(b.cl1.c_seed == measured_arr);        // clause-1 (hkdf) in-circuit journal == measured
    BOOST_CHECK(b.steps[0].c_seed == measured_arr);   // step[0] (ckd) in-circuit journal == measured
    BOOST_CHECK(r.shared_c_seed == measured_arr);     // gate #1 output == measured
    BOOST_CHECK_EQUAL(Hex32Str(measured_arr), std::string(kCseedTV1)); // pin the label to the LIVE value
    BOOST_CHECK_EQUAL(b.cl1.seed_len, 16U);           // 16-byte TV1 seed (NOT the 64-byte a57ffced fixture)
    BOOST_CHECK_EQUAL(b.steps[0].seed_len, 16U);

    // --- BAR 1 + BAR 2: gate #1 compares TWO INDEPENDENT in-circuit C_seed's. Rebuild
    //     each from ITS OWN air, confirm the live-wire + subsuming terms hold, and show
    //     the two traces are DISTINCT (724 vs 1441 columns) — shared VALUE, independent
    //     TRACES. ---
    // clause-1 C_seed: hkdf_air's OWN trace, live-wired to its b1 extract-inner seed block (row 143).
    const hkdfair::CseedB1Result h = hkdfair::SelfCheckCseedOverB1_TESTONLY(seed, lc, ua);
    BOOST_REQUIRE(h.built);
    BOOST_CHECK(h.sha_check_passed);                  // authority derivation STILL native-green (decoupled sub-trace)
    BOOST_CHECK(h.rounds_ok && h.input_bound && h.length_tie && h.output_bound); // in-circuit + LIVE-WIRE
    BOOST_CHECK(h.cseed == b.cl1.c_seed);             // == the journal gate #1 consumes on the clause-1 side
    BOOST_CHECK_EQUAL(h.columns, hkdfair::HKDF_NUM_COLUMNS); // 724 — the authority trace

    // step[0] C_seed: ckd_air's OWN trace, live-wired to its b1 master-derivation seed block (row 143).
    const ckdair::CseedB1Result c = ckdair::SelfCheckCseedOverB1_TESTONLY(seed, Bind(), kIdx84h);
    BOOST_REQUIRE(c.built);
    BOOST_CHECK(c.sha_check_passed);                  // hardened master derivation STILL native-green
    BOOST_CHECK(c.rounds_ok && c.input_bound && c.length_tie && c.output_bound); // in-circuit + LIVE-WIRE
    BOOST_CHECK(c.cseed == b.steps[0].c_seed);        // == the journal gate #1 consumes on the chain side
    BOOST_CHECK_EQUAL(c.columns, ckdair::CKD_NUM_COLUMNS);   // 1441 — the master-derivation trace

    // TWO INDEPENDENT in-circuit C_seed's (BAR 2 / the hard constraint): different AIRs
    // (724 != 1441 columns), each bound to ITS OWN seed register; gate #1 compares their
    // VALUES. Equal here == the anti-splice binding (ONE seed drives authority + chain).
    BOOST_CHECK(h.columns != c.columns);              // NOT one shared sub-trace
    BOOST_CHECK(h.cseed == c.cseed);                  // same seed -> same value (proved INDEPENDENTLY)
    BOOST_CHECK(r.seed_authority_ok);                 // gate #1 (qsave_qd4_verifier.cpp) consumes both -> equal

    // --- GATE #1 IS LOAD-BEARING + ISOLATES: decouple the two seeds (flip step[0]'s
    //     in-circuit C_seed) -> the derivation chain stays valid but gate #1 catches the
    //     splice; qd4 REJECTS (all-or-nothing). ---
    {
        Bundle bad = b;                               // cheap copy (no AIR rebuild)
        bad.steps[0].c_seed[0] ^= 0x01;               // clause-1 seed_A != chain step[0] seed_B
        const Qd4Result rb = RunHonest(bad);
        BOOST_CHECK(rb.chain_ok);                     // derivation chain itself still valid...
        BOOST_CHECK(!rb.seed_authority_ok);           // ...but gate #1 catches the decoupled seed
        BOOST_CHECK(!rb.qd4_ok);                      // REJECT
    }

    // --- BAR 4: DECOUPLED-C_seed NEGATIVE (shows cseed_matches_ref is redundant). A
    //     self-consistent-but-DECOUPLED C_seed (a VALID Poseidon C_seed over a DIFFERENT
    //     seed, same length) is caught by the LIVE-WIRE input_bound to the real b1 seed
    //     register — NOT by the native cseed_matches_ref recompute. ---
    std::vector<unsigned char> wrong = seed;          // 16-byte TV1 seed...
    wrong[0] ^= 0x01;                                 // ...one byte flipped (SAME length)

    // (a) the decoupled seed's OWN C_seed sub-trace is SELF-CONSISTENT: build it via the
    //     shared cseedair:: gadget and confirm rounds_ok + output_bound HOLD (a genuinely
    //     valid C_seed, just over the wrong seed). So rounds_ok / output_bound are NOT the
    //     rejecter — the decoupled seed passes every check EXCEPT the live-wire.
    const std::vector<Fp> wrong_input = cseedair::CseedAssembleInput(wrong);
    std::vector<std::vector<Fp>> wsub;
    uint32_t wnblk = 0;
    unsigned char wc[32];
    BOOST_CHECK(cseedair::CseedBuildSubTrace(wrong_input, wsub, wnblk, wc)); // builds + PoseidonHash cross-locks
    BOOST_CHECK(cseedair::CseedRoundsHold(wsub, wnblk, wrong_input));        // rounds hold (self-consistent)
    BOOST_CHECK(cseedair::CseedOutputBound(wsub, wnblk, wc));                // output-boundary holds (self-consistent)
    BOOST_CHECK(std::memcmp(wc, measured, 32) != 0);                        // ...yet a DIFFERENT value than the honest seed

    // (b) BOTH sides REJECT the decoupled seed. CseedWrongSeedRejected_TESTONLY's verdict
    //     is `self_consistent && length_ok && seed_rejects`, where seed_rejects ==
    //     !CseedInputBound (the LIVE-WIRE to the b1 seed register) — cseed_matches_ref is
    //     NOT part of the verdict. With (a) proving self-consistency and the SAME length
    //     keeping length_ok true, input_bound is the SOLE rejecter. ACCEPTANCE: were
    //     cseed_matches_ref disabled/ignored the negative would STILL reject — it already
    //     is ignored here.
    BOOST_CHECK(hkdfair::CseedWrongSeedRejected_TESTONLY(seed, lc, ua, wrong));        // clause-1 (hkdf b1, row 143)
    BOOST_CHECK(ckdair::CseedWrongSeedRejected_TESTONLY(seed, Bind(), kIdx84h, wrong)); // chain step[0] (ckd b1, row 143)

    // (c) ISOLATION: the negatives perturb only the gadget input, not the fixture — the
    //     honest composition stays fully green.
    BOOST_CHECK(RunHonest(b).qd4_ok);

    // --- REDUNDANCY (both sides): in the honest case the FOUR in-circuit terms
    //     that SUBSUME cseed_matches_ref all hold on BOTH airs; cseed_matches_ref also
    //     holds but is REDUNDANT with them. LEFT IN PLACE at
    //     native scope. ---
    BOOST_CHECK(h.rounds_ok && h.input_bound && h.length_tie && h.output_bound); // subsume set (clause-1)
    BOOST_CHECK(c.rounds_ok && c.input_bound && c.length_tie && c.output_bound); // subsume set (chain)
    BOOST_CHECK(h.cseed_matches_ref && c.cseed_matches_ref);                     // redundant recompute

    BOOST_TEST_MESSAGE("QD4 anti-splice: MEASURED C_seed=" << Hex32Str(measured_arr)
                       << " seed_len=" << b.cl1.seed_len
                       << " clause1_cols=" << h.columns << " step0_cols=" << c.columns
                       << " (two INDEPENDENT in-circuit C_seed's; input_bound sole rejecter both sides)");
}

// ---------------------------------------------------------------------------
// LEAF-HANDOFF — the MONOLITHIC end-to-end seed->address recovery statement.
// Composes the full 5-step composite (four in-circuit chain boundaries + the step0
// C_seed anti-splice) with the leaf-binding and CLOSES the chain with the FIFTH boundary
// — the LEAF-HANDOFF — as an IN-CIRCUIT REGISTER-EQUALITY: the leaf-binding's leaf-key
// register lanes (pack8_BE(leaf key), input-bound to the k*G ladder) == the composite's
// step4 child key register lanes (pack8_BE(COL_C2_KI), tied to the live register). A
// straight 8-lane compare, collision-immune, REPLACING the C_k VALUE leaf-tie. The
// decoupled-leaf splice proves the register-equality is ENFORCED (isolated rejection).
// ---------------------------------------------------------------------------
BOOST_AUTO_TEST_CASE(m1_full_monolithic_end_to_end_leaf_handoff_native_green)
{
    const auto seed = ParseSeed(kSeedV1);
    const auto bind = Bind();

    // Witnessed parents of each deeper step (libsecp ground truth) — same as BuildChain.
    std::array<unsigned char, 32> k1{}, c1{}, k2{}, c2{}, k3{}, c3{}, k4{}, c4{};
    BOOST_REQUIRE(DerivePath({{84u, true}}, k1, c1));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}}, k2, c2));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}, {0u, true}}, k3, c3));
    BOOST_REQUIRE(DerivePath({{84u, true}, {0u, true}, {0u, true}, {0u, false}}, k4, c4));

    const auto leaf = Hex32(kLeafPriv);
    const auto program = HexV(kProgram);

    // POSITIVE: the CLOSED seed->address statement is native-green — every boundary in-
    // circuit (four chain register-equalities + the leaf-handoff), reaching the address.
    const Qd4MonoEndToEndResult r = VerifyQd4MonolithicEndToEnd_TESTONLY(
        seed, bind, kIdx84h, k1, c1, kIdx0h, k2, c2, kIdx0h, k3, c3, kIdx0, k4, c4, kIdx0,
        leaf, /*nbits=*/256, program);
    BOOST_REQUIRE(r.built);
    BOOST_CHECK(r.composite_ok);            // full 5-step composite native-green (four in-circuit boundaries + C_seed)
    BOOST_CHECK(r.leaf_own_ok);             // leaf-binding own-verify
    BOOST_CHECK(r.leaf_ck_input_bound);     // leaf lanes input-bound to the k*G ladder (a genuine REGISTER)
    BOOST_CHECK(r.leaf_handoff_in_circuit); // THE FIFTH BOUNDARY: the in-circuit register-equality HOLDS
    BOOST_CHECK(r.address_ok);              // reaches the registered P2WPKH program
    BOOST_CHECK(r.end_to_end_ok);           // AND of all -> the CLOSED seed->address statement

    // BYTE-STABILITY: the leaf key + leaf C_k are unchanged (the register-equality is an
    // equality between EXISTING registers, not a new value).
    BOOST_CHECK_EQUAL(HexStr(r.leaf_priv), std::string(kLeafPriv)); // 8d98d2f7..
    BOOST_CHECK_EQUAL(HexStr(r.leaf_ck),
                      std::string("58ffae3f32806b856c720731e9f828a69d7aeadbba6ede44746e25dc29adf7bc"));
    BOOST_CHECK(r.leaf_ck == ComputeCk(Hex32(kLeafPriv)));
    BOOST_CHECK_EQUAL(HexStr(r.program), std::string(kProgram));    // 0f0d117a..

    // The end-to-end composite REACHES the published wallet address bc1qpux3z758..
    uint160 h160;
    std::copy(r.program.begin(), r.program.end(), h160.begin());
    BOOST_CHECK_EQUAL(EncodeDestination(WitnessV0KeyHash(h160)), std::string(kAddress));

    // NEGATIVE (leaf-handoff splice): a DECOUPLED leaf key -> the register-equality REJECTS
    // in ISOLATION (the 5-step composite + the decoupled leaf's own-verify stay valid; only
    // the handoff + the end-to-end statement fail).
    BOOST_CHECK(Qd4MonolithicLeafHandoffSpliceRejected_TESTONLY(
        seed, bind, kIdx84h, k1, c1, kIdx0h, k2, c2, kIdx0h, k3, c3, kIdx0, k4, c4, kIdx0,
        leaf, Hex32(kForeignKey), /*nbits=*/256, program));

    // ISOLATION detail: with the decoupled leaf, composite + leaf own-verify stay TRUE;
    // ONLY the handoff (hence end_to_end_ok) is FALSE.
    const Qd4MonoEndToEndResult spliced = VerifyQd4MonolithicEndToEnd_TESTONLY(
        seed, bind, kIdx84h, k1, c1, kIdx0h, k2, c2, kIdx0h, k3, c3, kIdx0, k4, c4, kIdx0,
        Hex32(kForeignKey), /*nbits=*/256, program);
    BOOST_CHECK(spliced.composite_ok);             // chain composite untouched -> still green
    BOOST_CHECK(spliced.leaf_own_ok);              // the decoupled leaf is a valid DIFFERENT leaf
    BOOST_CHECK(!spliced.leaf_handoff_in_circuit); // the register-equality REJECTS
    BOOST_CHECK(!spliced.end_to_end_ok);           // fail-closed

    BOOST_TEST_MESSAGE("leaf-handoff: end_to_end_ok=" << r.end_to_end_ok
                       << " leaf_handoff_in_circuit=" << r.leaf_handoff_in_circuit
                       << " address=" << EncodeDestination(WitnessV0KeyHash(h160))
                       << " (decoupled-leaf splice rejects isolated)");
}

BOOST_AUTO_TEST_SUITE_END()
