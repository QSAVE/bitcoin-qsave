// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the bodies of the registered-route fuzz targets, shared by the
// libFuzzer targets (qsave_registered.cpp) and by the small coverage-guided
// driver (qsave_registered_minifuzz.cpp) used where no fuzzing engine is
// installed. Each function takes arbitrary bytes, must not crash or read out
// of bounds, and aborts if an invariant is broken.
//
//   Record    the record parser and the OP_RETURN extraction, then the anchor
//             index over a block made of the input.
//   Registry  the registry loader: whatever loads must encode back to the input.
//   Factor    the factor decoder and the whole spend verifier. THE INVARIANT:
//             a factor is PRESENT only if it is byte for byte one of the two
//             honest factors made at start-up, for its own script, message and
//             height. Any other accepted input is a registered spend accepted
//             without the right material, and the process aborts.

#ifndef BITCOIN_WALLET_TEST_FUZZ_QSAVE_REGISTERED_HARNESS_H
#define BITCOIN_WALLET_TEST_FUZZ_QSAVE_REGISTERED_HARNESS_H

#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/registered/spend_verifier.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <crypto/slhdsa.h>
#include <key.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/util/qsave_registered.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <span>
#include <vector>

namespace qsave_registered_fuzz {

using Bytes = std::vector<unsigned char>;
using namespace QSAVE::registered;

[[noreturn]] inline void Broken(const char* what)
{
    std::fprintf(stderr, "QSAVE FUZZ INVARIANT BROKEN: %s\n", what);
    std::abort();
}
#define QSAVE_FUZZ_REQUIRE(cond) \
    do {                         \
        if (!(cond)) ::qsave_registered_fuzz::Broken(#cond); \
    } while (0)

struct EmptyStore final : AnchorStore {
    std::optional<Anchor> ReadAnchor(const uint256&) const override { return std::nullopt; }
};

constexpr int CUTOFF = 10;
constexpr int ANCHOR_HEIGHT = 5;
constexpr int SPEND_HEIGHT = 20;

struct World {
    Registry registry;     //!< profile 0x03: SLH-DSA-SHA2-128s, every format; profile 0x04: 128f, every format
    Registry no_batch;     //!< profile 0x03 only, single and checkable
    Bytes artifact;        //!< the encoded registry
    EmptyStore store;
    std::unique_ptr<AnchorIndex> anchors;
    Bytes single_record, single_script, single_factor;
    Bytes batch_record, batch_script, batch_other_script, batch_factor;
    uint256 message, other_message;
};

inline const World& GetWorld()
{
    static const World world = [] {
        using namespace wallet::qsave::qd5;
        static const ECC_Context ecc;
        World w;
        const uint8_t all = FORMAT_BIT_SINGLE | FORMAT_BIT_BATCH | FORMAT_BIT_CHECKABLE;
        w.registry = qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, CUTOFF, CutoffRule::INCLUSIVE, all);
        w.registry.entries.push_back(qsave_registered_test::MakeEntry(slhdsa::ParamSet::SHA2_128F, 0x04, all));
        w.artifact = EncodeRegistry(w.registry);
        w.registry.hash = RegistryHash(w.artifact);
        w.no_batch = qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, CUTOFF);
        // The published BIP39 test seed ("abandon" x23 + "art", passphrase "TREZOR"). Not a real wallet.
        const Bytes seed = ParseHex("bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd30971"
                                    "70af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8");
        w.message = uint256{0x5a};
        w.other_message = uint256{0x5b};
        const auto sign = [&](const RegistryEntry& e, const Registration& r) {
            const auto am = AuthorizationMessage(e.factor_id, e.factor_version, std::span<const unsigned char>{w.message.begin(), 32});
            Bytes sig;
            QSAVE_FUZZ_REQUIRE(SignAuthorization(static_cast<slhdsa::ParamSet>(e.parameter_set), r.key.sk, am, {}, sig));
            return sig;
        };
        Registration single;
        QSAVE_FUZZ_REQUIRE(BuildRegistration(seed, RegistrationRequest{slhdsa::ParamSet::SHA2_128S, 0x03, 0x43, 3, 0x02, 0, 0, 7, 0}, single));
        w.single_record = single.record;
        w.single_script = single.script_pub_key;
        w.single_factor = EncodeFactor(single.record, single.commitment_blind, single.bip322_full_signature, single.key.pk, sign(w.registry.entries[0], single));
        BatchRegistration batch;
        QSAVE_FUZZ_REQUIRE(BuildBatchRegistration(seed, RegistrationRequest{slhdsa::ParamSet::SHA2_128F, 0x04, 0x42, 3, 0x03, 0, 0, 2, 0}, batch));
        const Registration& leaf = batch.leaves[41];
        w.batch_record = batch.record;
        w.batch_script = leaf.script_pub_key;
        w.batch_other_script = batch.leaves[42].script_pub_key;
        w.batch_factor = EncodeBatchFactor(batch.record, 41, batch.MerklePath(41), leaf.commitment_blind, leaf.bip322_full_signature, leaf.key.pk,
                                           sign(w.registry.entries[1], leaf));
        w.anchors = std::make_unique<AnchorIndex>(w.store);
        CBlock block;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vout.emplace_back(0, qsave_registered_test::RecordScript(w.single_record));
        cb.vout.emplace_back(0, qsave_registered_test::RecordScript(w.batch_record));
        block.vtx.push_back(MakeTransactionRef(cb));
        QSAVE_FUZZ_REQUIRE(w.anchors->ConnectBlock(block, ANCHOR_HEIGHT, w.registry) == 2);
        // The two honest factors are PRESENT, or the harness itself is wrong.
        QSAVE_FUZZ_REQUIRE(VerifyRegisteredFactor(w.registry, *w.anchors, w.single_script, w.message, SPEND_HEIGHT, w.single_factor).status == FactorStatus::PRESENT);
        QSAVE_FUZZ_REQUIRE(VerifyRegisteredFactor(w.registry, *w.anchors, w.batch_script, w.message, SPEND_HEIGHT, w.batch_factor).status == FactorStatus::PRESENT);
        return w;
    }();
    return world;
}

//! Seed inputs for each target (name, bytes).
inline std::vector<std::pair<const char*, Bytes>> Seeds(const char* target)
{
    const World& w = GetWorld();
    const std::string t{target};
    std::vector<std::pair<const char*, Bytes>> out;
    const auto with = [](std::initializer_list<unsigned char> head, const Bytes& tail) {
        Bytes b(head);
        b.insert(b.end(), tail.begin(), tail.end());
        return b;
    };
    if (t == "record") {
        out.emplace_back("single-record", with({0}, w.single_record));
        out.emplace_back("batch-record", with({0}, w.batch_record));
        const CScript s = qsave_registered_test::RecordScript(w.single_record), s2 = qsave_registered_test::RecordScript(w.batch_record);
        out.emplace_back("single-script", with({1}, Bytes(s.begin(), s.end())));
        out.emplace_back("batch-script", with({1}, Bytes(s2.begin(), s2.end())));
        Bytes two{2, static_cast<unsigned char>(s.size())};
        two.insert(two.end(), s.begin(), s.end());
        two.push_back(static_cast<unsigned char>(s2.size()));
        two.insert(two.end(), s2.begin(), s2.end());
        out.emplace_back("block-of-two", two);
    } else if (t == "registry") {
        out.emplace_back("registry", w.artifact);
        out.emplace_back("registry-one-entry", EncodeRegistry(w.no_batch));
    } else if (t == "factor") {
        out.emplace_back("single-factor", with({0, 0, 0}, w.single_factor));
        out.emplace_back("batch-factor", with({1, 0, 0}, w.batch_factor));
    }
    return out;
}

inline void Record(std::span<const unsigned char> in)
{
    const World& w = GetWorld();
    if (in.empty()) return;
    const unsigned char mode = in[0] % 3;
    in = in.subspan(1);
    const auto check_structure = [&](std::span<const unsigned char> record) {
        for (const Registry* reg : {&w.registry, &w.no_batch}) {
            RecordView view;
            if (!CheckRecordStructure(record, *reg, view)) continue;
            QSAVE_FUZZ_REQUIRE(record.size() == RECORD_BYTES_PRIVATE || record.size() == RECORD_BYTES_CHECKABLE);
            QSAVE_FUZZ_REQUIRE(record[0] == 'Q' && record[1] == 'D' && record[2] == '4' && record[3] == 0x01);
            QSAVE_FUZZ_REQUIRE(view.format_id == record[4] && view.network_id == record[5] && view.authority_profile == record[6] && view.source_profile_id == record[7]);
            QSAVE_FUZZ_REQUIRE((record.size() == RECORD_BYTES_CHECKABLE) == (view.format_id == 0x43));
            QSAVE_FUZZ_REQUIRE(view.network_id == reg->network_id);
            const RegistryEntry* e = reg->Find(view.authority_profile);
            QSAVE_FUZZ_REQUIRE(e != nullptr && e->AcceptsFormat(view.format_id) && e->AcceptsSourceProfile(view.source_profile_id));
            const auto c = QSAVE::seedproof::qd4recon::TaggedHash("QD4/v1/checksum", record.first(64));
            QSAVE_FUZZ_REQUIRE(std::equal(c.begin(), c.begin() + 4, record.begin() + 64));
            QSAVE_FUZZ_REQUIRE(std::equal(view.commitment_root.begin(), view.commitment_root.end(), record.begin() + 16));
            QSAVE_FUZZ_REQUIRE(RecordId(record) == RecordId(record));
        }
    };
    if (mode == 0) {
        check_structure(in);
        return;
    }
    if (mode == 1) {
        std::span<const unsigned char> payload;
        const CScript as_script(in.begin(), in.end());
        if (ExtractRecordPayload(as_script, payload)) {
            QSAVE_FUZZ_REQUIRE(payload.size() == RECORD_BYTES_PRIVATE || payload.size() == RECORD_BYTES_CHECKABLE);
            // Exactly OP_RETURN and one minimal push: the script encodes back to itself.
            const CScript again = CScript() << OP_RETURN << Bytes(payload.begin(), payload.end());
            QSAVE_FUZZ_REQUIRE(again.size() == in.size() && std::equal(again.begin(), again.end(), in.begin()));
            check_structure(payload);
        }
        return;
    }
    // mode 2: a block whose outputs are length-prefixed scripts cut from the input.
    CBlock block;
    CMutableTransaction tx;
    tx.vin.resize(1);
    size_t outputs = 0;
    while (!in.empty() && outputs < 64) {
        const size_t len = std::min<size_t>(in[0], in.size() - 1);
        tx.vout.emplace_back(0, CScript(in.begin() + 1, in.begin() + 1 + len));
        in = in.subspan(1 + len);
        if (++outputs % 5 == 0) { // start another transaction
            block.vtx.push_back(MakeTransactionRef(tx));
            tx.vout.clear();
        }
    }
    block.vtx.push_back(MakeTransactionRef(tx));
    EmptyStore store;
    AnchorIndex index{store};
    const size_t added = index.ConnectBlock(block, ANCHOR_HEIGHT, w.registry);
    QSAVE_FUZZ_REQUIRE(added <= outputs);
    size_t live = 0;
    for (const auto& [id, anchor] : index.PendingAnchors()) {
        if (!anchor) continue;
        ++live;
        QSAVE_FUZZ_REQUIRE(anchor->height == ANCHOR_HEIGHT);
        QSAVE_FUZZ_REQUIRE(index.Get(id).has_value());
    }
    QSAVE_FUZZ_REQUIRE(live == added);
    // Nothing is indexed after advance registration ends, and a disconnect removes exactly what the connect added.
    EmptyStore store2;
    AnchorIndex late{store2};
    QSAVE_FUZZ_REQUIRE(late.ConnectBlock(block, CUTOFF + 1, w.registry) == 0);
    index.DisconnectBlock(block, ANCHOR_HEIGHT, w.registry);
    for (const auto& [id, anchor] : index.PendingAnchors()) QSAVE_FUZZ_REQUIRE(!anchor.has_value());
}

inline void RegistryLoader(std::span<const unsigned char> in)
{
    QSAVE::registered::Registry r;
    std::string err;
    if (!LoadRegistry(in, nullptr, r, err)) {
        QSAVE_FUZZ_REQUIRE(!err.empty());
        QSAVE_FUZZ_REQUIRE(r.entries.empty());
        return;
    }
    const Bytes again = EncodeRegistry(r);
    QSAVE_FUZZ_REQUIRE(again.size() == in.size() && std::equal(again.begin(), again.end(), in.begin()));
    QSAVE_FUZZ_REQUIRE(r.hash == RegistryHash(in));
    QSAVE_FUZZ_REQUIRE(!r.entries.empty() && r.network_id <= 3);
    for (const RegistryEntry& e : r.entries) {
        QSAVE_FUZZ_REQUIRE(slhdsa::GetParams(e.parameter_set) != nullptr);
        QSAVE_FUZZ_REQUIRE(r.Find(e.authority_profile) == &e);
    }
    // A wrong pinned hash never loads; no chain but its own takes it.
    uint256 other = r.hash;
    *other.begin() ^= 1;
    QSAVE::registered::Registry r2;
    QSAVE_FUZZ_REQUIRE(!LoadRegistry(in, &other, r2, err));
    for (uint8_t net = 0; net < 4; ++net) {
        const bool ok = ValidateForChain(r, net, r.watermark_cutoff_height > 2000000000 ? 2147483647 : r.watermark_cutoff_height + 1000, err);
        if (net != r.network_id) QSAVE_FUZZ_REQUIRE(!ok);
    }
}

inline void Factor(std::span<const unsigned char> in)
{
    const World& w = GetWorld();
    if (in.size() < 3) return;
    const unsigned char script_sel = in[0] % 4, msg_sel = in[1] % 2, height_sel = in[2] % 3;
    in = in.subspan(3);
    Bytes script;
    switch (script_sel) {
    case 0: script = w.single_script; break;
    case 1: script = w.batch_script; break;
    case 2: script = w.batch_other_script; break;
    default: {
        if (in.empty()) return;
        const size_t len = std::min<size_t>(in[0] % 41, in.size() - 1);
        script.assign(in.begin() + 1, in.begin() + 1 + len);
        in = in.subspan(1 + len);
    }
    }
    const uint256& message = msg_sel == 0 ? w.message : w.other_message;
    const int height = height_sel == 0 ? SPEND_HEIGHT : height_sel == 1 ? ANCHOR_HEIGHT : ANCHOR_HEIGHT + 1;
    const FactorVerdict v = VerifyRegisteredFactor(w.registry, *w.anchors, script, message, height, in);
    QSAVE_FUZZ_REQUIRE(v.reason != nullptr);
    if (v.status == FactorStatus::PRESENT) {
        const bool honest_single = script == w.single_script && in.size() == w.single_factor.size() && std::equal(in.begin(), in.end(), w.single_factor.begin());
        const bool honest_batch = script == w.batch_script && in.size() == w.batch_factor.size() && std::equal(in.begin(), in.end(), w.batch_factor.begin());
        if (!((honest_single || honest_batch) && msg_sel == 0 && height > ANCHOR_HEIGHT)) Broken("a factor that is not one of the honest factors was accepted as PRESENT");
        QSAVE_FUZZ_REQUIRE(v.step == 0 && v.cost > 0);
    } else {
        QSAVE_FUZZ_REQUIRE(v.status == FactorStatus::ABSENT);
        QSAVE_FUZZ_REQUIRE(v.step >= 0 && v.step <= 6);
    }
    // The same factor under the registry without the second profile and without batch records:
    // the batch factor can never be PRESENT there.
    const FactorVerdict v2 = VerifyRegisteredFactor(w.no_batch, *w.anchors, script, message, height, in);
    if (v2.status == FactorStatus::PRESENT) {
        const bool honest_single = script == w.single_script && in.size() == w.single_factor.size() && std::equal(in.begin(), in.end(), w.single_factor.begin());
        if (!(honest_single && msg_sel == 0 && height > ANCHOR_HEIGHT)) Broken("accepted as PRESENT under the registry without batch records");
    }
}

} // namespace qsave_registered_fuzz

#endif // BITCOIN_WALLET_TEST_FUZZ_QSAVE_REGISTERED_HARNESS_H
