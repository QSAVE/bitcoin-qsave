// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the registered-route registry: encoding, hashes, loader, fail-closed
// dispatch, and the carrier interface's test double.

#include <consensus/qsave/registered/factor_carrier.h>
#include <test/util/qsave_factor_carrier_double.h>
#include <consensus/qsave/registered/registry.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>
#include <primitives/transaction.h>
#include <test/util/qsave_registered.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace QSAVE::registered;
using qsave_registered_test::MakeEntry;
using qsave_registered_test::MakeRegistry;

namespace {
using Bytes = std::vector<unsigned char>;

bool Loads(const Bytes& artifact, std::string& err)
{
    Registry r;
    const bool ok = LoadRegistry(artifact, nullptr, r, err);
    if (!ok) BOOST_CHECK(r.entries.empty()); // a failed load leaves nothing behind
    return ok;
}

//! Re-frame a registry around an already-encoded (possibly invalid) entry.
Bytes ArtifactWithEntry(const Registry& base, const Bytes& entry)
{
    Registry r = base;
    r.entries.clear();
    Bytes v = EncodeRegistry(r);
    v.back() = 1; // n_entries
    v.push_back(static_cast<unsigned char>(entry.size()));
    v.push_back(static_cast<unsigned char>(entry.size() >> 8));
    v.insert(v.end(), entry.begin(), entry.end());
    return v;
}
} // namespace

BOOST_AUTO_TEST_SUITE(qsave_registered_registry_tests)

BOOST_AUTO_TEST_CASE(round_trip_and_hashes)
{
    for (int b = 20; b <= 25; ++b) {
        const auto ps = static_cast<slhdsa::ParamSet>(b);
        const Registry r = MakeRegistry(ps, 500);
        const Bytes art = EncodeRegistry(r);
        Registry got;
        std::string err;
        BOOST_REQUIRE_MESSAGE(LoadRegistry(art, nullptr, got, err), err);
        BOOST_CHECK(EncodeRegistry(got) == art);
        BOOST_CHECK(got.hash == RegistryHash(art));
        BOOST_CHECK(got.hash == r.hash);
        BOOST_CHECK_EQUAL(got.watermark_cutoff_height, 500);
        BOOST_REQUIRE_EQUAL(got.entries.size(), 1U);
        BOOST_CHECK_EQUAL(got.entries[0].parameter_set, b);
        // The pinned hash is checked.
        BOOST_CHECK(LoadRegistry(art, &r.hash, got, err));
        uint256 other = r.hash;
        *other.begin() ^= 1;
        BOOST_CHECK(!LoadRegistry(art, &other, got, err));
        BOOST_CHECK_EQUAL(err, "registry-hash-mismatch");
        BOOST_CHECK(got.entries.empty());
        // Entry and registry hashes are domain-separated.
        const Bytes eb = EncodeEntry(r.entries[0]);
        BOOST_CHECK(EntryHash(eb) != RegistryHash(eb));
    }
    // Two parameter sets give two different registries.
    BOOST_CHECK(MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500).hash != MakeRegistry(slhdsa::ParamSet::SHA2_128F, 500).hash);
    BOOST_CHECK(MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500).hash != MakeRegistry(slhdsa::ParamSet::SHA2_128S, 501).hash);
}

// The cost the loader requires is the measured worst case.
BOOST_AUTO_TEST_CASE(worst_case_cost)
{
    const std::map<int, uint32_t> want{{20, 3894}, {21, 11753}, {22, 5647}, {23, 17095}, {24, 8470}, {25, 17570}};
    for (const auto& [b, w] : want) BOOST_CHECK_EQUAL(WorstCaseVerifyCompressions(static_cast<uint8_t>(b), 32, 0), w);
    BOOST_CHECK_EQUAL(WorstCaseVerifyCompressions(19, 32, 0), 0U);
    BOOST_CHECK_EQUAL(WorstCaseVerifyCompressions(26, 32, 0), 0U);
    BOOST_CHECK_EQUAL(WorstCaseVerifyCompressions(20, 32, 256), 0U);
}

// Every way an artifact can be wrong, and the reason the loader gives.
BOOST_AUTO_TEST_CASE(loader_fails_closed)
{
    const Registry good = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    const Bytes art = EncodeRegistry(good);
    std::string err;
    BOOST_REQUIRE(Loads(art, err));
    int tried = 0, rejected = 0;
    const auto expect = [&](const Bytes& a, const std::string& reason, const std::string& what) {
        ++tried;
        std::string e;
        const bool ok = Loads(a, e);
        BOOST_CHECK_MESSAGE(!ok, what + ": loaded");
        BOOST_CHECK_MESSAGE(e == reason, what + ": got " + e + ", want " + reason);
        if (!ok) ++rejected;
    };
    // Truncation at every length, and one byte too many.
    for (size_t n = 0; n < art.size(); ++n) {
        ++tried;
        std::string e;
        if (!Loads(Bytes(art.begin(), art.begin() + n), e)) ++rejected;
        else BOOST_ERROR("truncated artifact loaded at length " + std::to_string(n));
    }
    {
        Bytes a = art;
        a.push_back(0);
        expect(a, "registry-trailing-bytes", "trailing byte");
    }
    // Header fields. Offsets: magic 0..3, version 4, network 5, watermark_cutoff_height 6..9,
    // cutoff_rule 10, successor 11, duplicate 12, release 13, gap 14..17, n 18.
    const auto with = [&](size_t off, unsigned char v) {
        Bytes a = art;
        a[off] = v;
        return a;
    };
    expect(with(0, 'X'), "registry-bad-magic", "magic");
    expect(with(4, 0), "registry-unknown-version", "version 0");
    expect(with(4, 2), "registry-unknown-version", "version 2");
    expect(with(5, 4), "registry-unknown-network", "network 4");
    expect(with(9, 0x80), "registry-bad-cutoff-height", "negative watermark_cutoff_height");
    expect(with(10, 0), "registry-unknown-cutoff-rule", "cutoff_rule 0");
    expect(with(10, 3), "registry-unknown-cutoff-rule", "cutoff_rule 3");
    expect(with(11, 2), "registry-unknown-successor-rule", "successor rule 2");
    expect(with(12, 2), "registry-unknown-duplicate-rule", "duplicate rule 2");
    expect(with(13, 2), "registry-unknown-release-rule", "release rule 2");
    expect(with(18, 0), "registry-bad-entry-count", "no entries");
    expect(with(18, 17), "registry-bad-entry-count", "too many entries");
    expect(with(18, 2), "registry-truncated", "entry count above the entries present");

    // Entry fields.
    const auto entry_case = [&](auto mutate, const std::string& reason, const std::string& what) {
        RegistryEntry e = good.entries[0];
        mutate(e);
        expect(ArtifactWithEntry(good, EncodeEntry(e)), reason, what);
    };
    entry_case([](RegistryEntry& e) { e.entry_version = 2; }, "registry-entry-unknown-version", "entry version");
    entry_case([](RegistryEntry& e) { e.kind = static_cast<FactorKind>(2); }, "registry-entry-unknown-kind", "kind");
    entry_case([](RegistryEntry& e) { e.verifier = static_cast<VerifierId>(2); }, "registry-entry-unknown-verifier", "verifier");
    entry_case([](RegistryEntry& e) { e.message_layout = static_cast<MessageLayout>(2); }, "registry-entry-unknown-message-layout", "layout");
    entry_case([](RegistryEntry& e) { e.status = static_cast<EntryStatus>(3); }, "registry-entry-unknown-status", "status");
    entry_case([](RegistryEntry& e) { e.record_formats = 0; }, "registry-entry-bad-record-formats", "no formats");
    entry_case([](RegistryEntry& e) { e.record_formats = 0x08; }, "registry-entry-bad-record-formats", "unknown format bit");
    entry_case([](RegistryEntry& e) { e.source_profiles = {}; }, "registry-entry-bad-source-profile-count", "no source profile");
    entry_case([](RegistryEntry& e) { e.source_profiles = {1, 1}; }, "registry-entry-source-profiles-not-ascending", "repeated source profile");
    entry_case([](RegistryEntry& e) { e.source_profiles = {2, 1}; }, "registry-entry-source-profiles-not-ascending", "unsorted source profiles");
    entry_case([](RegistryEntry& e) { e.factor_id.clear(); }, "registry-entry-bad-factor-id-length", "empty factor id");
    entry_case([](RegistryEntry& e) { e.factor_id.assign(33, 'x'); }, "registry-entry-bad-factor-id-length", "long factor id");
    entry_case([](RegistryEntry& e) { e.parameter_set = 19; }, "registry-entry-unknown-parameter-set", "parameter set 19");
    entry_case([](RegistryEntry& e) { e.parameter_set = 26; }, "registry-entry-unknown-parameter-set", "parameter set 26");
    entry_case([](RegistryEntry& e) { e.parameter_set = 0; }, "registry-entry-unknown-parameter-set", "parameter set 0");
    // A parameter set whose lengths are not the pinned lengths (128f under 128s lengths).
    entry_case([](RegistryEntry& e) { e.parameter_set = 21; }, "registry-entry-length-mismatch", "set and lengths disagree");
    entry_case([](RegistryEntry& e) { e.public_key_bytes += 1; }, "registry-entry-length-mismatch", "key length");
    entry_case([](RegistryEntry& e) { e.signature_bytes -= 1; }, "registry-entry-length-mismatch", "signature length");
    entry_case([](RegistryEntry& e) { e.verify_cost = 0; }, "registry-entry-cost-below-worst-case", "zero cost");
    entry_case([](RegistryEntry& e) { e.verify_cost -= 1; }, "registry-entry-cost-below-worst-case", "cost one below the worst case");
    {
        Bytes eb = EncodeEntry(good.entries[0]);
        eb.push_back(0);
        expect(ArtifactWithEntry(good, eb), "registry-entry-trailing-bytes", "entry trailing byte");
        eb.pop_back();
        eb.pop_back();
        expect(ArtifactWithEntry(good, eb), "registry-entry-truncated", "entry truncated");
    }
    // Two entries: a repeated profile byte, and descending order.
    {
        Registry r = good;
        r.entries.push_back(MakeEntry(slhdsa::ParamSet::SHA2_128F, 0x03));
        expect(EncodeRegistry(r), "registry-entries-not-ascending", "duplicate profile byte");
        r.entries[1].authority_profile = 0x02;
        expect(EncodeRegistry(r), "registry-entries-not-ascending", "descending profile bytes");
        r.entries[1].authority_profile = 0x04;
        std::string e;
        BOOST_CHECK(Loads(EncodeRegistry(r), e));
    }
    BOOST_CHECK_EQUAL(tried, rejected);
    BOOST_TEST_MESSAGE("REGISTRY LOADER NEGATIVES tried=" << tried << " rejected=" << rejected);
}

BOOST_AUTO_TEST_CASE(chain_validation_and_cutoff_rule)
{
    Registry r = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    std::string err;
    BOOST_CHECK(ValidateForChain(r, 3, 506, err));
    BOOST_CHECK(!ValidateForChain(r, 3, 505, err));
    BOOST_CHECK_EQUAL(err, "registry-enforcement-too-close-to-cutoff");
    BOOST_CHECK(!ValidateForChain(r, 0, 506, err));
    BOOST_CHECK_EQUAL(err, "registry-wrong-network");
    BOOST_CHECK(!ValidateForChain(Registry{}, 3, 506, err));
    BOOST_CHECK_EQUAL(err, "registry-not-loaded");
    r.min_cutoff_to_enforcement_gap = 0;
    BOOST_CHECK(!ValidateForChain(r, 3, 500, err)); // enforcement must be after advance registration ends whatever the gap says

    // Whether the height at which advance registration ends is itself included
    // is one registry value (cutoff_rule).
    BOOST_CHECK(r.HeightWithinCutoff(499));
    BOOST_CHECK(r.HeightWithinCutoff(500));
    BOOST_CHECK(!r.HeightWithinCutoff(501));
    BOOST_CHECK(!r.HeightWithinCutoff(-1));
    r.cutoff_rule = CutoffRule::EXCLUSIVE;
    BOOST_CHECK(r.HeightWithinCutoff(499));
    BOOST_CHECK(!r.HeightWithinCutoff(500));
    r.cutoff_rule = static_cast<CutoffRule>(9);
    BOOST_CHECK(!r.HeightWithinCutoff(0));
}

// Dispatch: a profile byte with no entry has no verifier; an entry verifies
// with the parameter set and context it pins and with nothing else.
BOOST_AUTO_TEST_CASE(dispatch_fails_closed)
{
    Registry r = MakeRegistry(slhdsa::ParamSet::SHA2_128F, 500);
    r.entries.push_back(MakeEntry(slhdsa::ParamSet::SHA2_128S, 0x07));
    for (int b = 0; b < 256; ++b) {
        const RegistryEntry* e = r.Find(static_cast<uint8_t>(b));
        BOOST_CHECK_EQUAL(e != nullptr, b == 0x03 || b == 0x07);
    }
    const RegistryEntry& e = *r.Find(0x03);
    BOOST_CHECK(e.AcceptsFormat(0x41) && e.AcceptsFormat(0x43));
    BOOST_CHECK(!e.AcceptsFormat(0x42) && !e.AcceptsFormat(0x40) && !e.AcceptsFormat(0x44));
    BOOST_CHECK(e.AcceptsSourceProfile(1) && !e.AcceptsSourceProfile(0) && !e.AcceptsSourceProfile(2));

    // A real key and signature for 128f.
    const Bytes s1(16, 1), s2(16, 2), s3(16, 3);
    slhdsa::SecretKey sk;
    Bytes pk, sig;
    BOOST_REQUIRE(slhdsa::KeyGenInternal(slhdsa::ParamSet::SHA2_128F, s1, s2, s3, sk, pk));
    const uint256 txmsg{uint256::ONE};
    uint256 am;
    BOOST_REQUIRE(AuthorizationMessage(e, txmsg, am));
    BOOST_REQUIRE(slhdsa::Sign(slhdsa::ParamSet::SHA2_128F, sk, am, {}, {}, sig));
    BOOST_CHECK(VerifyFactorSignature(e, pk, am, sig));

    // The other entry (128s) does not verify it; nor does an entry whose
    // verifier, layout, parameter set, context, id or version is changed.
    BOOST_CHECK(!VerifyFactorSignature(*r.Find(0x07), pk, am, sig));
    RegistryEntry x = e;
    x.verifier = static_cast<VerifierId>(2);
    BOOST_CHECK(!VerifyFactorSignature(x, pk, am, sig));
    x = e;
    x.parameter_set = 99;
    BOOST_CHECK(!VerifyFactorSignature(x, pk, am, sig));
    x = e;
    x.context = {0x01};
    BOOST_CHECK(!VerifyFactorSignature(x, pk, am, sig));
    x = e;
    x.signature_bytes += 1;
    BOOST_CHECK(!VerifyFactorSignature(x, pk, am, sig));
    uint256 other;
    x = e;
    x.message_layout = static_cast<MessageLayout>(2);
    BOOST_CHECK(!AuthorizationMessage(x, txmsg, other));
    x = e;
    x.factor_version = 2;
    BOOST_REQUIRE(AuthorizationMessage(x, txmsg, other));
    BOOST_CHECK(other != am);
    BOOST_CHECK(!VerifyFactorSignature(e, pk, other, sig));
    x = e;
    x.factor_id.back() ^= 1;
    BOOST_REQUIRE(AuthorizationMessage(x, txmsg, other));
    BOOST_CHECK(other != am);
    BOOST_REQUIRE(AuthorizationMessage(e, uint256{2}, other));
    BOOST_CHECK(other != am);
}

// No registry is in force unless one is set, and unsetting restores that.
BOOST_AUTO_TEST_CASE(active_registry_default_is_none)
{
    const ChainType all[] = {ChainType::MAIN, ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET, ChainType::REGTEST};
    for (ChainType c : all) BOOST_CHECK(ActiveRegistry(c) == nullptr);
    BOOST_CHECK(SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500))));
    BOOST_REQUIRE(ActiveRegistry(ChainType::REGTEST) != nullptr);
    BOOST_CHECK_EQUAL(ActiveRegistry(ChainType::REGTEST)->watermark_cutoff_height, 500);
    // Held per chain: regtest's registry is not in force anywhere else.
    for (ChainType c : all) BOOST_CHECK_EQUAL(ActiveRegistry(c) != nullptr, c == ChainType::REGTEST);
    BOOST_CHECK(SetActiveRegistry(ChainType::REGTEST, nullptr));
    BOOST_CHECK(ActiveRegistry(ChainType::REGTEST) == nullptr);
    // A registry for another network cannot be put in force on regtest.
    Registry wrong = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    wrong.network_id = 0;
    BOOST_CHECK(!SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(wrong)));
    BOOST_CHECK(ActiveRegistry(ChainType::REGTEST) == nullptr);
}

// Mainnet (and every public test chain) cannot have a registry: not through the
// setter, not through the pinning function, whatever artifact and hash are given.
BOOST_AUTO_TEST_CASE(no_registry_on_mainnet_or_public_test_chains)
{
    const std::pair<ChainType, uint8_t> chains[] = {{ChainType::MAIN, 0}, {ChainType::TESTNET, 1}, {ChainType::TESTNET4, 1}, {ChainType::SIGNET, 2}};
    for (const auto& [chain, network_id] : chains) {
        BOOST_CHECK(!ChainMayHaveRegistry(chain));
        // A registry that is perfectly valid for that chain's own network id.
        Registry r = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
        r.network_id = network_id;
        const Bytes art = EncodeRegistry(r);
        r.hash = RegistryHash(art);
        Registry loaded;
        std::string err;
        BOOST_REQUIRE(LoadRegistry(art, &r.hash, loaded, err));
        BOOST_REQUIRE(ValidateForChain(loaded, network_id, 1000, err));
        // The setter refuses it and leaves nothing in force.
        BOOST_CHECK(!SetActiveRegistry(chain, std::make_shared<const Registry>(loaded)));
        BOOST_CHECK(ActiveRegistry(chain) == nullptr);
        // The pinning function refuses it.
        std::shared_ptr<const Registry> out;
        BOOST_CHECK(!PinRegistryForChain(chain, art, r.hash, 1000, out, err));
        BOOST_CHECK_EQUAL(err, "registry-not-allowed-on-this-chain");
        BOOST_CHECK(out == nullptr);
        // Clearing is refused too (there is nothing to clear).
        BOOST_CHECK(!SetActiveRegistry(chain, nullptr));
    }
    BOOST_CHECK(ChainMayHaveRegistry(ChainType::REGTEST));
}

// Pinning on regtest: the right artifact and hash load; each wrong thing refuses.
BOOST_AUTO_TEST_CASE(pin_registry_for_regtest)
{
    const Registry r = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    const Bytes art = EncodeRegistry(r);
    std::shared_ptr<const Registry> out;
    std::string err;
    BOOST_REQUIRE_MESSAGE(PinRegistryForChain(ChainType::REGTEST, art, r.hash, 506, out, err), err);
    BOOST_REQUIRE(out);
    BOOST_CHECK(out->hash == r.hash);
    uint256 other = r.hash;
    *other.begin() ^= 1;
    BOOST_CHECK(!PinRegistryForChain(ChainType::REGTEST, art, other, 506, out, err));
    BOOST_CHECK_EQUAL(err, "registry-hash-mismatch");
    BOOST_CHECK(out == nullptr);
    BOOST_CHECK(!PinRegistryForChain(ChainType::REGTEST, {}, RegistryHash({}), 506, out, err)); // an empty artifact, correctly hashed
    BOOST_CHECK_EQUAL(err, "registry-truncated");
    Registry main_reg = r;
    main_reg.network_id = 0;
    const Bytes main_art = EncodeRegistry(main_reg);
    BOOST_CHECK(!PinRegistryForChain(ChainType::REGTEST, main_art, RegistryHash(main_art), 506, out, err));
    BOOST_CHECK_EQUAL(err, "registry-wrong-network");
    BOOST_CHECK(!PinRegistryForChain(ChainType::REGTEST, art, r.hash, 505, out, err));
    BOOST_CHECK_EQUAL(err, "registry-enforcement-too-close-to-cutoff");
    BOOST_CHECK(out == nullptr);
}

// The carrier interface, through its test double.
BOOST_AUTO_TEST_CASE(carrier_test_double)
{
    CMutableTransaction m1, m2;
    m1.vin.resize(2);
    m2.vin.resize(1);
    m2.nLockTime = 7;
    const CTransaction t1{m1}, t2{m2};
    TestDoubleFactorCarrier c;
    const FactorCarrier& iface = c;
    BOOST_CHECK(!iface.FactorBytes(t1, 0));
    c.Set(t1.GetHash(), 1, {1, 2, 3});
    BOOST_CHECK(!iface.FactorBytes(t1, 0));
    BOOST_REQUIRE(iface.FactorBytes(t1, 1));
    BOOST_CHECK((*iface.FactorBytes(t1, 1) == Bytes{1, 2, 3}));
    BOOST_CHECK(!iface.FactorBytes(t2, 1));
    BOOST_CHECK(!iface.FactorBytes(t2, 0));
}

BOOST_AUTO_TEST_SUITE_END()
