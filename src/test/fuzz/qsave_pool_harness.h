// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the bodies of the recovery-pool fuzz targets, for the small
// coverage-guided driver (qsave_pool_minifuzz.cpp) used where no fuzzing
// engine is installed. Each function takes arbitrary bytes, must not crash or
// read out of bounds, and aborts if an invariant is broken.
//
//   control    the control-structure decoder: whatever decodes must encode
//              back to the input, and validation must not crash on it.
//   auth       the authorization and removal decoders, the same way, under a
//              fixed valid control structure.
//   records    the certificate, veto and release record decoders; the carrier
//              extraction over a transaction made of the input; the witness
//              form of the paired proof transaction.
//   template   the recovery script parser: whatever parses must rebuild to the
//              input byte for byte.
//   poolstate  the pool state table, driven by the input and compared with a
//              plain model after every step, through writes and disconnects.
//   pooltx     THE INVARIANT TARGET. The input is a transaction. It is checked
//              (Phase A, then Phase B) against two coins of a fixed pool: one
//              held in recovery and one pending. If the node accepts it, it
//              must be one of the honest transactions made at start-up (by
//              transaction id, which every signature commits to), or a
//              completion that pays exactly what the pending output commits.
//              Anything else accepted is a coin leaving recovery without the
//              required second factors, and the process aborts.
//   pooltxpair the same under the paired-proof-transaction carrier, where the
//              input is a transaction and its proof transaction.

#ifndef BITCOIN_TEST_FUZZ_QSAVE_POOL_HARNESS_H
#define BITCOIN_TEST_FUZZ_QSAVE_POOL_HARNESS_H

#include <test/util/qsave_pool.h>

#include <chainparams.h>
#include <consensus/qsave/recovery/pool_state.h>
#include <streams.h>
#include <util/chaintype.h>

#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace qsave_pool_fuzz {

using namespace qsave_pool_test;

[[noreturn]] inline void Broken(const char* what)
{
    std::fprintf(stderr, "QSAVE POOL FUZZ INVARIANT BROKEN: %s\n", what);
    std::abort();
}
#define POOL_FUZZ_REQUIRE(cond) \
    do {                        \
        if (!(cond)) ::qsave_pool_fuzz::Broken(#cond); \
    } while (0)

constexpr int R = 150 + 18;       // the height the honest release is valid from
constexpr uint32_t DELAY = 6;     // the primary level's delay

//! One carrier's worth of honest material.
struct Side {
    QSAVEProductionProfile profile;
    HeldCoin held;                 // in recovery since 150
    HeldCoin held2;                // a second coin, for the owner's release
    BuiltRelease release;          // the honest release of `held`
    TemplateCoin pending;          // what it made
    BuiltVeto veto;                // the honest veto of `pending`
    CMutableTransaction completion;
    CMutableTransaction owner;     // the owner's release of `held2`
    std::map<Txid, CMutableTransaction> proofs; // under the pair: the proof transaction of each
    std::vector<Txid> honest;      // release, veto, owner
};

struct World {
    TestPool pool;
    Side plain;
    Side pair;
};

inline Side MakeSide(const TestPool& pool, bool pair_carrier)
{
    Side s;
    s.profile = ProfileFor(pool, 1, 100, pair_carrier);
    s.held = MakeHeldCoin(s.profile, 1);
    s.held2 = MakeHeldCoin(s.profile, 2);
    PairProofs().clear();
    s.release = BuildRelease(s.profile, pool, s.held);
    s.pending = CoinFromOutput(s.profile, s.release.tx, 0, s.release.first_output_meta, R);
    s.veto = BuildVeto(s.profile, pool, {s.pending});
    s.completion = BuildCompletion(s.profile, {s.pending}, {ReleaseSpec{}.destination});
    s.owner = BuildOwnerRelease(s.profile, s.held2, {s.held2.source}, s.held2.nonce, CScript() << OP_0 << Bytes(20, 0x44));
    s.proofs = PairProofs();
    s.honest = {s.release.tx.GetHash(), s.veto.tx.GetHash(), s.owner.GetHash()};
    return s;
}

inline const World& GetWorld()
{
    static const std::unique_ptr<World> world = [] {
        static const ECC_Context ecc; // the classical keys of the holders
        SelectParams(ChainType::REGTEST);
        // The test registry in force and the route doubles registered, for the
        // life of the process.
        static const qsave_test::RecoveryDoublesScope doubles;
        auto w = std::make_unique<World>();
        w->pool = PrimaryBackup(2, 3, DELAY, 20, 3);
        w->plain = MakeSide(w->pool, false);
        w->pair = MakeSide(w->pool, true);
        // The honest transactions are valid, each at its height (or the seeds prove nothing).
        for (const Side* s : {&w->plain, &w->pair}) {
            PairProofs() = s->proofs;
            POOL_FUZZ_REQUIRE(RunPool(s->profile, s->release.tx, {Spent(s->held)}, R).empty());
            POOL_FUZZ_REQUIRE(RunPool(s->profile, s->veto.tx, {Spent(s->pending)}, R + 1).empty());
            POOL_FUZZ_REQUIRE(RunPool(s->profile, s->completion, {Spent(s->pending)}, R + DELAY).empty());
            POOL_FUZZ_REQUIRE(RunPool(s->profile, s->owner, {Spent(s->held2)}, R).empty());
        }
        return w;
    }();
    return *world;
}

inline Bytes TxBytes(const CMutableTransaction& tx)
{
    DataStream ss;
    ss << TX_WITH_WITNESS(tx);
    const auto b = MakeUCharSpan(ss);
    return Bytes(b.begin(), b.end());
}

inline bool ReadTx(std::span<const unsigned char>& in, CMutableTransaction& tx)
{
    try {
        SpanReader r{in};
        r >> TX_WITH_WITNESS(tx);
        in = in.subspan(in.size() - r.size());
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

// ---- control ----------------------------------------------------------------

inline void Control(std::span<const unsigned char> in)
{
    const std::optional<PoolControl> c = DecodePoolControl(in);
    if (!c.has_value()) return;
    const Bytes again = c->Encode();
    POOL_FUZZ_REQUIRE(again.size() == in.size() && std::equal(again.begin(), again.end(), in.begin()));
    std::string error;
    if (ValidatePoolControl(*c, error)) {
        // A structure that validates builds scripts and has a hash.
        (void)PoolControlHash(*c);
        RecoveryScriptMetadata meta;
        QSAVERecoveryProfile rec;
        rec.control = *c;
        const CScript held = BuildRecoveryWitnessScript(meta, rec);
        POOL_FUZZ_REQUIRE(held.size() <= 3600);
        const std::optional<RecoveryScriptMetadata> parsed = ParseRecoveryWitnessScript(Bytes(held.begin(), held.end()), rec);
        POOL_FUZZ_REQUIRE(parsed.has_value() && parsed->kind == TemplateKind::RECOVERY);
    }
}

// ---- auth and removals --------------------------------------------------------

inline void Auth(std::span<const unsigned char> in)
{
    const World& w = GetWorld();
    if (in.empty()) return;
    const PoolControl& control = w.plain.profile.recovery->control;
    const std::span<const unsigned char> body = in.subspan(1);
    if (in[0] & 1) {
        const std::optional<PoolAuth> a = DecodePoolAuth(body, control);
        if (!a.has_value()) return;
        const Bytes again = EncodePoolAuth(*a);
        POOL_FUZZ_REQUIRE(again.size() == body.size() && std::equal(again.begin(), again.end(), body.begin()));
    } else {
        const std::optional<std::vector<RemovalCertificate>> r = DecodeRemovals(body, control);
        if (!r.has_value()) return;
        const Bytes again = EncodeRemovals(*r);
        POOL_FUZZ_REQUIRE(again.size() == body.size() && std::equal(again.begin(), again.end(), body.begin()));
        size_t sigs = 0;
        const char* why = "";
        // Never under a structure without a removal rule.
        POOL_FUZZ_REQUIRE(!CheckRemovalsStructure(control, *r, 0xffff, 1, sigs, why));
        POOL_FUZZ_REQUIRE(!CheckRecordedRemovalsStructure(control, *r, 0, 1, sigs, why));
    }
}

// ---- records ------------------------------------------------------------------

inline void Records(std::span<const unsigned char> in)
{
    const World& w = GetWorld();
    if (in.empty()) return;
    const uint8_t which = in[0] % 5;
    const Bytes body(in.begin() + 1, in.end());
    const std::vector<unsigned char>& magic = w.plain.profile.recovery->recovery_magic;
    switch (which) {
    case 0: {
        const std::optional<ClaimCertificate> c = DecodeClaimCertificate(body);
        if (c.has_value()) POOL_FUZZ_REQUIRE(EncodeClaimCertificate(*c) == body);
        break;
    }
    case 1: {
        const std::optional<VetoRecord> v = DecodeVetoRecord(body);
        if (v.has_value()) {
            POOL_FUZZ_REQUIRE(EncodeVetoRecord(*v) == body);
            POOL_FUZZ_REQUIRE(v->holder2 == 0xff || (v->action == 1 && v->holder2 > v->holder));
        }
        break;
    }
    case 2: {
        const std::optional<ReleaseRecord> r = DecodeReleaseRecord(body);
        if (r.has_value()) POOL_FUZZ_REQUIRE(EncodeReleaseRecord(*r) == body);
        break;
    }
    case 3: {
        // A transaction made of the input: the carrier extraction.
        std::span<const unsigned char> rest{body};
        CMutableTransaction mtx;
        if (!ReadTx(rest, mtx)) break;
        const CTransaction tx{mtx};
        std::vector<RecoveryCarrierPayload> found;
        std::vector<uint32_t> vouts;
        const char* reason = nullptr;
        if (ExtractRecoveryCarriers(tx, magic, found, vouts, reason)) {
            for (const uint32_t v : vouts) POOL_FUZZ_REQUIRE(v < tx.vout.size());
            for (size_t i = 1; i < found.size(); ++i) POOL_FUZZ_REQUIRE(found[i - 1].kind != found[i].kind);
        }
        CarriedRecords carried;
        (void)ReadCarriedRecords(tx, nullptr, w.plain.profile, carried, reason);
        (void)ReadCarriedRecords(tx, &tx, w.pair.profile, carried, reason);
        (void)RecoveryFeeWeight(tx, &tx);
        break;
    }
    default: {
        // The witness form: a stack cut out of the input (u16 length, bytes).
        CMutableTransaction proof;
        proof.vin.resize(1);
        size_t pos = 0;
        while (pos + 2 <= body.size() && proof.vin[0].scriptWitness.stack.size() < 6) {
            const size_t n = body[pos] | (static_cast<size_t>(body[pos + 1]) << 8);
            pos += 2;
            if (n > body.size() - pos) break;
            Bytes item(body.begin() + pos, body.begin() + pos + n);
            // most inputs should get past the magic
            if (item.size() >= 16 && (item[0] & 1)) std::copy(magic.begin(), magic.end(), item.begin());
            proof.vin[0].scriptWitness.stack.push_back(std::move(item));
            pos += n;
        }
        std::vector<RecoveryCarrierPayload> out;
        const char* reason = nullptr;
        const CTransaction ptx{proof};
        if (ReadPairRecordWitness(ptx, magic, out, reason)) {
            POOL_FUZZ_REQUIRE(!out.empty() && out.size() <= 3 && out.size() == ptx.vin[0].scriptWitness.stack.size());
            for (size_t i = 0; i < out.size(); ++i) {
                POOL_FUZZ_REQUIRE(IsWitnessCarriedKind(out[i].kind) && !out[i].payload.empty());
                if (i > 0) POOL_FUZZ_REQUIRE(static_cast<uint8_t>(out[i - 1].kind) < static_cast<uint8_t>(out[i].kind));
            }
            // one form: building the witness from what was read gives the same stack
            POOL_FUZZ_REQUIRE(BuildPairRecordWitness(magic, out) == ptx.vin[0].scriptWitness.stack);
            POOL_FUZZ_REQUIRE(IsPairRecordWitness(ptx, magic));
        }
        break;
    }
    }
}

// ---- template -----------------------------------------------------------------

inline void Template(std::span<const unsigned char> in)
{
    const World& w = GetWorld();
    const QSAVERecoveryProfile& rec = *w.plain.profile.recovery;
    const Bytes script(in.begin(), in.end());
    const std::optional<RecoveryScriptMetadata> meta = ParseRecoveryWitnessScript(script, rec);
    if (!meta.has_value()) return;
    const CScript again = BuildRecoveryWitnessScript(*meta, rec);
    POOL_FUZZ_REQUIRE(again.size() == script.size() && std::equal(again.begin(), again.end(), script.begin()));
    if (meta->kind == TemplateKind::PENDING || meta->kind == TemplateKind::VETOED) {
        const RecoveryScriptMetadata origin = OriginMetadata(*meta);
        POOL_FUZZ_REQUIRE(origin.kind == TemplateKind::RECOVERY || origin.kind == TemplateKind::RESERVE);
    }
}

// ---- pool state ---------------------------------------------------------------

struct FuzzStore final : PoolStateStore {
    std::map<StateBytes, StateBytes> m;
    std::optional<StateBytes> ReadPoolState(const StateBytes& key) const override
    {
        const auto it = m.find(key);
        return it == m.end() ? std::nullopt : std::optional<StateBytes>{it->second};
    }
    std::vector<std::pair<StateBytes, StateBytes>> ScanPoolState(const StateBytes& from, const StateBytes& to) const override
    {
        std::vector<std::pair<StateBytes, StateBytes>> out;
        for (auto it = m.lower_bound(from); it != m.end() && it->first < to; ++it) out.emplace_back(*it);
        return out;
    }
};

inline void PoolStateTable(std::span<const unsigned char> in)
{
    constexpr int HOLDERS = 5, FLOOR = 2, BASE = 1000;
    const uint256 profiles[2] = {uint256{0x11}, uint256{0x22}};
    FuzzStore disk;
    PoolState st{disk};
    // The model: for each profile, holder -> height recorded; height -> value released.
    std::map<int, int> removed[2];
    std::map<int, int64_t> released[2];
    int height = BASE; // the next block to connect
    const auto check = [&] {
        for (int p = 0; p < 2; ++p) {
            for (const int probe : {BASE, height - 1, height, height + 1, height + 40}) {
                uint16_t recorded = 0, in_force = 0;
                for (const auto& [holder, h] : removed[p]) {
                    if (h < probe) recorded |= static_cast<uint16_t>(1u << holder);
                    if (h + 3 < probe) in_force |= static_cast<uint16_t>(1u << holder);
                }
                POOL_FUZZ_REQUIRE(st.RemovalsRecorded(profiles[p], probe) == recorded);
                POOL_FUZZ_REQUIRE(st.RemovalsInForce(profiles[p], 3, probe) == in_force);
                for (const uint32_t window : {uint32_t{0}, uint32_t{1}, uint32_t{2}, uint32_t{7}, uint32_t{100000}}) {
                    int64_t sum = 0;
                    if (window > 1) {
                        for (const auto& [h, amount] : released[p]) {
                            if (h < probe && static_cast<int64_t>(h) >= static_cast<int64_t>(probe) - window + 1) sum += amount;
                        }
                    }
                    POOL_FUZZ_REQUIRE(st.ReleasedInWindow(profiles[p], window, probe) == sum);
                }
            }
        }
    };
    size_t pos = 0;
    while (pos < in.size()) {
        const uint8_t op = in[pos++];
        switch (op % 4) {
        case 0: { // connect a block with up to three effects
            PoolBlockEffects fx;
            const size_t n = (op >> 2) % 4;
            for (size_t i = 0; i < n && pos + 1 < in.size(); ++i, pos += 2) {
                const int p = in[pos] & 1;
                if (in[pos] & 2) {
                    const int holder = in[pos + 1] % (HOLDERS + 1); // one that does not exist, sometimes
                    fx.removals.push_back({profiles[p], static_cast<uint8_t>(holder), HOLDERS, FLOOR});
                    if (holder < HOLDERS && !removed[p].count(holder) && static_cast<int>(removed[p].size()) + 1 <= HOLDERS - FLOOR) {
                        removed[p][holder] = height;
                    }
                } else {
                    const int64_t amount = static_cast<int64_t>(in[pos + 1]) - 3; // zero and negative, sometimes
                    fx.released.push_back({profiles[p], amount});
                    if (amount > 0) released[p][height] += amount;
                }
            }
            st.ConnectBlock(fx, height);
            ++height;
            break;
        }
        case 1: { // disconnect the tip
            if (height == BASE) break;
            --height;
            st.DisconnectBlock(height);
            for (int p = 0; p < 2; ++p) {
                std::erase_if(removed[p], [&](const auto& e) { return e.second == height; });
                released[p].erase(height);
            }
            break;
        }
        case 2: { // write to disk
            for (const auto& [k, v] : st.Pending()) {
                if (v) {
                    disk.m[k] = *v;
                } else {
                    disk.m.erase(k);
                }
            }
            st.ClearPending();
            break;
        }
        default: // an empty block
            st.ConnectBlock(PoolBlockEffects{}, height);
            ++height;
            break;
        }
        check();
    }
    // Disconnect everything: nothing is left, in memory or after a write.
    while (height > BASE) {
        --height;
        st.DisconnectBlock(height);
    }
    for (const auto& [k, v] : st.Pending()) {
        if (v) {
            disk.m[k] = *v;
        } else {
            disk.m.erase(k);
        }
    }
    st.ClearPending();
    POOL_FUZZ_REQUIRE(disk.m.empty());
}

// ---- whole transactions ---------------------------------------------------------

//! Phase A then Phase B for `tx` (with `proof` under the pair) over the two
//! coins of the side, at `height`. True when the node accepts it.
inline bool Accepts(const Side& s, const CTransaction& tx, const CTransaction* proof, int height)
{
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    view.AddCoin(s.held.outpoint, Coin{s.held.txout, 150, false}, false);
    view.AddCoin(s.held2.outpoint, Coin{s.held2.txout, 150, false}, false);
    view.AddCoin(s.pending.outpoint, Coin{s.pending.txout, R, false}, false);
    for (const CTxIn& in : tx.vin) {
        if (!view.HaveCoin(in.prevout)) return false; // the node would not get this far
    }
    DeploymentState dep;
    dep.optional_active = true;
    dep.mandatory_active = true;
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = 0;
    if (!CheckQSAVEStructureAndCost(tx, view, height, dep, s.profile, state, job, cost, proof)) return false;
    if (!job.has_value()) return true;
    TxValidationState b_state;
    return VerifyQSAVEProofs(*job, tx, s.profile, GetGlobalQSAVEVerifierRegistry(), b_state);
}

inline void CheckAccepted(const Side& s, const CTransaction& tx)
{
    // Only transactions that spend one of the pool's coins matter here.
    bool pool_input = false;
    for (const CTxIn& in : tx.vin) {
        pool_input |= in.prevout == s.held.outpoint || in.prevout == s.held2.outpoint || in.prevout == s.pending.outpoint;
    }
    if (!pool_input) return;
    for (const Txid& id : s.honest) {
        if (tx.GetHash() == id) return;
    }
    // Not an honest signed transaction: the only other thing that may be
    // accepted is the completion, which carries no signature and can do one thing.
    POOL_FUZZ_REQUIRE(tx.vin.size() == 1 && tx.vin[0].prevout == s.pending.outpoint);
    POOL_FUZZ_REQUIRE(tx.vout.size() == s.completion.vout.size());
    for (size_t i = 0; i < tx.vout.size(); ++i) POOL_FUZZ_REQUIRE(tx.vout[i] == s.completion.vout[i]);
}

inline int HeightFor(uint8_t selector)
{
    static const int heights[] = {R, R + 1, R + static_cast<int>(DELAY) - 1, R + static_cast<int>(DELAY), R - 1, 150, R + 500, 100};
    return heights[selector % std::size(heights)];
}

inline void PoolTx(std::span<const unsigned char> in)
{
    const World& w = GetWorld();
    if (in.empty()) return;
    const int height = HeightFor(in[0]);
    std::span<const unsigned char> rest = in.subspan(1);
    CMutableTransaction mtx;
    if (!ReadTx(rest, mtx)) return;
    const CTransaction tx{mtx};
    if (Accepts(w.plain, tx, nullptr, height)) CheckAccepted(w.plain, tx);
}

inline void PoolTxPair(std::span<const unsigned char> in)
{
    const World& w = GetWorld();
    if (in.empty()) return;
    const int height = HeightFor(in[0]);
    std::span<const unsigned char> rest = in.subspan(1);
    CMutableTransaction mtx, mproof;
    if (!ReadTx(rest, mtx)) return;
    const bool has_proof = ReadTx(rest, mproof);
    const CTransaction tx{mtx};
    const CTransaction proof{mproof};
    if (Accepts(w.pair, tx, has_proof ? &proof : nullptr, height)) CheckAccepted(w.pair, tx);
}

using Target = void (*)(std::span<const unsigned char>);
inline Target FindTarget(const std::string& name)
{
    if (name == "control") return &Control;
    if (name == "auth") return &Auth;
    if (name == "records") return &Records;
    if (name == "template") return &Template;
    if (name == "poolstate") return &PoolStateTable;
    if (name == "pooltx") return &PoolTx;
    if (name == "pooltxpair") return &PoolTxPair;
    return nullptr;
}


// ---- seeds ----------------------------------------------------------------------

inline std::vector<std::pair<std::string, Bytes>> Seeds(const std::string& target)
{
    if (FindTarget(target) == nullptr) return {}; // the driver's self-tests have no seeds and need no world
    const World& w = GetWorld();
    std::vector<std::pair<std::string, Bytes>> out;
    const auto with = [](uint8_t first, const Bytes& b) {
        Bytes r{first};
        r.insert(r.end(), b.begin(), b.end());
        return r;
    };
    if (target == "control") {
        out.emplace_back("structure-i", w.pool.control.Encode());
        out.emplace_back("draft", DraftStructure().control.Encode());
        TestPool a = PrimaryBackup(3, 5, 6, 20, 5);
        a.control.veto_fix = VetoFix::REMOVAL_RECORDED_AND_LAPSE;
        a.control.min_veto_holders = 3;
        a.control.veto_confirm_blocks = 5;
        a.control.removal_effect_delay_blocks = 7;
        a.control.rate_limit_sats = 1000000;
        a.control.rate_window_blocks = 144;
        out.emplace_back("switches", a.control.Encode());
    } else if (target == "auth") {
        out.emplace_back("release-auth", with(1, EncodePoolAuth(w.plain.release.auth)));
        const RemovalCertificate cert = MakeRemoval(w.plain.profile, w.pool, 2, 5000, {0, 1});
        out.emplace_back("removal", with(0, EncodeRemovals({cert})));
    } else if (target == "records") {
        const auto payload_of = [&](const CMutableTransaction& tx, RecordKind kind) {
            std::vector<RecoveryCarrierPayload> found;
            std::vector<uint32_t> vouts;
            const char* reason = nullptr;
            ExtractRecoveryCarriers(CTransaction{tx}, w.plain.profile.recovery->recovery_magic, found, vouts, reason);
            for (const auto& p : found) {
                if (p.kind == kind) return p.payload;
            }
            return Bytes{};
        };
        out.emplace_back("certificate", with(0, payload_of(w.plain.release.tx, RecordKind::CLAIM_CERT)));
        out.emplace_back("veto", with(1, payload_of(w.plain.veto.tx, RecordKind::VETO)));
        out.emplace_back("veto-two", with(1, Bytes{1, 1, 0, 2}));
        out.emplace_back("release", with(2, payload_of(w.plain.owner, RecordKind::RELEASE)));
        out.emplace_back("tx-release", with(3, TxBytes(w.plain.release.tx)));
        out.emplace_back("tx-pair-release", with(3, TxBytes(w.pair.release.tx)));
        const auto it = w.pair.proofs.find(w.pair.release.tx.GetHash());
        if (it != w.pair.proofs.end()) {
            Bytes stack;
            for (const Bytes& item : it->second.vin[0].scriptWitness.stack) {
                stack.push_back(item.size() & 0xff);
                stack.push_back((item.size() >> 8) & 0xff);
                stack.insert(stack.end(), item.begin(), item.end());
            }
            out.emplace_back("witness-stack", with(4, stack));
        }
    } else if (target == "template") {
        const QSAVERecoveryProfile& rec = *w.plain.profile.recovery;
        out.emplace_back("recovery", ScriptBytes(w.plain.held.witness_script));
        out.emplace_back("pending", ScriptBytes(w.plain.pending.witness_script));
        out.emplace_back("reserve", ScriptBytes(BuildRecoveryWitnessScript(w.plain.release.reserve_meta, rec)));
        RecoveryScriptMetadata vetoed = w.plain.pending.meta;
        vetoed.kind = TemplateKind::VETOED;
        vetoed.state.pending_height = R;
        vetoed.state.veto_holder = 1;
        out.emplace_back("vetoed", ScriptBytes(BuildRecoveryWitnessScript(vetoed, rec)));
    } else if (target == "poolstate") {
        out.emplace_back("ops", Bytes{0x04, 0x02, 0x01, 0x04, 0x00, 0x50, 0x03, 0x02, 0x08, 0x03, 0x04, 0x02, 0x60, 0x01, 0x02, 0x01, 0x01});
    } else if (target == "pooltx" || target == "pooltxpair") {
        const Side& s = target == "pooltx" ? w.plain : w.pair;
        const auto add = [&](const char* name, uint8_t height_selector, const CMutableTransaction& tx) {
            Bytes b = with(height_selector, TxBytes(tx));
            if (target == "pooltxpair") {
                const auto it = s.proofs.find(tx.GetHash());
                if (it != s.proofs.end()) {
                    const Bytes p = TxBytes(it->second);
                    b.insert(b.end(), p.begin(), p.end());
                }
            }
            out.emplace_back(name, std::move(b));
        };
        add("release", 0, s.release.tx);
        add("veto", 1, s.veto.tx);
        add("completion", 3, s.completion);
        add("owner", 0, s.owner);
        // The cracked-key release: every classical signature, no Profile S signature.
        ReleaseSpec cracked;
        cracked.omit_auth = true;
        add("cracked-release", 0, BuildRelease(s.profile, w.pool, s.held, cracked).tx);
        VetoSpec cracked_veto;
        cracked_veto.omit_auth = true;
        add("cracked-veto", 1, BuildVeto(s.profile, w.pool, {s.pending}, cracked_veto).tx);
    }
    return out;
}

} // namespace qsave_pool_fuzz

#endif // BITCOIN_TEST_FUZZ_QSAVE_POOL_HARNESS_H
