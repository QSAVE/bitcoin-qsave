// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the registered-route anchor index and the check of when advance
// registration ends: record structure,
// the in-memory index, the chainstate database (including a simulated crash in
// the middle of a flush), and reorganisations of a real chain across the height
// at which advance registration ends and across the enforcement height.

#include <chain.h>
#include <coins.h>
#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/validation.h>
#include <node/utxo_snapshot.h>
#include <primitives/block.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <util/translation.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <set>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

using namespace QSAVE::registered;
using qsave_registered_test::MakeFillerRecord;
using qsave_registered_test::MakeRegistry;
using qsave_registered_test::RecordScript;

namespace {
using Bytes = std::vector<unsigned char>;

struct MemoryStore final : AnchorStore {
    std::map<uint256, Anchor> anchors;
    std::optional<Anchor> ReadAnchor(const uint256& id) const override
    {
        const auto it = anchors.find(id);
        if (it == anchors.end()) return std::nullopt;
        return it->second;
    }
    //! What CCoinsViewDB::BatchWrite does.
    void Commit(AnchorIndex& idx)
    {
        for (const auto& [id, a] : idx.PendingAnchors()) {
            if (a) anchors[id] = *a; else anchors.erase(id);
        }
        idx.ClearPending();
    }
};

CBlock BlockWith(const std::vector<std::vector<Bytes>>& records_per_tx)
{
    CBlock b;
    CMutableTransaction cb;
    cb.vin.resize(1);
    cb.vout.emplace_back(50, CScript() << OP_TRUE);
    b.vtx.push_back(MakeTransactionRef(cb));
    uint32_t n = 0;
    for (const auto& recs : records_per_tx) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.nLockTime = ++n;
        tx.vout.emplace_back(1, CScript() << OP_TRUE);
        for (const Bytes& r : recs) tx.vout.emplace_back(0, RecordScript(r));
        b.vtx.push_back(MakeTransactionRef(tx));
    }
    return b;
}

AddressTag TagOf(const Bytes& record)
{
    AddressTag t;
    std::copy(record.begin() + 68, record.end(), t.begin());
    return t;
}
} // namespace

BOOST_AUTO_TEST_SUITE(qsave_registered_anchor_tests)

// A
// record on chain carries neither the script nor the source proof, so its
// address tag cannot be checked when it is mined. A junk checkable record
// that carries the tag of another record's address is anchored under its own
// id like any structurally valid record, and is NOT indexed under that tag;
// nor is the honest record. The tag is checked where a record is used
// (qsave_registered_spend_tests/checkable_record_tag_is_recomputed).
BOOST_AUTO_TEST_CASE(a_junk_record_is_not_indexed_under_another_address_tag)
{
    const Registry reg = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 10);
    MemoryStore store;
    AnchorIndex idx{store};
    const Bytes honest = MakeFillerRecord(0x43, 2);
    Bytes junk = MakeFillerRecord(0x43, 9);
    AddressTag victim_tag{};
    for (size_t i = 0; i < victim_tag.size(); ++i) victim_tag[i] = static_cast<unsigned char>(0xa0 + i);
    Bytes victim = honest;
    std::copy(victim_tag.begin(), victim_tag.end(), victim.begin() + 68); // the tag is outside the checksum
    std::copy(victim_tag.begin(), victim_tag.end(), junk.begin() + 68);
    BOOST_REQUIRE(TagOf(junk) == victim_tag && TagOf(victim) == victim_tag);
    BOOST_REQUIRE(RecordId(junk) != RecordId(victim));

    BOOST_CHECK_EQUAL(idx.ConnectBlock(BlockWith({{victim}, {junk}}), 5, reg), 2U);
    BOOST_CHECK(idx.Get(RecordId(victim)) && idx.Get(RecordId(junk))); // both anchored, by id
    // The index has no table by tag:
    // the pending changes are the two anchors and nothing else.
    BOOST_CHECK_EQUAL(idx.PendingAnchors().size(), 2U);
    store.Commit(idx);
    BOOST_CHECK_EQUAL(store.anchors.size(), 2U);
    BOOST_CHECK_EQUAL(idx.DisconnectBlock(BlockWith({{victim}, {junk}}), 5, reg), 2U);
    store.Commit(idx);
    BOOST_CHECK(store.anchors.empty());
}

BOOST_FIXTURE_TEST_CASE(record_structure, BasicTestingSetup)
{
    const Registry reg = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 500);
    RecordView v;
    const Bytes r41 = MakeFillerRecord(0x41, 1), r43 = MakeFillerRecord(0x43, 2);
    BOOST_CHECK_EQUAL(r41.size(), 68U);
    BOOST_CHECK_EQUAL(r43.size(), 80U);
    BOOST_REQUIRE(CheckRecordStructure(r41, reg, v));
    BOOST_CHECK(!v.has_address_tag);
    BOOST_CHECK_EQUAL(v.authority_profile, 0x03);
    BOOST_REQUIRE(CheckRecordStructure(r43, reg, v));
    BOOST_CHECK(v.has_address_tag);
    BOOST_CHECK(RecordId(r41) != RecordId(r43));

    int tried = 0, rejected = 0;
    const auto reject = [&](Bytes r, const char* what) {
        ++tried;
        RecordView out;
        if (!CheckRecordStructure(r, reg, out)) ++rejected;
        else BOOST_ERROR(std::string("structure accepted: ") + what);
    };
    const auto refix = [](Bytes r) { // recompute the checksum after an edit
        const auto c = QSAVE::seedproof::qd4recon::TaggedHash("QD4/v1/checksum", std::span<const unsigned char>{r}.first(64));
        std::copy(c.begin(), c.begin() + 4, r.begin() + 64);
        return r;
    };
    const auto edit = [&](Bytes r, size_t off, unsigned char val) {
        r[off] = val;
        return refix(r);
    };
    reject(edit(r41, 0, 'X'), "magic");
    reject(edit(r41, 3, 0x02), "version");
    reject(edit(r41, 4, 0x40), "unknown format");
    reject(edit(r41, 4, 0x42), "batch format, which this entry does not accept");
    reject(edit(r41, 4, 0x43), "format 0x43 at 68 bytes");
    reject(edit(r43, 4, 0x41), "format 0x41 at 80 bytes");
    reject(edit(r41, 5, 0x00), "mainnet record on regtest");
    reject(edit(r41, 6, 0x02), "authority profile with no registry entry");
    reject(edit(r41, 7, 0x02), "source profile the entry does not list");
    for (size_t i = 0; i < 64; ++i) { // any body bit without a new checksum
        Bytes r = r41;
        r[i] ^= 0x01;
        reject(r, "body bit flipped, checksum not recomputed");
    }
    for (size_t i = 64; i < 68; ++i) {
        Bytes r = r41;
        r[i] ^= 0x80;
        reject(r, "checksum byte");
    }
    reject(Bytes(r41.begin(), r41.end() - 1), "67 bytes");
    reject(Bytes(r43.begin(), r43.end() - 1), "79 bytes");
    {
        Bytes r = r43;
        r.push_back(0);
        reject(r, "81 bytes");
        reject({}, "empty");
    }
    BOOST_CHECK_EQUAL(tried, rejected);

    // The carrier script shape: exactly OP_RETURN and one minimal push.
    std::span<const unsigned char> payload;
    const CScript s41 = RecordScript(r41), s43 = RecordScript(r43);
    BOOST_CHECK_EQUAL(s41.size(), 70U);
    BOOST_CHECK_EQUAL(s43.size(), 83U);
    BOOST_CHECK(ExtractRecordPayload(s41, payload));
    BOOST_CHECK(payload.size() == 68 && std::equal(payload.begin(), payload.end(), r41.begin()));
    BOOST_CHECK(ExtractRecordPayload(s43, payload));
    BOOST_CHECK(payload.size() == 80 && std::equal(payload.begin(), payload.end(), r43.begin()));
    int s_tried = 0, s_rejected = 0;
    const auto reject_script = [&](const CScript& s, const char* what) {
        ++s_tried;
        std::span<const unsigned char> p;
        if (!ExtractRecordPayload(s, p)) ++s_rejected;
        else BOOST_ERROR(std::string("script accepted: ") + what);
    };
    const auto raw = [](std::initializer_list<unsigned char> head, const Bytes& body) {
        Bytes b(head);
        b.insert(b.end(), body.begin(), body.end());
        return CScript(b.begin(), b.end());
    };
    reject_script(raw({OP_RETURN, OP_PUSHDATA1, 68}, r41), "68 bytes pushed with OP_PUSHDATA1");
    reject_script(raw({OP_RETURN, OP_PUSHDATA2, 80, 0}, r43), "80 bytes pushed with OP_PUSHDATA2");
    reject_script(raw({OP_RETURN, OP_PUSHDATA2, 68, 0}, r41), "68 bytes pushed with OP_PUSHDATA2");
    reject_script(raw({68}, r41), "no OP_RETURN");
    reject_script(raw({OP_NOP, 68}, r41), "another first opcode");
    reject_script(CScript() << OP_RETURN << r41 << OP_TRUE, "an opcode after the push");
    reject_script(CScript() << OP_RETURN << r41 << r41, "two pushes");
    reject_script(CScript() << OP_RETURN << OP_0 << r41, "a push before the record");
    reject_script(CScript() << OP_RETURN << Bytes(r41.begin(), r41.end() - 1), "67-byte push");
    reject_script(CScript() << OP_RETURN << Bytes(69, 1), "69-byte push");
    reject_script(CScript() << OP_RETURN << Bytes(79, 1), "79-byte push");
    reject_script(CScript() << OP_RETURN << Bytes(81, 1), "81-byte push");
    reject_script(CScript() << OP_RETURN, "bare OP_RETURN");
    reject_script(CScript(), "empty script");
    BOOST_CHECK_EQUAL(s_tried, s_rejected);
    BOOST_TEST_MESSAGE("RECORD STRUCTURE NEGATIVES tried=" << tried << " rejected=" << rejected << "; SCRIPT SHAPE NEGATIVES tried=" << s_tried
                                                           << " rejected=" << s_rejected);
}

BOOST_FIXTURE_TEST_CASE(index_connect_disconnect, BasicTestingSetup)
{
    for (const CutoffRule rule : {CutoffRule::INCLUSIVE, CutoffRule::EXCLUSIVE}) {
        const Registry reg = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 10, rule);
        const int last = rule == CutoffRule::INCLUSIVE ? 10 : 9; // the last height that is indexed
        MemoryStore store;
        AnchorIndex idx{store};
        const Bytes a = MakeFillerRecord(0x41, 1), b = MakeFillerRecord(0x43, 2), c = MakeFillerRecord(0x43, 6), d = MakeFillerRecord(0x41, 4);
        const Bytes wrong_net = MakeFillerRecord(0x41, 5, /*network_id=*/0), wrong_profile = MakeFillerRecord(0x41, 5, 3, 0x09);
        BOOST_REQUIRE(TagOf(b) == TagOf(c)); // two checkable records under one tag

        // Height 5: a, and two records the registry does not accept. b appears twice in the block.
        const CBlock b5 = BlockWith({{a, wrong_net}, {wrong_profile, b}, {b}});
        BOOST_CHECK_EQUAL(idx.ConnectBlock(b5, 5, reg), 2U);
        BOOST_CHECK((idx.Get(RecordId(a)) == Anchor{5, 1, 1}));
        BOOST_CHECK((idx.Get(RecordId(b)) == Anchor{5, 2, 2})); // the first of the two places
        BOOST_CHECK(!idx.Get(RecordId(wrong_net)) && !idx.Get(RecordId(wrong_profile)));
        store.Commit(idx);
        BOOST_CHECK(idx.PendingAnchors().empty());
        BOOST_CHECK((idx.Get(RecordId(a)) == Anchor{5, 1, 1}));

        // The last indexed height: a again (keeps its earlier anchor) and c.
        const CBlock b_last = BlockWith({{a, c}});
        BOOST_CHECK_EQUAL(idx.ConnectBlock(b_last, last, reg), 1U);
        BOOST_CHECK((idx.Get(RecordId(a)) == Anchor{5, 1, 1}));
        BOOST_CHECK((idx.Get(RecordId(c)) == Anchor{last, 1, 2}));
        // Nothing is indexed under a tag: the tag of a record
        // cannot be checked when it is mined.

        // One past it: nothing is indexed, whatever the block holds.
        const CBlock b_after = BlockWith({{d, a}});
        BOOST_CHECK_EQUAL(idx.ConnectBlock(b_after, last + 1, reg), 0U);
        BOOST_CHECK(!idx.Get(RecordId(d)));

        // Disconnect in reverse. The block after advance registration ends removes nothing.
        BOOST_CHECK_EQUAL(idx.DisconnectBlock(b_after, last + 1, reg), 0U);
        BOOST_CHECK((idx.Get(RecordId(a)) == Anchor{5, 1, 1}));
        // The later block that repeated `a` does not remove it; it removes c.
        BOOST_CHECK_EQUAL(idx.DisconnectBlock(b_last, last, reg), 1U);
        BOOST_CHECK(idx.Get(RecordId(a)));
        BOOST_CHECK(!idx.Get(RecordId(c)));
        store.Commit(idx);
        BOOST_CHECK_EQUAL(idx.DisconnectBlock(b5, 5, reg), 2U);
        BOOST_CHECK(!idx.Get(RecordId(a)) && !idx.Get(RecordId(b)));
        BOOST_CHECK(store.anchors.size() == 2); // not on disk until committed
        store.Commit(idx);
        BOOST_CHECK(store.anchors.empty());

        // On another branch the same record may land at another height.
        BOOST_CHECK_EQUAL(idx.ConnectBlock(BlockWith({{a}}), 7, reg), 1U);
        BOOST_CHECK((idx.Get(RecordId(a)) == Anchor{7, 1, 1}));
    }
}

// The chainstate database: the index is written with the coins and the tip,
// is absent if they were not written, and a crash part-way through a flush
// leaves the transition marker together with the NEW index.
BOOST_FIXTURE_TEST_CASE(database_and_crash_consistency, BasicTestingSetup)
{
    const Registry reg = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 10);
    const fs::path dir = m_args.GetDataDirBase() / "qsave_anchor_db";
    const Bytes a = MakeFillerRecord(0x41, 1), b = MakeFillerRecord(0x43, 2), c = MakeFillerRecord(0x43, 6);
    const uint256 tip1{uint256::ONE}, tip2{uint256{2}}, tip3{uint256{3}};
    const auto open = [&](CoinsViewOptions opts = {}) {
        return std::make_unique<CCoinsViewDB>(DBParams{.path = dir, .cache_bytes = 1 << 20, .memory_only = false, .wipe_data = false}, opts);
    };
    const auto add_coins = [](CCoinsViewCache& cache, uint32_t salt, int n) {
        for (int i = 0; i < n; ++i) {
            cache.AddCoin(COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(salt)}), static_cast<uint32_t>(i)},
                          Coin{CTxOut{1, CScript() << OP_TRUE}, 1, false}, false);
        }
    };

    // 1. Tip 1 with records a and b: written together.
    {
        auto db = open();
        BOOST_CHECK_EQUAL(db->QsaveAnchors().ConnectBlock(BlockWith({{a, b}}), 5, reg), 2U);
        BOOST_CHECK(!db->ReadAnchor(RecordId(a))); // pending only
        CCoinsViewCache cache{db.get()};
        add_coins(cache, 1, 3);
        cache.SetBestBlock(tip1);
        cache.Flush();
        BOOST_CHECK(db->QsaveAnchors().PendingAnchors().empty());
    }
    {
        auto db = open();
        BOOST_CHECK(db->GetBestBlock() == tip1);
        BOOST_CHECK((db->ReadAnchor(RecordId(a)) == Anchor{5, 1, 1}));
        BOOST_CHECK((db->ReadAnchor(RecordId(b)) == Anchor{5, 1, 2}));

        // 2. A block is connected in memory (c added) and the process stops
        // before any flush: neither the coins nor the index moved.
        BOOST_CHECK_EQUAL(db->QsaveAnchors().ConnectBlock(BlockWith({{c}}), 6, reg), 1U);
        BOOST_CHECK(db->QsaveAnchors().Get(RecordId(c)));
    }
    {
        auto db = open();
        BOOST_CHECK(db->GetBestBlock() == tip1);
        BOOST_CHECK(!db->ReadAnchor(RecordId(c)));
        BOOST_CHECK(db->ReadAnchor(RecordId(a)));
    }

    // 3. A crash in the middle of the flush from tip 1 to tip 2, in which block
    // 5 was disconnected (a and b leave) and another block 5 connected (c
    // enters). The child process writes with a one-byte batch limit and the
    // node's own crash simulation, so it exits after the first partial batch.
    const pid_t pid = fork();
    BOOST_REQUIRE(pid >= 0);
    if (pid == 0) {
        auto db = open(CoinsViewOptions{.batch_write_bytes = 1, .simulate_crash_ratio = 1});
        db->QsaveAnchors().DisconnectBlock(BlockWith({{a, b}}), 5, reg);
        db->QsaveAnchors().ConnectBlock(BlockWith({{c}}), 5, reg);
        CCoinsViewCache cache{db.get()};
        add_coins(cache, 2, 50);
        cache.SetBestBlock(tip2);
        cache.Flush();  // exits inside (simulated crash, exit code 0)
        _Exit(3);       // not reached if the crash was simulated
    }
    int status = 0;
    BOOST_REQUIRE_EQUAL(waitpid(pid, &status, 0), pid);
    BOOST_REQUIRE(WIFEXITED(status));
    BOOST_REQUIRE_EQUAL(WEXITSTATUS(status), 0); // 0 = the simulated crash; 3 = the flush completed
    {
        auto db = open();
        // The database is marked as in transition from tip 1 to tip 2 ...
        BOOST_CHECK(db->GetBestBlock().IsNull());
        const std::vector<uint256> heads = db->GetHeadBlocks();
        BOOST_REQUIRE_EQUAL(heads.size(), 2U);
        BOOST_CHECK(heads[0] == tip2 && heads[1] == tip1);
        // ... only some of the coins of tip 2 are there ...
        int coins = 0;
        for (uint32_t i = 0; i < 50; ++i) coins += db->HaveCoin(COutPoint{Txid::FromUint256(uint256{2}), i});
        BOOST_CHECK(coins >= 1 && coins < 50);
        // ... and the index is already entirely tip 2's.
        BOOST_CHECK(!db->ReadAnchor(RecordId(a)));
        BOOST_CHECK(!db->ReadAnchor(RecordId(b)));
        BOOST_CHECK((db->ReadAnchor(RecordId(c)) == Anchor{5, 1, 1}));

        // Completing the move (what ReplayBlocks ends with) leaves it so.
        CCoinsViewCache cache{db.get()};
        add_coins(cache, 2, 50);
        cache.SetBestBlock(tip2);
        cache.Flush();
        BOOST_CHECK(db->GetBestBlock() == tip2);
        BOOST_CHECK(db->GetHeadBlocks().empty());
        BOOST_CHECK(db->ReadAnchor(RecordId(c)) && !db->ReadAnchor(RecordId(a)));
    }
    // 4. Erasure reaches disk too.
    {
        auto db = open();
        db->QsaveAnchors().DisconnectBlock(BlockWith({{c}}), 5, reg);
        CCoinsViewCache cache{db.get()};
        add_coins(cache, 3, 1);
        cache.SetBestBlock(tip3);
        cache.Flush();
    }
    {
        auto db = open();
        BOOST_CHECK(db->GetBestBlock() == tip3);
        BOOST_CHECK(!db->ReadAnchor(RecordId(c)));
    }
}

struct RegisteredChainSetup : TestChain100Setup {
    static constexpr int CUTOFF = 103;
    static constexpr int ENFORCEMENT = CUTOFF + 6;
    std::map<int, int> coinbase_spent_at; //!< coinbase index -> height of the block that spent it, on the active chain

    RegisteredChainSetup()
    {
        BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(MakeRegistry(slhdsa::ParamSet::SHA2_128S, CUTOFF))));
    }
    ~RegisteredChainSetup() { SetActiveRegistry(ChainType::REGTEST, nullptr); }

    int Height() { return WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height()); }

    //! Mine one block holding one transaction with the given record outputs.
    CBlock Mine(const std::vector<Bytes>& records, uint8_t branch = 0)
    {
        std::vector<CMutableTransaction> txs;
        if (!records.empty()) {
            int idx = 0;
            while (coinbase_spent_at.count(idx)) ++idx; // the oldest coinbase not spent on the active chain
            const CTransactionRef& cb = m_coinbase_txns.at(idx);
            std::vector<CTxOut> outs;
            outs.emplace_back(cb->vout[0].nValue - 10000, CScript() << OP_TRUE);
            for (const Bytes& r : records) outs.emplace_back(0, RecordScript(r));
            txs.push_back(CreateValidTransaction({cb}, {COutPoint{cb->GetHash(), 0}}, idx + 1, {coinbaseKey}, outs, std::nullopt, std::nullopt).first);
            coinbase_spent_at[idx] = Height() + 1;
        }
        const int before = Height();
        const CBlock block = CreateAndProcessBlock(txs, CScript() << std::vector<unsigned char>(33, static_cast<unsigned char>(branch + 2)) << OP_CHECKSIG);
        BOOST_REQUIRE_EQUAL(Height(), before + 1);
        return block;
    }

    void InvalidateAt(int height)
    {
        CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain()[height]);
        BOOST_REQUIRE(pindex);
        BlockValidationState state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(state, pindex));
        BOOST_REQUIRE_EQUAL(Height(), height - 1);
        std::erase_if(coinbase_spent_at, [&](const auto& kv) { return kv.second >= height; });
    }

    std::optional<Anchor> Get(const Bytes& record)
    {
        LOCK(cs_main);
        return m_node.chainman->ActiveChainstate().CoinsDB().QsaveAnchors().Get(RecordId(record));
    }
    //! What is on disk, after forcing a flush: must equal what Get reports.
    std::optional<Anchor> GetFlushed(const Bytes& record)
    {
        m_node.chainman->ActiveChainstate().ForceFlushStateToDisk();
        LOCK(cs_main);
        CCoinsViewDB& db = m_node.chainman->ActiveChainstate().CoinsDB();
        BOOST_CHECK(db.QsaveAnchors().PendingAnchors().empty());
        return db.ReadAnchor(RecordId(record));
    }
};

// A real chain. Advance registration ends at 103, inclusive; enforcement 109.
BOOST_FIXTURE_TEST_CASE(reorganisation_across_cutoff_and_enforcement, RegisteredChainSetup)
{
    const Bytes a = MakeFillerRecord(0x41, 1), b = MakeFillerRecord(0x43, 2), c = MakeFillerRecord(0x41, 3), d = MakeFillerRecord(0x43, 4),
                e = MakeFillerRecord(0x41, 5);
    BOOST_REQUIRE_EQUAL(Height(), 100);
    std::string err;
    BOOST_REQUIRE(ValidateForChain(*ActiveRegistry(ChainType::REGTEST), 3, ENFORCEMENT, err));

    Mine({a});       // 101
    Mine({b, a});    // 102: b, and a again
    Mine({c});       // 103: advance registration ends
    Mine({d});       // 104: after advance registration ends
    BOOST_CHECK((Get(a) == Anchor{101, 1, 1}));
    BOOST_CHECK((Get(b) == Anchor{102, 1, 1}));
    BOOST_CHECK((Get(c) == Anchor{103, 1, 1}));
    BOOST_CHECK(!Get(d));
    BOOST_CHECK((GetFlushed(c) == Anchor{103, 1, 1}));
    BOOST_CHECK(!GetFlushed(d));

    // Reorganise across the height at which advance registration ends: blocks
    // 102 to 104 go, and a branch on
    // which d is mined AT that height and b AFTER it takes their place.
    InvalidateAt(102);
    BOOST_CHECK((Get(a) == Anchor{101, 1, 1})); // block 102's repeat of a removed nothing
    BOOST_CHECK(!Get(b) && !Get(c) && !Get(d));
    BOOST_CHECK(!GetFlushed(b));
    Mine({}, 1);     // 102'
    Mine({d}, 1);    // 103'
    Mine({b, e}, 1); // 104'
    BOOST_CHECK((Get(a) == Anchor{101, 1, 1}));
    BOOST_CHECK((Get(d) == Anchor{103, 1, 1})); // within advance registration on this branch
    BOOST_CHECK(!Get(b));                       // outside it on this branch
    BOOST_CHECK(!Get(c) && !Get(e));
    BOOST_CHECK((GetFlushed(d) == Anchor{103, 1, 1}));
    BOOST_CHECK(!GetFlushed(b) && !GetFlushed(c));

    // Reorganise across the enforcement height: nothing after advance registration ends is
    // ever indexed, so the index is the same before, during and after.
    while (Height() < ENFORCEMENT + 1) Mine({c}, 1); // records after advance registration ends, up to 110
    const auto snapshot = [&] { return std::vector<std::optional<Anchor>>{Get(a), Get(b), Get(c), Get(d), Get(e)}; };
    const auto before = snapshot();
    BOOST_CHECK(!Get(c));
    InvalidateAt(ENFORCEMENT - 1); // tip falls to 107, below the enforcement height
    BOOST_CHECK(snapshot() == before);
    while (Height() < ENFORCEMENT + 2) Mine({e}, 2);  // and back above it, on a third branch
    BOOST_CHECK(snapshot() == before);
    BOOST_CHECK((GetFlushed(a) == Anchor{101, 1, 1}));
    BOOST_CHECK((GetFlushed(d) == Anchor{103, 1, 1}));

    // A reorganisation that removes every record block.
    InvalidateAt(101);
    for (const Bytes* r : {&a, &b, &c, &d, &e}) BOOST_CHECK(!Get(*r));
    BOOST_CHECK(!GetFlushed(a) && !GetFlushed(d));
}

// Back-fill: a registry put in force when blocks mined before advance
// registration ends are already connected; a registry replaced by another; a registry taken away; and a node
// that no longer has the blocks.
BOOST_FIXTURE_TEST_CASE(backfill_marker_and_rebuild, RegisteredChainSetup)
{
    const Bytes a = MakeFillerRecord(0x41, 1), b = MakeFillerRecord(0x43, 2), c = MakeFillerRecord(0x41, 3), d = MakeFillerRecord(0x43, 4);
    Chainstate& cs = m_node.chainman->ActiveChainstate();
    const auto marker = [&] { return WITH_LOCK(cs_main, return cs.CoinsDB().ReadQsaveAnchorMarker()); };
    const auto on_disk = [&] { return WITH_LOCK(cs_main, return cs.CoinsDB().QsaveCountAnchorsOnDisk()); };
    const auto set_have_data = [&](int height, bool have) {
        LOCK(cs_main);
        CBlockIndex* pindex = m_node.chainman->ActiveChain()[height];
        if (have) pindex->nStatus |= BLOCK_HAVE_DATA; else pindex->nStatus &= ~BLOCK_HAVE_DATA;
    };
    std::string err;

    // The chain grows to 104 with NO registry in force: nothing is indexed, no marker.
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
    Mine({a});    // 101
    Mine({b, a}); // 102
    Mine({c});    // 103
    Mine({d});    // 104
    cs.ForceFlushStateToDisk();
    BOOST_REQUIRE(cs.SyncQsaveAnchorIndex(err));
    BOOST_CHECK(!marker());
    BOOST_CHECK_EQUAL(on_disk(), 0U);

    // 1. A registry (advance registration ends at 103) is put in force. The startup step finds no marker and rebuilds from blocks.
    const Registry reg103 = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 103);
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(reg103)));
    BOOST_CHECK(!Get(a)); // the gap the marker exists to detect
    BOOST_REQUIRE_MESSAGE(cs.SyncQsaveAnchorIndex(err), err);
    BOOST_CHECK((marker() == AnchorMarker{reg103.hash, 0}));
    BOOST_CHECK((Get(a) == Anchor{101, 1, 1}));
    BOOST_CHECK((Get(b) == Anchor{102, 1, 1}));
    BOOST_CHECK((Get(c) == Anchor{103, 1, 1}));
    BOOST_CHECK(!Get(d));
    BOOST_CHECK_EQUAL(on_disk(), 3U);
    // The table's keys must not make the chainstate look like the pre-0.15 format
    // (a node refuses to restart when they do).
    BOOST_CHECK(!WITH_LOCK(cs_main, return cs.CoinsDB().NeedsUpgrade()));

    // 2. The same registry at the next start: the marker matches and nothing is rebuilt.
    // Shown by making a needed block unavailable: a rebuild would fail, a no-op does not.
    set_have_data(102, false);
    BOOST_CHECK(cs.SyncQsaveAnchorIndex(err));
    BOOST_CHECK_EQUAL(on_disk(), 3U);

    // 3. Another registry (advance registration ends at 102) on a node that lacks block 102: refused,
    // with a message, and NOTHING is changed on disk.
    const Registry reg102 = MakeRegistry(slhdsa::ParamSet::SHA2_128S, 102);
    BOOST_REQUIRE(reg102.hash != reg103.hash);
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(reg102)));
    BOOST_CHECK(!cs.SyncQsaveAnchorIndex(err));
    BOOST_CHECK(err.find("block 102 is not on disk") != std::string::npos);
    BOOST_CHECK(err.find("-reindex") != std::string::npos);
    BOOST_CHECK((marker() == AnchorMarker{reg103.hash, 0}));
    BOOST_CHECK_EQUAL(on_disk(), 3U);
    // A block whose index says it is there but that cannot be read is refused too.
    // (Not constructed here: it needs a damaged block file.)

    // 4. With the block back, the rebuild for the other registry succeeds and the table changes with it.
    set_have_data(102, true);
    BOOST_REQUIRE_MESSAGE(cs.SyncQsaveAnchorIndex(err), err);
    BOOST_CHECK((marker() == AnchorMarker{reg102.hash, 0}));
    BOOST_CHECK(Get(a) && Get(b));
    BOOST_CHECK(!Get(c)); // 103 is now after advance registration ends
    BOOST_CHECK_EQUAL(on_disk(), 2U);

    // 5. Blocks AFTER advance registration ends are not needed: a node pruned of 103 and 104 still rebuilds.
    set_have_data(103, false);
    set_have_data(104, false);
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(MakeRegistry(slhdsa::ParamSet::SHA2_128F, 102))));
    BOOST_REQUIRE_MESSAGE(cs.SyncQsaveAnchorIndex(err), err);
    BOOST_CHECK_EQUAL(on_disk(), 2U);
    set_have_data(103, true);
    set_have_data(104, true);

    // 6. The registry is taken away. A table that is kept would go stale, and a
    // table that is erased cannot always be rebuilt, so the start is refused
    // and nothing is changed ...
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
    BOOST_CHECK(!cs.SyncQsaveAnchorIndex(err));
    BOOST_CHECK(err.find("no registry is in force") != std::string::npos);
    BOOST_CHECK(err.find("-qsavedropanchortable") != std::string::npos);
    BOOST_CHECK(marker().has_value());
    BOOST_CHECK_EQUAL(on_disk(), 2U);
    // ... unless the operator asks for the table to be erased. A later start
    // with a registry then rebuilds and cannot inherit a stale table.
    BOOST_REQUIRE(cs.SyncQsaveAnchorIndex(err, /*drop_table_if_no_registry=*/true));
    BOOST_CHECK(!marker());
    BOOST_CHECK_EQUAL(on_disk(), 0U);
    Mine({MakeFillerRecord(0x41, 9)}); // 105, unindexed
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(MakeRegistry(slhdsa::ParamSet::SHA2_128S, 105))));
    BOOST_REQUIRE(cs.SyncQsaveAnchorIndex(err));
    BOOST_CHECK_EQUAL(on_disk(), 5U); // a, b, c, d and the record at 105
    BOOST_CHECK((Get(MakeFillerRecord(0x41, 9)) == Anchor{105, 1, 1}));

    // 7. A marker with another starting height is not accepted as complete.
    {
        LOCK(cs_main);
        cs.CoinsDB().QsaveReplaceTable(AnchorMarker{ActiveRegistry(ChainType::REGTEST)->hash, 50}, nullptr);
    }
    BOOST_CHECK_EQUAL(on_disk(), 0U);
    BOOST_REQUIRE(cs.SyncQsaveAnchorIndex(err));
    BOOST_CHECK_EQUAL(on_disk(), 5U);
    BOOST_CHECK_EQUAL(marker()->from_height, 0);

    // The rebuilt table is then maintained block by block as before.
    InvalidateAt(105);
    BOOST_CHECK(!Get(MakeFillerRecord(0x41, 9)));
    BOOST_CHECK((Get(c) == Anchor{103, 1, 1}));
}

// With no registry in force nothing is indexed.
BOOST_FIXTURE_TEST_CASE(inactive_without_registry, RegisteredChainSetup)
{
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
    const Bytes a = MakeFillerRecord(0x41, 1);
    Mine({a});
    BOOST_CHECK(!Get(a));
    // A registry for another network cannot be put in force here at all.
    Registry other = MakeRegistry(slhdsa::ParamSet::SHA2_128S, CUTOFF);
    other.network_id = 0;
    BOOST_CHECK(!SetActiveRegistry(ChainType::REGTEST, std::make_shared<const Registry>(other)));
    Mine({MakeFillerRecord(0x41, 2, /*network_id=*/0)});
    BOOST_CHECK(!Get(MakeFillerRecord(0x41, 2, 0)));
}

// A UTXO snapshot is refused while a registry is in force.
BOOST_FIXTURE_TEST_CASE(snapshot_refused, RegisteredChainSetup)
{
    AutoFile no_file{nullptr};
    const node::SnapshotMetadata metadata{m_node.chainman->GetParams().MessageStart(), uint256::ONE, 1};
    const auto res = m_node.chainman->ActivateSnapshot(no_file, metadata, /*in_memory=*/true);
    BOOST_REQUIRE(!res);
    BOOST_CHECK(util::ErrorString(res).original.find("registered-route anchor index") != std::string::npos);
    // Without a registry the refusal is the ordinary one (an unknown base block), not this one.
    BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, nullptr));
    const auto res2 = m_node.chainman->ActivateSnapshot(no_file, metadata, /*in_memory=*/true);
    BOOST_REQUIRE(!res2);
    BOOST_CHECK(util::ErrorString(res2).original.find("registered-route anchor index") == std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
