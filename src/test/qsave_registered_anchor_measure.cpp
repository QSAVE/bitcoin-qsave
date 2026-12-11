// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: measurements of the registered-route anchor table. Not a test of
// behaviour: it does nothing unless the environment variable
// QSAVE_ANCHOR_MEASURE names an output file, and then it writes key=value
// lines there. Run by contrib/qsave/registered/measure_anchor.sh, which records
// the load average around it.
//
//   1. Bytes per record on disk: a chainstate database (LevelDB, as the node
//      opens it) holding 1,000,000 synthetic records, for the 68-byte format
//      and for the 80-byte checkable format (which adds a tag entry).
//   2. Time for the index to take one block, with 0, 100 and 2,000 records in a
//      block of 2,000 transactions, with the table empty and with 1,000,000
//      records already on disk; and the time to write that block's entries.
//   3. The same block sizes through the node's own block connection, with a
//      registry in force and with none (the difference is the index's cost).

#include <coins.h>
#include <consensus/qsave/registered/anchor_index.h>
#include <consensus/qsave/registered/record.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <primitives/block.h>
#include <random.h>
#include <script/script.h>
#include <test/util/qsave_registered.h>
#include <test/util/setup_common.h>
#include <txdb.h>
#include <util/fs.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <map>
#include <string>
#include <vector>

using namespace QSAVE::registered;

namespace {
using Bytes = std::vector<unsigned char>;
using Clock = std::chrono::steady_clock;

double Ms(Clock::duration d) { return std::chrono::duration<double, std::milli>(d).count(); }

//! A structurally valid record whose contents are a counter.
Bytes CounterRecord(uint8_t format_id, uint64_t n)
{
    Bytes r{'Q', 'D', '4', 0x01, format_id, 3, 0x03, 0x01, 0x02, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < 4; ++i) r[11 + i] = static_cast<unsigned char>(n >> (8 * (3 - i))); // item index
    const auto h = QSAVE::seedproof::qd4recon::TaggedHash("QSAVE/measure/root", std::span<const unsigned char>{reinterpret_cast<const unsigned char*>(&n), 8});
    r.insert(r.end(), h.begin(), h.end());         // commitment_root
    r.insert(r.end(), h.begin(), h.begin() + 16);  // scan_tag
    const auto c = QSAVE::seedproof::qd4recon::TaggedHash("QD4/v1/checksum", r);
    r.insert(r.end(), c.begin(), c.begin() + 4);
    if (format_id == 0x43) r.insert(r.end(), h.begin() + 16, h.begin() + 28); // a distinct address tag per record
    return r;
}

//! A block of `txs` transactions, each with one payment output; the first
//! `records` of them also carry one record output.
CBlock MeasureBlock(size_t txs, size_t records, uint8_t format_id, uint64_t& counter)
{
    CBlock block;
    for (size_t t = 0; t < txs; ++t) {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(t)}), static_cast<uint32_t>(t)};
        tx.vout.emplace_back(1000, CScript() << OP_0 << Bytes(20, static_cast<unsigned char>(t)));
        if (t < records) tx.vout.emplace_back(0, qsave_registered_test::RecordScript(CounterRecord(format_id, counter++)));
        block.vtx.push_back(MakeTransactionRef(tx));
    }
    return block;
}

uint64_t DirBytes(const fs::path& dir)
{
    uint64_t total = 0;
    for (const auto& e : fs::recursive_directory_iterator(dir)) {
        if (e.is_regular_file()) total += e.file_size();
    }
    return total;
}

struct Stats {
    double min, median;
};
Stats Of(std::vector<double> v)
{
    std::sort(v.begin(), v.end());
    return {v.front(), v[v.size() / 2]};
}
} // namespace

BOOST_AUTO_TEST_SUITE(qsave_registered_anchor_measure)

BOOST_FIXTURE_TEST_CASE(table_size_and_connect_time, BasicTestingSetup)
{
    const char* out_path = std::getenv("QSAVE_ANCHOR_MEASURE");
    if (out_path == nullptr) {
        BOOST_TEST_MESSAGE("QSAVE_ANCHOR_MEASURE not set: nothing measured");
        return;
    }
    const size_t total = std::getenv("QSAVE_ANCHOR_MEASURE_RECORDS") ? std::strtoull(std::getenv("QSAVE_ANCHOR_MEASURE_RECORDS"), nullptr, 10) : 1'000'000;
    std::ofstream out{out_path};
    const Registry reg = qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, 100'000'000);
    constexpr size_t BLOCK_TXS = 2000;
    constexpr size_t CACHE = 8 << 20;
    out << "records_target=" << total << "\nblock_transactions=" << BLOCK_TXS << "\nleveldb_cache_bytes=" << CACHE << "\n";

    for (const uint8_t format : {uint8_t{0x41}, uint8_t{0x43}}) {
        const std::string f = format == 0x41 ? "format41" : "format43";
        const fs::path dir = m_args.GetDataDirBase() / fs::u8path("qsave_anchor_measure_" + f);
        uint64_t counter = (uint64_t{format} << 40);
        const auto open = [&](bool wipe, bool compact) {
            return std::make_unique<CCoinsViewDB>(DBParams{.path = dir, .cache_bytes = CACHE, .memory_only = false, .wipe_data = wipe, .options = DBOptions{.force_compact = compact}}, CoinsViewOptions{});
        };
        std::map<std::string, std::vector<double>> t; // times in ms
        int height = 1;
        uint64_t empty_bytes = 0;
        std::vector<uint256> sample_ids;
        {
            auto db = open(/*wipe=*/true, false);
            const auto flush = [&] {
                CCoinsViewCache cache{db.get()};
                cache.SetBestBlock(uint256{static_cast<uint8_t>(height & 0xff)});
                const auto t0 = Clock::now();
                cache.Flush();
                return Ms(Clock::now() - t0);
            };
            flush();
            empty_bytes = DirBytes(dir);
            // Connect time with the table EMPTY.
            for (const size_t n : {size_t{0}, size_t{100}, size_t{2000}}) {
                for (int rep = 0; rep < 9; ++rep) {
                    uint64_t scratch = (uint64_t{0xee} << 48) + rep * 10000 + n;
                    const CBlock block = MeasureBlock(BLOCK_TXS, n, format, scratch);
                    const auto t0 = Clock::now();
                    const size_t added = db->QsaveAnchors().ConnectBlock(block, height, reg);
                    t["connect_empty_table_records_" + std::to_string(n)].push_back(Ms(Clock::now() - t0));
                    BOOST_REQUIRE_EQUAL(added, n);
                    const auto t1 = Clock::now();
                    BOOST_REQUIRE_EQUAL(db->QsaveAnchors().DisconnectBlock(block, height, reg), n);
                    t["disconnect_empty_table_records_" + std::to_string(n)].push_back(Ms(Clock::now() - t1));
                    db->QsaveAnchors().ClearPending();
                }
            }
            // Load: blocks of 2,000 records, flushed every 50 blocks (100,000 records per flush).
            const auto load_start = Clock::now();
            size_t loaded = 0;
            while (loaded < total) {
                const size_t n = std::min<size_t>(BLOCK_TXS, total - loaded);
                const CBlock block = MeasureBlock(n, n, format, counter);
                if (sample_ids.size() < 5000) {
                    for (size_t k = 0; k < 10 && k < block.vtx.size(); ++k) {
                        std::span<const unsigned char> payload;
                        BOOST_REQUIRE(ExtractRecordPayload(block.vtx[k]->vout[1].scriptPubKey, payload));
                        sample_ids.push_back(RecordId(payload));
                    }
                }
                BOOST_REQUIRE_EQUAL(db->QsaveAnchors().ConnectBlock(block, height++, reg), n);
                loaded += n;
                if (height % 50 == 0 || loaded == total) t["flush_100000_records"].push_back(flush());
            }
            out << f << "_load_seconds=" << Ms(Clock::now() - load_start) / 1000 << "\n";
            out << f << "_records_on_disk=" << db->QsaveCountAnchorsOnDisk() << "\n";
            BOOST_REQUIRE_EQUAL(db->QsaveCountAnchorsOnDisk(), total);
        }
        const uint64_t as_written = DirBytes(dir);
        { auto db = open(false, /*compact=*/true); }
        const uint64_t compacted = DirBytes(dir);
        out << f << "_empty_database_bytes=" << empty_bytes << "\n";
        out << f << "_bytes_as_written=" << as_written << "\n" << f << "_bytes_after_compaction=" << compacted << "\n";
        out << f << "_bytes_per_record_as_written=" << static_cast<double>(as_written - empty_bytes) / total << "\n";
        out << f << "_bytes_per_record_after_compaction=" << static_cast<double>(compacted - empty_bytes) / total << "\n";
        out << f << "_key_value_bytes_per_record_before_leveldb=" << (format == 0x41 ? 33 + 12 : 33 + 12 + 45 + 1) << "\n";
        {
            // Connect time with the table FULL, on a freshly opened database (cold LevelDB cache).
            auto db = open(false, false);
            for (const size_t n : {size_t{0}, size_t{100}, size_t{2000}}) {
                for (int rep = 0; rep < 9; ++rep) {
                    uint64_t scratch = (uint64_t{0xdd} << 48) + rep * 10000 + n;
                    const CBlock block = MeasureBlock(BLOCK_TXS, n, format, scratch);
                    const auto t0 = Clock::now();
                    const size_t added = db->QsaveAnchors().ConnectBlock(block, height, reg);
                    t["connect_full_table_records_" + std::to_string(n)].push_back(Ms(Clock::now() - t0));
                    BOOST_REQUIRE_EQUAL(added, n);
                    db->QsaveAnchors().ClearPending();
                }
            }
            // A block that repeats 2,000 records already in the table (every lookup hits; nothing is added).
            {
                uint64_t again = (uint64_t{format} << 40);
                const CBlock block = MeasureBlock(BLOCK_TXS, BLOCK_TXS, format, again);
                for (int rep = 0; rep < 9; ++rep) {
                    const auto t0 = Clock::now();
                    BOOST_REQUIRE_EQUAL(db->QsaveAnchors().ConnectBlock(block, height, reg), 0U);
                    t["connect_full_table_2000_duplicates"].push_back(Ms(Clock::now() - t0));
                }
            }
            // Lookups: records that are there, and records that are not.
            FastRandomContext rng{uint256{7}};
            std::vector<double> hit, miss;
            for (int rep = 0; rep < 5; ++rep) {
                const auto t0 = Clock::now();
                size_t found = 0;
                for (const uint256& id : sample_ids) found += db->ReadAnchor(id).has_value();
                hit.push_back(Ms(Clock::now() - t0) * 1000 / sample_ids.size());
                BOOST_REQUIRE_EQUAL(found, sample_ids.size());
                const auto t1 = Clock::now();
                for (size_t k = 0; k < sample_ids.size(); ++k) found += db->ReadAnchor(rng.rand256()).has_value();
                miss.push_back(Ms(Clock::now() - t1) * 1000 / sample_ids.size());
                BOOST_REQUIRE_EQUAL(found, sample_ids.size());
            }
            out << f << "_lookup_hit_microseconds_min=" << Of(hit).min << "\n" << f << "_lookup_hit_microseconds_median=" << Of(hit).median << "\n";
            out << f << "_lookup_miss_microseconds_min=" << Of(miss).min << "\n" << f << "_lookup_miss_microseconds_median=" << Of(miss).median << "\n";
        }
        for (const auto& [name, v] : t) {
            out << f << "_" << name << "_ms_min=" << Of(v).min << "\n" << f << "_" << name << "_ms_median=" << Of(v).median << "\n" << f << "_" << name << "_runs=" << v.size() << "\n";
        }
        fs::remove_all(dir);
    }
}

// The same block sizes through the node's own block connection (ProcessNewBlock
// on a regtest chain), with a registry in force and with none.
BOOST_FIXTURE_TEST_CASE(connect_time_in_the_node, TestChain100Setup)
{
    const char* out_path = std::getenv("QSAVE_ANCHOR_MEASURE");
    if (out_path == nullptr) return;
    std::ofstream out{out_path, std::ios::app};
    const auto registry = std::make_shared<const Registry>(qsave_registered_test::MakeRegistry(slhdsa::ParamSet::SHA2_128S, 100'000'000));
    uint64_t counter = uint64_t{0xcc} << 48;
    int coinbase = 0;
    for (const bool with_registry : {false, true}) {
        BOOST_REQUIRE(SetActiveRegistry(ChainType::REGTEST, with_registry ? registry : nullptr));
        for (const size_t n : {size_t{0}, size_t{100}, size_t{2000}}) {
            std::vector<double> ms;
            for (int rep = 0; rep < 7; ++rep) {
                // One transaction carrying all n record outputs (a real block would spread them; the index does the same work).
                const CTransactionRef& cb = m_coinbase_txns.at(coinbase++);
                std::vector<CTxOut> outs;
                outs.emplace_back(cb->vout[0].nValue - 100000, CScript() << OP_TRUE);
                for (size_t k = 0; k < n; ++k) outs.emplace_back(0, qsave_registered_test::RecordScript(CounterRecord(0x41, counter++)));
                const CMutableTransaction tx = CreateValidTransaction({cb}, {COutPoint{cb->GetHash(), 0}}, coinbase, {coinbaseKey}, outs, std::nullopt, std::nullopt).first;
                const CBlock block = CreateBlock({tx}, CScript() << OP_TRUE);
                const auto shared = std::make_shared<const CBlock>(block);
                const auto t0 = Clock::now();
                BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(shared, true, true, nullptr));
                ms.push_back(Ms(Clock::now() - t0));
                BOOST_REQUIRE(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()) == block.GetHash());
            }
            out << "node_process_new_block_" << (with_registry ? "registry" : "no_registry") << "_records_" << n << "_ms_min=" << Of(ms).min << "\n";
            out << "node_process_new_block_" << (with_registry ? "registry" : "no_registry") << "_records_" << n << "_ms_median=" << Of(ms).median << "\n";
        }
    }
    SetActiveRegistry(ChainType::REGTEST, nullptr);
}

BOOST_AUTO_TEST_SUITE_END()
