// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: a small coverage-guided mutation driver for the recovery-pool fuzz
// harness (qsave_pool_harness.h), for machines with no fuzzing engine (Apple's
// clang ships the sanitizer runtimes but not libFuzzer). The engine is the one
// in the registered-route driver (wallet/test/fuzz/
// qsave_registered_minifuzz.cpp), copied here so that neither file depends on
// the other. It is NOT libFuzzer: one process, no value profile, no comparison
// tracing, no dictionary, no minimisation. What it has: edge coverage through
// -fsanitize-coverage=trace-pc-guard, a corpus that grows by every input that
// reaches a new edge, and byte-level mutations.
//
// Build: this file and the code under test compiled with
//   -fsanitize=address,undefined -fsanitize-coverage=trace-pc-guard
// Use:   qsave_pool_minifuzz <target> <corpus-dir> <seconds> <rng-seed>
//        targets: control auth records template poolstate pooltx pooltxpair,
//        and selftest-abort, selftest-oob (which must both FAIL).
// The corpus directory is read at start (every file is an input) and every
// input that adds coverage is written to it. On a crash or a broken invariant
// the input being run is written to <corpus-dir>/../crash-<target>.bin first.

#include <test/fuzz/qsave_pool_harness.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <unistd.h>
#include <fcntl.h>
#include <vector>

namespace {
constexpr size_t MAX_GUARDS = size_t{1} << 23;
uint8_t g_hit[MAX_GUARDS];    // reached in the current run
uint8_t g_known[MAX_GUARDS];  // reached in any run so far
uint32_t g_touched[MAX_GUARDS];
size_t g_n_touched = 0;
uint32_t g_guard_count = 0;
bool g_collect = false;

const unsigned char* g_current = nullptr;
size_t g_current_len = 0;
char g_crash_path[1024];

void DumpCurrent()
{
    if (g_current == nullptr) return;
    const int fd = open(g_crash_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    size_t off = 0;
    while (off < g_current_len) {
        const ssize_t n = write(fd, g_current + off, g_current_len - off);
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    close(fd);
    const char msg[] = "\nMINIFUZZ: the input being run was written to the crash file\n";
    (void)!write(2, msg, sizeof(msg) - 1);
}
void OnSignal(int sig)
{
    DumpCurrent();
    std::signal(sig, SIG_DFL);
    std::raise(sig);
}
} // namespace

extern "C" {
void __sanitizer_set_death_callback(void (*callback)(void));
// The two callbacks must not themselves be instrumented.
__attribute__((no_sanitize("coverage"))) void __sanitizer_cov_trace_pc_guard_init(uint32_t* start, uint32_t* stop)
{
    if (start == stop || *start) return;
    for (uint32_t* g = start; g < stop; ++g) *g = ++g_guard_count;
}
__attribute__((no_sanitize("coverage"))) void __sanitizer_cov_trace_pc_guard(uint32_t* guard)
{
    const uint32_t i = *guard;
    if (!g_collect || i == 0 || i >= MAX_GUARDS) return;
    if (!g_hit[i]) {
        g_hit[i] = 1;
        g_touched[g_n_touched++] = i;
    }
}
}

namespace {
using Bytes = std::vector<unsigned char>;
using Target = void (*)(std::span<const unsigned char>);

//! A target with two planted faults, to show that the driver finds its way
//! through nested comparisons by coverage and that a broken invariant and an
//! out-of-bounds read each stop the run and leave the input behind. Run it with
//! target name "selftest-abort" or "selftest-oob"; both must FAIL.
volatile unsigned char g_sink;
void SelfTest(std::span<const unsigned char> in, bool oob)
{
    if (in.size() < 4) return;
    if (in[0] != 'Q') return;
    if (in[1] != 'S') return;
    if (in[2] != 'V') return;
    if (in[3] != '!') return;
    if (oob) {
        g_sink = in.data()[in.size()]; // one byte past the end of the heap buffer
    } else {
        qsave_pool_fuzz::Broken("planted fault reached (this is the self-test)");
    }
}
void SelfTestAbort(std::span<const unsigned char> in) { SelfTest(in, false); }
void SelfTestOob(std::span<const unsigned char> in) { SelfTest(in, true); }

//! Run one input; return the number of edges it reached that no earlier input reached.
size_t RunOne(Target target, const Bytes& in)
{
    g_current = in.data();
    g_current_len = in.size();
    g_n_touched = 0;
    g_collect = true;
    target(in);
    g_collect = false;
    g_current = nullptr;
    size_t fresh = 0;
    for (size_t k = 0; k < g_n_touched; ++k) {
        const uint32_t i = g_touched[k];
        g_hit[i] = 0;
        if (!g_known[i]) {
            g_known[i] = 1;
            ++fresh;
        }
    }
    return fresh;
}

void Mutate(Bytes& b, const std::vector<Bytes>& corpus, std::mt19937_64& rng, size_t max_len)
{
    static const uint32_t interesting[] = {0, 1, 2, 5, 6, 7, 31, 32, 33, 63, 64, 65, 67, 68, 69, 79, 80, 81, 127, 128, 129, 255, 256, 511, 512, 513,
                                           7855, 7856, 7857, 17087, 17088, 17089, 0x7fff, 0x8000, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff};
    const auto pos = [&](size_t n) { return n == 0 ? size_t{0} : static_cast<size_t>(rng() % n); };
    const int rounds = 1 + static_cast<int>(rng() % 4);
    for (int r = 0; r < rounds; ++r) {
        switch (rng() % 12) {
        case 0: // flip one bit
            if (!b.empty()) b[pos(b.size())] ^= static_cast<unsigned char>(1u << (rng() % 8));
            break;
        case 1: // set one byte
            if (!b.empty()) b[pos(b.size())] = static_cast<unsigned char>(rng());
            break;
        case 2: // set one byte to an interesting value
            if (!b.empty()) b[pos(b.size())] = static_cast<unsigned char>(interesting[rng() % std::size(interesting)]);
            break;
        case 3: { // write a little-endian 16- or 32-bit interesting value
            const size_t width = (rng() & 1) ? 2 : 4;
            if (b.size() >= width) {
                const size_t at = pos(b.size() - width + 1);
                const uint32_t v = interesting[rng() % std::size(interesting)];
                for (size_t i = 0; i < width; ++i) b[at + i] = static_cast<unsigned char>(v >> (8 * i));
            }
            break;
        }
        case 4: { // insert random bytes
            const size_t n = 1 + rng() % 8, at = pos(b.size() + 1);
            Bytes ins(n);
            for (auto& c : ins) c = static_cast<unsigned char>(rng());
            b.insert(b.begin() + at, ins.begin(), ins.end());
            break;
        }
        case 5: { // delete a range
            if (b.empty()) break;
            const size_t at = pos(b.size()), n = 1 + rng() % std::min<size_t>(b.size() - at, 64);
            b.erase(b.begin() + at, b.begin() + at + n);
            break;
        }
        case 6: { // duplicate a range
            if (b.empty()) break;
            const size_t at = pos(b.size()), n = 1 + rng() % std::min<size_t>(b.size() - at, 64);
            const Bytes piece(b.begin() + at, b.begin() + at + n);
            b.insert(b.begin() + pos(b.size() + 1), piece.begin(), piece.end());
            break;
        }
        case 7: { // copy a range of another corpus entry over this one
            const Bytes& o = corpus[rng() % corpus.size()];
            if (o.empty() || b.empty()) break;
            const size_t from = pos(o.size()), n = 1 + rng() % std::min<size_t>(o.size() - from, 128), to = pos(b.size());
            for (size_t i = 0; i < n && to + i < b.size(); ++i) b[to + i] = o[from + i];
            break;
        }
        case 8: { // splice: the head of this, the tail of another
            const Bytes& o = corpus[rng() % corpus.size()];
            if (o.empty()) break;
            const size_t cut = pos(b.size() + 1), from = pos(o.size());
            b.resize(cut);
            b.insert(b.end(), o.begin() + from, o.end());
            break;
        }
        case 9: // truncate
            if (!b.empty()) b.resize(pos(b.size()));
            break;
        case 10: { // add or subtract a small number at one byte
            if (!b.empty()) b[pos(b.size())] += static_cast<unsigned char>(static_cast<int>(rng() % 9) - 4);
            break;
        }
        default: { // swap two ranges of equal length
            if (b.size() < 4) break;
            const size_t n = 1 + rng() % std::min<size_t>(b.size() / 2, 32), x = pos(b.size() - n + 1), y = pos(b.size() - n + 1);
            for (size_t i = 0; i < n; ++i) std::swap(b[x + i], b[y + i]);
        }
        }
    }
    if (b.size() > max_len) b.resize(max_len);
}
} // namespace

int main(int argc, char** argv)
{
    if (argc != 5) {
        std::fprintf(stderr, "use: %s <control|auth|records|template|poolstate|pooltx|pooltxpair> <corpus-dir> <seconds> <rng-seed>\n", argv[0]);
        return 2;
    }
    const std::string name = argv[1];
    const std::filesystem::path dir = argv[2];
    const long seconds = std::atol(argv[3]);
    const uint64_t seed = std::strtoull(argv[4], nullptr, 10);
    Target target = name == "selftest-abort" ? &SelfTestAbort : name == "selftest-oob" ? &SelfTestOob : qsave_pool_fuzz::FindTarget(name);
    if (target == nullptr) return 2;
    std::filesystem::create_directories(dir);
    std::snprintf(g_crash_path, sizeof(g_crash_path), "%s", (dir.parent_path() / ("crash-" + name + ".bin")).string().c_str());
    __sanitizer_set_death_callback(DumpCurrent);
    std::signal(SIGABRT, OnSignal);
    std::signal(SIGSEGV, OnSignal);
    std::signal(SIGBUS, OnSignal);

    if (name.rfind("selftest", 0) != 0) (void)qsave_pool_fuzz::GetWorld(); // key generation and signing, outside the coverage map
    std::vector<Bytes> corpus;
    size_t written = 0;
    const auto save = [&](const Bytes& b, const std::string& label) {
        char file[64];
        std::snprintf(file, sizeof(file), "%s-%06zu", label.c_str(), written++);
        std::ofstream f{dir / file, std::ios::binary};
        f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
    };
    size_t seeds_on_disk = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        if (!entry.is_regular_file()) continue;
        std::ifstream f{entry.path(), std::ios::binary};
        Bytes b((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
        RunOne(target, b);
        corpus.push_back(std::move(b));
        ++seeds_on_disk;
    }
    written = seeds_on_disk;
    size_t seeds_built_in = 0;
    if (seeds_on_disk == 0) {
        for (const auto& [label, b] : qsave_pool_fuzz::Seeds(name)) {
            RunOne(target, b);
            corpus.push_back(b);
            save(b, std::string("seed-") + label);
            ++seeds_built_in;
        }
    }
    if (corpus.empty()) corpus.emplace_back();
    size_t max_len = 4096;
    for (const Bytes& b : corpus) max_len = std::max(max_len, b.size() + 4096);
    size_t known = 0;
    for (size_t i = 0; i < MAX_GUARDS; ++i) known += g_known[i];
    std::printf("MINIFUZZ target=%s rng-seed=%llu seconds=%ld seeds-from-directory=%zu seeds-built-in=%zu edges-instrumented=%u edges-after-seeds=%zu max-len=%zu\n",
                name.c_str(), static_cast<unsigned long long>(seed), seconds, seeds_on_disk, seeds_built_in, g_guard_count, known, max_len);
    std::fflush(stdout);

    std::mt19937_64 rng{seed};
    const auto start = std::chrono::steady_clock::now();
    auto last_report = start;
    uint64_t execs = 0, added = 0;
    for (;;) {
        const auto now = std::chrono::steady_clock::now();
        if ((execs & 0xff) == 0) {
            if (now - start >= std::chrono::seconds(seconds)) break;
            if (now - last_report >= std::chrono::seconds(60)) {
                last_report = now;
                std::printf("MINIFUZZ %s t=%llds execs=%llu corpus=%zu edges=%zu\n", name.c_str(),
                            static_cast<long long>(std::chrono::duration_cast<std::chrono::seconds>(now - start).count()),
                            static_cast<unsigned long long>(execs), corpus.size(), known);
                std::fflush(stdout);
            }
        }
        // Favour the recent half of the corpus one time in two.
        const size_t pick = (rng() & 1) ? corpus.size() / 2 + rng() % (corpus.size() - corpus.size() / 2) : rng() % corpus.size();
        Bytes b = corpus[pick];
        Mutate(b, corpus, rng, max_len);
        ++execs;
        const size_t fresh = RunOne(target, b);
        if (fresh > 0) {
            known += fresh;
            ++added;
            save(b, "cov");
            corpus.push_back(std::move(b));
        }
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start).count();
    std::printf("MINIFUZZ DONE target=%s seconds=%lld execs=%llu execs-per-second=%.0f corpus=%zu added-by-coverage=%llu edges=%zu of %u instrumented crashes=0\n",
                name.c_str(), static_cast<long long>(elapsed), static_cast<unsigned long long>(execs), elapsed > 0 ? static_cast<double>(execs) / elapsed : 0.0,
                corpus.size(), static_cast<unsigned long long>(added), known, g_guard_count);
    return 0;
}
