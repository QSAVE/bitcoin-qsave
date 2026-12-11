// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: measurements for the SLH-DSA parameter-set decision.
// One parameter set per process, so that peak memory is that
// set's own.
//
// Usage: slhdsa_measure <parameter-set-name> [sign-iterations] [verify-messages]
//
// Prints one "KEY=VALUE" line per measured quantity. Times are both wall clock
// and process CPU time (getrusage); on a loaded machine the CPU-time minimum is
// the better figure and the wall-clock figures are upper bounds. Record the
// load average alongside (the caller does this; see contrib/qsave/slhdsa/measure.sh).
//
// Keys are fixed public test bytes. Signing is the deterministic variant.

#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

#include <sys/resource.h>

namespace {

using Bytes = std::vector<unsigned char>;

double Wall()
{
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

double Cpu()
{
    rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_utime.tv_sec + ru.ru_utime.tv_usec / 1e6 + ru.ru_stime.tv_sec + ru.ru_stime.tv_usec / 1e6;
}

long MaxRssBytes()
{
    rusage ru;
    getrusage(RUSAGE_SELF, &ru);
#ifdef __APPLE__
    return ru.ru_maxrss; // bytes on macOS
#else
    return ru.ru_maxrss * 1024L; // kilobytes on Linux
#endif
}

struct Timing {
    std::vector<double> wall, cpu;
    void Add(double w, double c)
    {
        wall.push_back(w);
        cpu.push_back(c);
    }
    static double Median(std::vector<double> v)
    {
        std::sort(v.begin(), v.end());
        return v[v.size() / 2];
    }
    static double Min(const std::vector<double>& v) { return *std::min_element(v.begin(), v.end()); }
    void Print(const char* what) const
    {
        std::printf("%s_wall_ms_median=%.4f\n%s_wall_ms_min=%.4f\n%s_cpu_ms_median=%.4f\n%s_cpu_ms_min=%.4f\n%s_samples=%zu\n",
                    what, Median(wall) * 1e3, what, Min(wall) * 1e3, what, Median(cpu) * 1e3, what, Min(cpu) * 1e3, what, wall.size());
    }
};

// The largest number of WOTS+ chain steps one wots_pkFromSig can take, over
// all n-byte messages: steps = sum over the len1 message digits of (15 - digit)
// plus the same over the 3 checksum digits, where the checksum equals the first
// sum. Every checksum value in [0, 15*len1] is reachable, so enumerate it.
uint32_t MaxWotsVerifySteps(uint32_t len1)
{
    uint32_t best = 0;
    for (uint32_t csum = 0; csum <= 15 * len1; ++csum) {
        const uint32_t d0 = (csum >> 8) & 15, d1 = (csum >> 4) & 15, d2 = csum & 15;
        best = std::max(best, csum + (15 - d0) + (15 - d1) + (15 - d2));
    }
    return best;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <parameter-set-name> [sign-iterations] [verify-messages]\n", argv[0]);
        return 2;
    }
    const slhdsa::Params* pp = nullptr;
    for (int b = 0; b < 256; ++b) {
        const slhdsa::Params* q = slhdsa::GetParams(static_cast<uint8_t>(b));
        if (q && std::string(q->name) == argv[1]) pp = q;
    }
    if (!pp) {
        std::fprintf(stderr, "unknown parameter set\n");
        return 2;
    }
    const slhdsa::Params& p = *pp;
    const int sign_iters = argc > 2 ? std::atoi(argv[2]) : 5;
    const int verify_msgs = argc > 3 ? std::atoi(argv[3]) : 20;
    std::printf("parameter_set=%s\nselector=%d\nn=%u\nh=%u\nd=%u\nhp=%u\na=%u\nk=%u\nm=%u\n", p.name, static_cast<int>(p.id), p.n, p.h, p.d, p.hp, p.a, p.k, p.m);
    std::printf("public_key_bytes=%zu\nsecret_key_bytes=%zu\nsignature_bytes=%zu\n", p.pk_bytes, p.sk_bytes, p.sig_bytes);
    std::printf("sha256_implementation=%s\n", SHA256AutoDetect().c_str());
    const long rss_start = MaxRssBytes();

    Bytes s1(p.n), s2(p.n), s3(p.n);
    for (uint32_t i = 0; i < p.n; ++i) {
        s1[i] = static_cast<unsigned char>(i + 1);
        s2[i] = static_cast<unsigned char>(i + 0x41);
        s3[i] = static_cast<unsigned char>(i + 0x81);
    }

    // Key generation.
    slhdsa::SecretKey sk;
    Bytes pk;
    Timing tk;
    slhdsa::HashStats kg_stats;
    for (int i = 0; i < std::max(1, sign_iters); ++i) {
        slhdsa::HashStats st;
        const double w0 = Wall(), c0 = Cpu();
        if (!slhdsa::KeyGenInternal(p.id, s1, s2, s3, sk, pk, &st)) return 1;
        tk.Add(Wall() - w0, Cpu() - c0);
        kg_stats = st;
    }
    tk.Print("keygen");
    std::printf("keygen_sha256_blocks=%llu\nkeygen_sha512_blocks=%llu\n", static_cast<unsigned long long>(kg_stats.sha256_blocks),
                static_cast<unsigned long long>(kg_stats.sha512_blocks));
    const long rss_after_keygen = MaxRssBytes();

    // Signing: a 32-byte message (the Profile S authorization message), empty context.
    std::vector<Bytes> msgs, sigs;
    Timing ts;
    slhdsa::HashStats sg_stats;
    for (int i = 0; i < std::max(sign_iters, verify_msgs); ++i) {
        Bytes msg(32);
        unsigned char seed[4] = {static_cast<unsigned char>(i), static_cast<unsigned char>(i >> 8), 0x51, 0x35};
        CSHA256().Write(seed, 4).Finalize(msg.data());
        // Algorithm 22 message framing, so the stats belong to signing alone.
        Bytes mprime = {0, 0};
        mprime.insert(mprime.end(), msg.begin(), msg.end());
        Bytes sig;
        slhdsa::HashStats st;
        const double w0 = Wall(), c0 = Cpu();
        if (!slhdsa::SignInternal(p.id, sk, mprime, {}, sig, &st)) return 1;
        const double w = Wall() - w0, c = Cpu() - c0;
        if (i < sign_iters) ts.Add(w, c);
        sg_stats = st;
        msgs.push_back(msg);
        sigs.push_back(sig);
        if (static_cast<int>(sigs.size()) >= verify_msgs && i + 1 >= sign_iters) break;
    }
    ts.Print("sign_including_self_check");
    std::printf("sign_sha256_blocks=%llu\nsign_sha512_blocks=%llu\n", static_cast<unsigned long long>(sg_stats.sha256_blocks),
                static_cast<unsigned long long>(sg_stats.sha512_blocks));
    const long rss_after_sign = MaxRssBytes();
    std::printf("peak_rss_bytes_at_start=%ld\npeak_rss_bytes_after_keygen=%ld\npeak_rss_bytes_after_sign=%ld\n", rss_start, rss_after_keygen, rss_after_sign);

    // Verification: every signature, repeated, with the hash-call statistics.
    Timing tv;
    uint64_t f_min = ~uint64_t{0}, f_max = 0, f_sum = 0, c256_sum = 0, c512_sum = 0, c_min = ~uint64_t{0}, c_max = 0;
    slhdsa::HashStats last;
    for (size_t i = 0; i < sigs.size(); ++i) {
        slhdsa::HashStats st;
        if (!slhdsa::Verify(p.id, pk, msgs[i], {}, sigs[i], &st)) return 1;
        last = st;
        f_min = std::min(f_min, st.f_calls);
        f_max = std::max(f_max, st.f_calls);
        f_sum += st.f_calls;
        c256_sum += st.sha256_blocks;
        c512_sum += st.sha512_blocks;
        const uint64_t c = st.sha256_blocks + st.sha512_blocks;
        c_min = std::min(c_min, c);
        c_max = std::max(c_max, c);
        const int reps = 50;
        const double w0 = Wall(), c0 = Cpu();
        for (int r = 0; r < reps; ++r) {
            if (!slhdsa::Verify(p.id, pk, msgs[i], {}, sigs[i])) return 1;
        }
        tv.Add((Wall() - w0) / reps, (Cpu() - c0) / reps);
    }
    tv.Print("verify");
    const double nsig = static_cast<double>(sigs.size());
    std::printf("verify_F_calls_min=%llu\nverify_F_calls_mean=%.1f\nverify_F_calls_max_observed=%llu\n",
                static_cast<unsigned long long>(f_min), f_sum / nsig, static_cast<unsigned long long>(f_max));
    std::printf("verify_H_calls=%llu\nverify_T_calls=%llu\nverify_Hmsg_calls=%llu\n", static_cast<unsigned long long>(last.h_calls),
                static_cast<unsigned long long>(last.t_calls), static_cast<unsigned long long>(last.hmsg_calls));
    std::printf("verify_tweakable_hash_calls_mean=%.1f\n", f_sum / nsig + last.h_calls + last.t_calls + last.hmsg_calls);
    std::printf("verify_sha256_blocks_mean=%.1f\nverify_sha512_blocks_mean=%.1f\nverify_compressions_mean=%.1f\nverify_compressions_min_observed=%llu\nverify_compressions_max_observed=%llu\n",
                c256_sum / nsig, c512_sum / nsig, (c256_sum + c512_sum) / nsig, static_cast<unsigned long long>(c_min), static_cast<unsigned long long>(c_max));
    // Analytic worst case. Each F call is exactly one SHA-256 block for every
    // parameter set (22 + n + 9 <= 64), and nothing else varies with the
    // signature for a fixed message length.
    const uint64_t f_worst = uint64_t{p.k} + uint64_t{p.d} * MaxWotsVerifySteps(2 * p.n);
    const uint64_t fixed = last.sha256_blocks + last.sha512_blocks - last.f_calls;
    std::printf("verify_F_calls_worst_case=%llu\nverify_compressions_worst_case=%llu\n", static_cast<unsigned long long>(f_worst),
                static_cast<unsigned long long>(fixed + f_worst));
    std::printf("verify_tweakable_hash_calls_worst_case=%llu\n",
                static_cast<unsigned long long>(f_worst + last.h_calls + last.t_calls + last.hmsg_calls));
    return 0;
}
