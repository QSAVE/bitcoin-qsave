// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: runs the official NIST ACVP SLH-DSA vector files (keyGen, sigGen,
// sigVer; revision FIPS205) against crypto/slhdsa.{h,cpp} and
// crypto/slhdsa_sign.{h,cpp}, for every SHA-2 parameter set.
//
// The vector files are not committed (about 140 MB). Fetch them with
// contrib/qsave/slhdsa/fetch_acvp_vectors.sh, which pins the upstream commit
// and the SHA-256 of every file.
//
// Usage: test_slhdsa_acvp <vector-dir> [<prehash-digest-file>]
//   <vector-dir> holds SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json
//   <prehash-digest-file> (optional) holds lines "<mode> <tcId> <hex PH(M)>"
//   written by contrib/qsave/slhdsa/acvp_prehash_digests.py, for the HashSLH-DSA
//   groups whose pre-hash function the node does not have. HashSLH-DSA is NOT a
//   consensus interface; those groups are run only because they exercise
//   slh_verify_internal / slh_sign_internal on further official inputs.
//
// Exit code 0 only if every SHA-2 test case ran and matched.

#include <crypto/sha256.h>
#include <crypto/sha3.h>
#include <crypto/sha512.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>
#include <test/slhdsa_negatives.h>

#include <univalue.h>

#include <cstdio>
#include <fstream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

int HexVal(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes Hex(const std::string& s)
{
    Bytes out;
    if (s.size() % 2) {
        std::fprintf(stderr, "odd-length hex\n");
        std::exit(2);
    }
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = HexVal(s[i]), lo = HexVal(s[i + 1]);
        if (hi < 0 || lo < 0) {
            std::fprintf(stderr, "bad hex\n");
            std::exit(2);
        }
        out.push_back(static_cast<unsigned char>(hi * 16 + lo));
    }
    return out;
}

UniValue Load(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        std::fprintf(stderr, "cannot open %s\n", path.c_str());
        std::exit(2);
    }
    std::stringstream ss;
    ss << f.rdbuf();
    UniValue v;
    if (!v.read(ss.str())) {
        std::fprintf(stderr, "cannot parse %s\n", path.c_str());
        std::exit(2);
    }
    return v;
}

std::optional<slhdsa::ParamSet> ParamSetFromName(const std::string& name)
{
    for (uint8_t b = 0; b < 255; ++b) {
        const slhdsa::Params* p = slhdsa::GetParams(b);
        if (p && name == p->name) return p->id;
    }
    return std::nullopt;
}

// DER OID 2.16.840.1.101.3.4.2.x of the pre-hash function (FIPS 205 section
// 10.2.2 and NIST CSOR hashAlgs arc).
std::optional<unsigned char> HashOidArc(const std::string& alg)
{
    static const std::map<std::string, unsigned char> M = {
        {"SHA2-256", 1}, {"SHA2-384", 2}, {"SHA2-512", 3}, {"SHA2-224", 4},
        {"SHA2-512/224", 5}, {"SHA2-512/256", 6}, {"SHA3-224", 7}, {"SHA3-256", 8},
        {"SHA3-384", 9}, {"SHA3-512", 10}, {"SHAKE-128", 11}, {"SHAKE-256", 12}};
    auto it = M.find(alg);
    if (it == M.end()) return std::nullopt;
    return it->second;
}

std::optional<Bytes> NativePreHash(const std::string& alg, const Bytes& msg)
{
    if (alg == "SHA2-256") {
        Bytes d(32);
        CSHA256().Write(msg.data(), msg.size()).Finalize(d.data());
        return d;
    }
    if (alg == "SHA2-512") {
        Bytes d(64);
        CSHA512().Write(msg.data(), msg.size()).Finalize(d.data());
        return d;
    }
    if (alg == "SHA3-256") {
        Bytes d(32);
        SHA3_256().Write(msg).Finalize(d);
        return d;
    }
    return std::nullopt;
}

struct Tally {
    int tried{0}, ok{0}, bad{0}, skipped{0};
    int neg_tried{0}, neg_rejected{0};
};

std::map<std::string, Bytes> g_prehash; // "<mode> <tcId>" -> PH(M)
int g_prehash_native_agree{0};

// Build the message handed to the internal function. Returns nullopt if the
// case cannot be built (pre-hash digest unavailable).
std::optional<Bytes> BuildInternalMessage(const std::string& mode, const UniValue& group, const UniValue& test)
{
    const std::string iface = group["signatureInterface"].get_str();
    const Bytes msg = Hex(test["message"].get_str());
    if (iface == "internal") return msg;
    const Bytes ctx = Hex(test["context"].get_str());
    if (ctx.size() > 255) return std::nullopt;
    Bytes mp;
    const std::string prehash = group["preHash"].get_str();
    if (prehash == "pure") {
        mp.push_back(0);
        mp.push_back(static_cast<unsigned char>(ctx.size()));
        mp.insert(mp.end(), ctx.begin(), ctx.end());
        mp.insert(mp.end(), msg.begin(), msg.end());
        return mp;
    }
    // HashSLH-DSA, FIPS 205 Algorithms 23 / 25.
    const std::string alg = test["hashAlg"].get_str();
    const auto arc = HashOidArc(alg);
    if (!arc) return std::nullopt;
    std::optional<Bytes> ph = NativePreHash(alg, msg);
    const auto it = g_prehash.find(mode + " " + std::to_string(test["tcId"].getInt<int>()));
    if (ph && it != g_prehash.end()) {
        if (*ph != it->second) {
            std::fprintf(stderr, "pre-hash digest disagreement at %s tcId %d\n", mode.c_str(), test["tcId"].getInt<int>());
            std::exit(2);
        }
        ++g_prehash_native_agree;
    }
    if (!ph && it != g_prehash.end()) ph = it->second;
    if (!ph) return std::nullopt;
    mp.push_back(1);
    mp.push_back(static_cast<unsigned char>(ctx.size()));
    mp.insert(mp.end(), ctx.begin(), ctx.end());
    const unsigned char oid[11] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, *arc};
    mp.insert(mp.end(), oid, oid + 11);
    mp.insert(mp.end(), ph->begin(), ph->end());
    return mp;
}

void Report(const char* what, const std::map<std::string, Tally>& t, int& failures)
{
    for (const auto& [name, v] : t) {
        std::printf("%-7s %-18s tried=%d matched=%d mismatched=%d skipped=%d", what, name.c_str(), v.tried, v.ok, v.bad, v.skipped);
        if (v.neg_tried) std::printf(" | NIST-invalid: tried=%d rejected=%d", v.neg_tried, v.neg_rejected);
        std::printf("\n");
        failures += v.bad + v.skipped;
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <vector-dir> [<prehash-digest-file>]\n", argv[0]);
        return 2;
    }
    const std::string dir = argv[1];
    if (argc > 2) {
        std::ifstream f(argv[2]);
        if (!f) {
            std::fprintf(stderr, "cannot open %s\n", argv[2]);
            return 2;
        }
        std::string mode, tc, hex;
        while (f >> mode >> tc >> hex) g_prehash[mode + " " + tc] = Hex(hex);
    }
    int failures = 0;

    // ---- keyGen: slh_keygen_internal(SK.seed, SK.prf, PK.seed) -> (SK, PK)
    {
        const UniValue j = Load(dir + "/SLH-DSA-keyGen-FIPS205/internalProjection.json");
        std::map<std::string, Tally> t;
        for (const UniValue& g : j["testGroups"].getValues()) {
            const std::string name = g["parameterSet"].get_str();
            const auto ps = ParamSetFromName(name);
            if (!ps) continue; // SHAKE parameter sets: not built
            for (const UniValue& tc : g["tests"].getValues()) {
                Tally& v = t[name];
                ++v.tried;
                slhdsa::SecretKey sk;
                Bytes pk;
                const bool ok = slhdsa::KeyGenInternal(*ps, Hex(tc["skSeed"].get_str()), Hex(tc["skPrf"].get_str()),
                                                       Hex(tc["pkSeed"].get_str()), sk, pk);
                const Bytes want_sk = Hex(tc["sk"].get_str());
                if (ok && pk == Hex(tc["pk"].get_str()) && Bytes(sk.begin(), sk.end()) == want_sk) {
                    ++v.ok;
                } else {
                    ++v.bad;
                    std::printf("keyGen MISMATCH %s tcId %d\n", name.c_str(), tc["tcId"].getInt<int>());
                }
            }
        }
        Report("keyGen", t, failures);
    }

    // ---- sigVer: result must equal testPassed
    {
        const UniValue j = Load(dir + "/SLH-DSA-sigVer-FIPS205/internalProjection.json");
        std::map<std::string, Tally> t;
        std::map<std::string, std::pair<int, int>> by_reason; // reason -> (tried, as expected)
        // Our own negative suite, run on every OFFICIAL valid signature of the pure interface.
        std::map<std::string, std::map<std::string, slhdsa_negatives::ClassCount>> own_neg;
        std::map<std::string, int> own_neg_bases;
        for (const UniValue& g : j["testGroups"].getValues()) {
            const std::string name = g["parameterSet"].get_str();
            const auto ps = ParamSetFromName(name);
            if (!ps) continue;
            for (const UniValue& tc : g["tests"].getValues()) {
                Tally& v = t[name];
                const auto mp = BuildInternalMessage("sigVer", g, tc);
                if (!mp) {
                    ++v.skipped;
                    continue;
                }
                ++v.tried;
                const bool want = tc["testPassed"].get_bool();
                const Bytes pk = Hex(tc["pk"].get_str());
                const Bytes sig = Hex(tc["signature"].get_str());
                bool got = slhdsa::VerifyInternal(*ps, pk, *mp, sig);
                // For the pure external interface also go through the public
                // entry point (Algorithm 24); both must agree.
                if (g["signatureInterface"].get_str() == "external" && g["preHash"].get_str() == "pure") {
                    const bool got2 = slhdsa::Verify(*ps, pk, Hex(tc["message"].get_str()), Hex(tc["context"].get_str()), sig);
                    if (got2 != got) got = !want; // force a mismatch
                }
                auto& br = by_reason[tc["reason"].get_str()];
                ++br.first;
                if (!want) ++v.neg_tried;
                if (want && got && g["signatureInterface"].get_str() == "external" && g["preHash"].get_str() == "pure") {
                    const auto nr = slhdsa_negatives::Run(*ps, pk, Hex(tc["message"].get_str()), Hex(tc["context"].get_str()), sig);
                    ++own_neg_bases[name];
                    for (const auto& [cls, c] : nr.by_class) {
                        own_neg[name][cls].tried += c.tried;
                        own_neg[name][cls].rejected += c.rejected;
                    }
                    for (const auto& a : nr.accepted) {
                        std::printf("OWN NEGATIVE ACCEPTED %s tcId %d: %s\n", name.c_str(), tc["tcId"].getInt<int>(), a.c_str());
                        ++failures;
                    }
                }
                if (got == want) {
                    ++v.ok;
                    ++br.second;
                    if (!want) ++v.neg_rejected;
                } else {
                    ++v.bad;
                    std::printf("sigVer MISMATCH %s tcId %d (%s): got %d want %d\n", name.c_str(), tc["tcId"].getInt<int>(),
                                tc["reason"].get_str().c_str(), got, want);
                }
            }
        }
        Report("sigVer", t, failures);
        for (const auto& [reason, c] : by_reason) {
            std::printf("sigVer  by reason: %-70s tried=%d as-expected=%d\n", reason.c_str(), c.first, c.second);
        }
        for (const auto& [name, classes] : own_neg) {
            uint64_t tried = 0, rejected = 0;
            for (const auto& [cls, c] : classes) {
                std::printf("ownNeg  %-18s %-32s tried=%llu rejected=%llu\n", name.c_str(), cls.c_str(),
                            static_cast<unsigned long long>(c.tried), static_cast<unsigned long long>(c.rejected));
                tried += c.tried;
                rejected += c.rejected;
            }
            std::printf("ownNeg  %-18s TOTAL over %d official valid pure signatures: tried=%llu rejected=%llu\n", name.c_str(),
                        own_neg_bases[name], static_cast<unsigned long long>(tried), static_cast<unsigned long long>(rejected));
            if (tried != rejected) ++failures;
        }
    }

    // ---- sigGen: slh_sign_internal must reproduce the signature byte for byte
    {
        const UniValue j = Load(dir + "/SLH-DSA-sigGen-FIPS205/internalProjection.json");
        std::map<std::string, Tally> t;
        for (const UniValue& g : j["testGroups"].getValues()) {
            const std::string name = g["parameterSet"].get_str();
            const auto ps = ParamSetFromName(name);
            if (!ps) continue;
            const bool deterministic = g["deterministic"].get_bool();
            for (const UniValue& tc : g["tests"].getValues()) {
                Tally& v = t[name];
                const auto mp = BuildInternalMessage("sigGen", g, tc);
                if (!mp) {
                    ++v.skipped;
                    continue;
                }
                ++v.tried;
                const Bytes sk = Hex(tc["sk"].get_str());
                const Bytes want = Hex(tc["signature"].get_str());
                Bytes addrnd;
                if (!deterministic) addrnd = Hex(tc["additionalRandomness"].get_str());
                Bytes sig;
                const bool ok = slhdsa::SignInternal(*ps, sk, *mp, addrnd, sig);
                // The official signature must also verify under the official public key.
                const bool ver = slhdsa::VerifyInternal(*ps, Hex(tc["pk"].get_str()), *mp, want);
                if (ok && sig == want && ver) {
                    ++v.ok;
                } else {
                    ++v.bad;
                    std::printf("sigGen MISMATCH %s tcId %d sign_ok=%d equal=%d verifies=%d\n", name.c_str(),
                                tc["tcId"].getInt<int>(), ok, sig == want, ver);
                }
            }
        }
        Report("sigGen", t, failures);
    }

    std::printf("pre-hash digests loaded=%zu, cases where the node's own hash and the sidecar digest agree=%d\n",
                g_prehash.size(), g_prehash_native_agree);
    std::printf("RESULT: %s (mismatched+skipped=%d)\n", failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
