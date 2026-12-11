// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE test wallet, TEST CODE ONLY. Not part of the node and not installed.
//
// The second-factor back end of contrib/qsave-wallet/qsave-wallet. It is the
// same code as test_qsave_factor (src/test/qsave_factor_tool.cpp) with one
// difference: the 64-byte BIP39 seed is read from a file the caller names,
// where test_qsave_factor has the public test seed compiled in.
//
//   seed_file=<path>   a file holding the 64-byte BIP39 seed as 128 hex
//                      characters. The seed is never taken on the command
//                      line, so it does not show in a process listing.
//
// What this tool refuses: QD4 network id 0 (mainnet), on every command; a
// seed file that is readable by group or others, or that is not a regular
// file. The file is opened once and its mode read from the open descriptor.
// The seed, its hex form and the SLH-DSA secret key are wiped with
// memory_cleanse() on the paths that return; a refusal (Die) exits without it.
//
// Commands and their other arguments are those of test_qsave_factor:
// seed-info, seed-prove, seed-verify, reg-make, reg-sign; and slh-verify,
// which verifies one SLH-DSA signature and reads no seed. Output is one JSON
// object on stdout. The seed and the SLH-DSA secret key are never printed.

#include <consensus/qsave/seedproof/seedproof_adapter.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <crypto/slhdsa.h>
#include <key.h>
#include <random.h>
#include <support/cleanse.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <iostream>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

using Args = std::map<std::string, std::string>;

[[noreturn]] void Die(const std::string& why)
{
    std::cerr << "qsave-wallet-tool: " << why << "\n";
    std::exit(1);
}

uint64_t Num(const Args& a, const std::string& key)
{
    const auto it = a.find(key);
    if (it == a.end()) Die("missing argument " + key + "=");
    const std::optional<uint64_t> v = ToIntegral<uint64_t>(it->second);
    if (!v) Die("argument " + key + " is not a number");
    return *v;
}

std::vector<unsigned char> Hex(const Args& a, const std::string& key)
{
    const auto it = a.find(key);
    if (it == a.end()) Die("missing argument " + key + "=");
    if (!IsHex(it->second) && !it->second.empty()) Die("argument " + key + " is not hex");
    return ParseHex(it->second);
}

std::array<uint8_t, 16> HeaderCore(uint8_t authority_profile, uint8_t format_id, const Args& a)
{
    // The header of the QD4 record format.
    const uint8_t family = static_cast<uint8_t>(Num(a, "family"));
    const uint8_t network = static_cast<uint8_t>(Num(a, "network"));
    const uint16_t account = static_cast<uint16_t>(Num(a, "account"));
    const uint8_t change = static_cast<uint8_t>(Num(a, "change"));
    const uint32_t index = static_cast<uint32_t>(Num(a, "index"));
    std::array<uint8_t, 16> h{};
    h[0] = 'Q'; h[1] = 'D'; h[2] = '4';
    h[3] = 0x01;
    h[4] = format_id;
    h[5] = network;
    h[6] = authority_profile;
    h[7] = 0x01; // source profile QD4-BIP322-FULL-v1
    const uint64_t loc = (uint64_t{family} << 56) | (uint64_t{account} << 40) | (uint64_t{change & 1u} << 39) |
                         (uint64_t{index & 0x7FFFFFFFu} << 8);
    for (int i = 0; i < 8; ++i) h[8 + i] = static_cast<uint8_t>(loc >> (8 * (7 - i)));
    return h;
}

int SeedInfo(const Args& a, const std::vector<unsigned char>& seed, bool prove)
{
    using namespace QSAVE::seedproof::unified;
    // The seed-derivation statement is a QD4-POK-v2 statement (authority profile 0x02), single leaf.
    const std::array<uint8_t, 16> hdr = HeaderCore(/*authority_profile=*/0x02, /*format_id=*/0x41, a);
    std::array<uint8_t, 32> ppih{};
    uint64_t amount{1};
    if (prove) {
        amount = Num(a, "amount");
        const std::vector<unsigned char> raw = Hex(a, "ppih");
        if (raw.size() != 32) Die("ppih must be 32 bytes");
        const uint256 binding = QSAVE::SeedProofBindingDigest(uint256{std::span<const unsigned char>{raw}});
        std::copy(binding.begin(), binding.end(), ppih.begin());
    } else {
        ppih.fill(0x01); // a placeholder: Cx and the script do not depend on it
    }
    UnifiedSeedPublicInputs pub;
    if (!BuildUnifiedPublicInputs(seed, hdr, /*leaf_index=*/0, amount, ppih, pub)) Die("the statement could not be built");
    UniValue out(UniValue::VOBJ);
    out.pushKV("header_core", HexStr(hdr));
    out.pushKV("cx", HexStr(pub.cx));
    out.pushKV("script_pub_key", HexStr(pub.spent_script_pub_key));
    if (prove) {
        // For a negative test: prove honestly, then say what was proved. A
        // `script=` that is not the seed's script is refused by the prover
        // itself (it checks its own witness), which is the point of trying.
        if (a.count("script")) pub.spent_script_pub_key = Hex(a, "script");
        std::array<uint8_t, 32> entropy;
        GetStrongRandBytes(entropy);
        const UnifiedSeedProofResult res = ProveUnifiedSeedStark(seed, pub, entropy);
        if (!res.ok) Die("the prover refused: " + res.error);
        const std::vector<unsigned char> wire = QSAVE::WrapUnifiedProofForConsensus(hdr, 0, res.proof);
        out.pushKV("wire", HexStr(wire));
        out.pushKV("proof_bytes", static_cast<uint64_t>(res.proof.size()));
        out.pushKV("prove_seconds", res.prove_seconds);
    }
    std::cout << out.write() << "\n";
    return 0;
}

//! Time the verifier on a proof read from a file (the wire form). The public
//! inputs are rebuilt from the test seed and the arguments, as for seed-prove.
//! Prints whether it verified, the verifier's reason, and the times of
//! `repeat` runs in milliseconds (one thread: the verifier starts none).
int SeedVerify(const Args& a, const std::vector<unsigned char>& seed)
{
    using namespace QSAVE::seedproof::unified;
    const std::array<uint8_t, 16> hdr = HeaderCore(0x02, 0x41, a);
    const std::vector<unsigned char> raw = Hex(a, "ppih");
    if (raw.size() != 32) Die("ppih must be 32 bytes");
    const uint256 binding = QSAVE::SeedProofBindingDigest(uint256{std::span<const unsigned char>{raw}});
    std::array<uint8_t, 32> ppih{};
    std::copy(binding.begin(), binding.end(), ppih.begin());
    UnifiedSeedPublicInputs pub;
    if (!BuildUnifiedPublicInputs(seed, hdr, 0, Num(a, "amount"), ppih, pub)) Die("the statement could not be built");
    const auto it = a.find("wire_file");
    if (it == a.end()) Die("missing argument wire_file=");
    std::ifstream f{it->second, std::ios::binary};
    if (!f) Die("cannot read " + it->second);
    const std::vector<unsigned char> wire{std::istreambuf_iterator<char>{f}, std::istreambuf_iterator<char>{}};
    const uint64_t repeat = a.count("repeat") ? Num(a, "repeat") : 1;
    UniValue times(UniValue::VARR);
    bool ok{false};
    std::string why;
    for (uint64_t i = 0; i < repeat; ++i) {
        const auto t0 = std::chrono::steady_clock::now();
        // The node's adapter refuses a blob shorter than the prefix plus four
        // bytes, or longer than the cap, before the engine is called.
        if (wire.size() < 24 || wire.size() > 20 + UnifiedMaxProofBytes(pub.source_family)) {
            ok = false;
            why = "envelope";
        } else {
            ok = VerifyUnifiedSeedStark(std::span<const uint8_t>{wire.data() + 20, wire.size() - 20}, pub, why);
        }
        times.push_back(std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    }
    UniValue out(UniValue::VOBJ);
    out.pushKV("ok", ok);
    out.pushKV("why", why);
    out.pushKV("bytes", static_cast<uint64_t>(wire.size()));
    out.pushKV("ms", std::move(times));
    std::cout << out.write() << "\n";
    return 0;
}

int Registered(const Args& a, const std::vector<unsigned char>& seed, bool sign)
{
    using namespace wallet::qsave::qd5;
    RegistrationRequest req;
    const std::optional<slhdsa::ParamSet> ps = [&]() -> std::optional<slhdsa::ParamSet> {
        const slhdsa::Params* p = slhdsa::GetParams(static_cast<uint8_t>(Num(a, "param_set")));
        if (p == nullptr) return std::nullopt;
        return p->id;
    }();
    if (!ps) Die("unknown SLH-DSA parameter set");
    req.param_set = *ps;
    req.authority_profile = static_cast<uint8_t>(Num(a, "authority_profile"));
    req.format_id = static_cast<uint8_t>(Num(a, "format"));
    req.network_id = static_cast<uint8_t>(Num(a, "network"));
    req.source_family = static_cast<uint8_t>(Num(a, "family"));
    req.account = static_cast<uint16_t>(Num(a, "account"));
    req.change = static_cast<uint8_t>(Num(a, "change"));
    req.address_index = static_cast<uint32_t>(Num(a, "index"));
    req.revision = 0;
    Registration reg;
    UniValue out(UniValue::VOBJ);
    if (req.format_id == 0x42) {
        // A batch record: `index` is the batch index and `leaf` (0 to 63) the leaf
        // whose reveal material is printed. The address index is index * 64 + leaf.
        const uint64_t leaf = Num(a, "leaf");
        BatchRegistration batch;
        if (!BuildBatchRegistration(seed, req, batch)) Die("the batch registration could not be built");
        if (leaf >= batch.leaves.size()) Die("leaf must be below 64");
        reg = batch.leaves[leaf];
        reg.record = batch.record;
        reg.leaf_hash = batch.commitment_root; // printed as commitment_root below
        if (!sign) {
            out.pushKV("leaf_index", leaf);
            out.pushKV("merkle_path", HexStr(batch.MerklePath(static_cast<uint32_t>(leaf))));
        }
    } else if (!BuildRegistration(seed, req, reg)) {
        Die("the registration could not be built");
    }
    if (!sign) {
        out.pushKV("record", HexStr(reg.record));
        out.pushKV("script_pub_key", HexStr(reg.script_pub_key));
        out.pushKV("commitment_root", HexStr(reg.leaf_hash));
        out.pushKV("commitment_blind", HexStr(reg.commitment_blind));
        out.pushKV("source_proof", HexStr(reg.bip322_full_signature));
        out.pushKV("public_key", HexStr(reg.key.pk));
    } else {
        const std::vector<unsigned char> factor_id = Hex(a, "factor_id");
        const uint64_t factor_version = Num(a, "factor_version");
        const std::vector<unsigned char> message = Hex(a, "message");
        if (message.size() != 32) Die("message must be 32 bytes");
        const Hash32 am = AuthorizationMessage(factor_id, factor_version, message);
        std::vector<unsigned char> sig;
        if (!SignAuthorization(req.param_set, reg.key.sk, am, /*addrnd=*/{}, sig)) Die("signing failed");
        out.pushKV("signature", HexStr(sig));
        out.pushKV("authorization_message", HexStr(am));
    }
    memory_cleanse(reg.key.sk.data(), reg.key.sk.size());
    std::cout << out.write() << "\n";
    return 0;
}

//! slh-verify: verify one SLH-DSA signature over a QD4 authorization message.
//! Needs no seed. Arguments: param_set, public_key, factor_id, factor_version,
//! message (32 bytes), signature. Prints {"valid": true|false}.
int SlhVerify(const Args& a)
{
    using namespace wallet::qsave::qd5;
    const slhdsa::Params* p = slhdsa::GetParams(static_cast<uint8_t>(Num(a, "param_set")));
    if (p == nullptr) Die("unknown SLH-DSA parameter set");
    const std::vector<unsigned char> pk = Hex(a, "public_key");
    const std::vector<unsigned char> factor_id = Hex(a, "factor_id");
    const std::vector<unsigned char> message = Hex(a, "message");
    const std::vector<unsigned char> sig = Hex(a, "signature");
    if (message.size() != 32) Die("message must be 32 bytes");
    const Hash32 am = AuthorizationMessage(factor_id, Num(a, "factor_version"), message);
    UniValue out(UniValue::VOBJ);
    out.pushKV("valid", slhdsa::Verify(p->id, pk, am, /*ctx=*/{}, sig));
    out.pushKV("authorization_message", HexStr(am));
    std::cout << out.write() << "\n";
    return 0;
}

std::vector<unsigned char> ReadSeed(const Args& a)
{
    const auto it = a.find("seed_file");
    if (it == a.end()) Die("missing argument seed_file=");
    // One open; the mode is read from the descriptor, so the file checked is
    // the file read.
    const int fd = open(it->second.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) Die("cannot read the seed file");
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        Die("cannot read the seed file");
    }
    if ((st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        close(fd);
        Die("the seed file is readable by group or others: refusing (chmod 600)");
    }
    std::array<char, 160> buf{};
    size_t have{0};
    while (have < buf.size()) {
        const ssize_t n = read(fd, buf.data() + have, buf.size() - have);
        if (n <= 0) break;
        have += static_cast<size_t>(n);
    }
    close(fd);
    while (have > 0 && (buf[have - 1] == '\n' || buf[have - 1] == '\r' || buf[have - 1] == ' ')) --have;
    std::string hex{buf.data(), have};
    memory_cleanse(buf.data(), buf.size());
    const bool good = hex.size() == 128 && IsHex(hex);
    std::vector<unsigned char> seed;
    if (good) seed = ParseHex(hex);
    memory_cleanse(hex.data(), hex.size());
    if (!good) Die("the seed file must hold 128 hex characters (a 64-byte BIP39 seed)");
    return seed;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) Die("usage: qsave-wallet-tool <seed-info|seed-prove|seed-verify|reg-make|reg-sign> seed_file=<path> key=value ... | slh-verify key=value ...");
    const std::string command{argv[1]};
    Args args;
    for (int i = 2; i < argc; ++i) {
        const std::string kv{argv[i]};
        const size_t eq = kv.find('=');
        if (eq == std::string::npos) Die("arguments are key=value: " + kv);
        if (kv.substr(0, eq) == "seed" || kv.substr(0, eq) == "mnemonic") Die("the seed is read from seed_file=, never from the command line");
        args[kv.substr(0, eq)] = kv.substr(eq + 1);
    }
    // A verification reads no seed and derives nothing.
    if (command == "slh-verify") return SlhVerify(args);
    // No mainnet: QD4 network id 0 is refused before anything is derived.
    if (Num(args, "network") == 0) Die("refusing network id 0 (mainnet): this is a test tool");
    std::vector<unsigned char> seed = ReadSeed(args);
    ECC_Context ecc;
    int rc{-1};
    if (command == "seed-info") rc = SeedInfo(args, seed, /*prove=*/false);
    else if (command == "seed-prove") rc = SeedInfo(args, seed, /*prove=*/true);
    else if (command == "seed-verify") rc = SeedVerify(args, seed);
    else if (command == "reg-make") rc = Registered(args, seed, /*sign=*/false);
    else if (command == "reg-sign") rc = Registered(args, seed, /*sign=*/true);
    memory_cleanse(seed.data(), seed.size());
    if (rc < 0) Die("unknown command " + command);
    return rc;
}
