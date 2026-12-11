// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE integration, TEST CODE ONLY. Not part of the node and not installed.
//
// Makes the second factors the functional tests need, from the PUBLIC BIP39
// test mnemonic and from no other seed:
//
//   "abandon abandon abandon abandon abandon abandon abandon abandon abandon
//    abandon abandon about", empty passphrase.
//
// The 64-byte BIP39 seed of that mnemonic is compiled in below; the tool takes
// no seed argument, so it cannot be pointed at a real wallet.
//
// Commands (arguments are key=value; output is one JSON object on stdout):
//
//   seed-info   family= network= account= change= index=
//       The seed-derivation statement for one address: the QD4 header core,
//       the commitment Cx, and the scriptPubKey the seed derives.
//   seed-prove  family= network= account= change= index= amount= ppih=
//       [script=<hex>]
//       A seed proof (the unified STARK of the seed-proof line) in its wire
//       form for the node: header core || leaf index || proof. `ppih` is the
//       proof public inputs hash the node reports for the input
//       (createqsavefactorspend); the proof binds SeedProofBindingDigest(ppih).
//       About 100 seconds and 4 GB.
//   seed-verify family= network= account= change= index= amount= ppih=
//               wire_file=<path> [repeat=<n>]
//       Run the verifier on a proof file and time it (for measurements and
//       for hostile-input timing; the file may be any bytes).
//   reg-make    param_set= authority_profile= format= network= family=
//               account= change= index= [leaf=]
//       (format=66, a batch record: index is the batch index, leaf 0 to 63
//       the leaf whose material is printed, with its Merkle path.)
//       A QD4 registration under QD5 Profile S: the record, and the material
//       of the later reveal (blind, BIP322 source proof, SLH-DSA public key).
//   reg-sign    (the same arguments) factor_id=<hex> factor_version= message=<hex>
//       The SLH-DSA signature of that registration's key over the
//       authorization message for a 32-byte transaction message.
//
// The SLH-DSA parameter set is an argument everywhere. The tests use
// SLH-DSA-SHA2-128s (20); that is a choice of the tests, not a rule.

#include <consensus/qsave/seedproof/seedproof_adapter.h>
#include <consensus/qsave/seedproof/statement.h>
#include <consensus/qsave/seedproof/unified_seed_stark.h>
#include <crypto/slhdsa.h>
#include <key.h>
#include <random.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_profile_s.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <iostream>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace {

//! BIP39 seed of the public test mnemonic above (BIP39 test vector, entropy
//! 00000000000000000000000000000000, passphrase "" as used by BIP84's vectors).
constexpr char TEST_SEED_HEX[] =
    "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1"
    "9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

using Args = std::map<std::string, std::string>;

[[noreturn]] void Die(const std::string& why)
{
    std::cerr << "test_qsave_factor: " << why << "\n";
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
    // The QD4 record format.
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
    std::cout << out.write() << "\n";
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) Die("usage: test_qsave_factor <seed-info|seed-prove|reg-make|reg-sign> key=value ...");
    const std::string command{argv[1]};
    Args args;
    for (int i = 2; i < argc; ++i) {
        const std::string kv{argv[i]};
        const size_t eq = kv.find('=');
        if (eq == std::string::npos) Die("arguments are key=value: " + kv);
        if (kv.substr(0, eq) == "seed" || kv.substr(0, eq) == "mnemonic") Die("test seeds only: this tool takes no seed");
        args[kv.substr(0, eq)] = kv.substr(eq + 1);
    }
    const std::vector<unsigned char> seed = ParseHex(TEST_SEED_HEX);
    if (seed.size() != 64) Die("internal: test seed");
    ECC_Context ecc;
    if (command == "seed-info") return SeedInfo(args, seed, /*prove=*/false);
    if (command == "seed-prove") return SeedInfo(args, seed, /*prove=*/true);
    if (command == "seed-verify") return SeedVerify(args, seed);
    if (command == "reg-make") return Registered(args, seed, /*sign=*/false);
    if (command == "reg-sign") return Registered(args, seed, /*sign=*/true);
    Die("unknown command " + command);
}
