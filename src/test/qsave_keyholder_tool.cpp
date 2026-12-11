// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// qsave-keyholder: a command-line tool for a recovery-pool keyholder or veto
// holder. TEST CODE ONLY. It prints secret keys, takes seeds on the command
// line and is not written to be run on a machine that holds real ones. It is
// built with the tests and is used by contrib/qsave-pool/regtest_pool_walk.py.
//
//   qsave-keyholder derive <seed-hex> <role> <index> [network-id=3] [account=0]
//       role: keyholder | veto
//       Prints the holder's classical key pair, Profile S public key, the hash
//       a profile names, and the 65-byte profile entry (classical key || hash).
//
//   qsave-keyholder sign-release <seed-hex> <role> <index> <control-hex> <certificate-hash-hex> [network-id=3] [account=0]
//   qsave-keyholder sign-veto    <seed-hex> veto   <index> <control-hex> <veto-message-hex>     [network-id=3] [account=0]
//       Prints the Profile S public key and the signature over the 32-byte
//       message under the control structure's Profile S entry. sign-release
//       signs a claim-certificate hash; sign-veto signs a veto message (also a
//       confirmation or a removal message: each is a 32-byte message whose own
//       tag says what it is for).
//
//   qsave-keyholder control-hash <control-hex>
//       Validates a control structure and prints its hash and a summary.
//
// Key derivation is wallet/qsave/qd5_multisig.h DerivePoolHolderKey.
// The parameter set comes from the control structure for the signing
// commands; `derive` uses SLH-DSA-SHA2-128s and profile byte 0x03 unless the
// environment names others (QSAVE_PARAM_SET, QSAVE_PROFILE_BYTE), which are
// TEST CHOICES: the parameter set is not decided.

#include <consensus/qsave/recovery/pool.h>
#include <consensus/qsave/registered/registry.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>
#include <key.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <wallet/qsave/qd5_multisig.h>
#include <wallet/qsave/qd5_profile_s.h>
#include <consensus/qsave/registered/spend_verifier.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

using namespace wallet::qsave::qd5;
using QSAVE::recovery::PoolControl;

namespace {

int Usage()
{
    std::fprintf(stderr,
                 "usage: qsave-keyholder derive <seed-hex> <keyholder|veto> <index> [network-id] [account]\n"
                 "       qsave-keyholder sign-release <seed-hex> <keyholder|veto> <index> <control-hex> <certificate-hash-hex> [network-id] [account]\n"
                 "       qsave-keyholder sign-veto <seed-hex> veto <index> <control-hex> <message-hex> [network-id] [account]\n"
                 "       qsave-keyholder control-hash <control-hex>\n"
                 "TEST CODE ONLY: prints secret keys.\n");
    return 2;
}

std::optional<uint8_t> Role(const std::string& s)
{
    if (s == "keyholder") return uint8_t{0};
    if (s == "veto") return uint8_t{1};
    return std::nullopt;
}

std::string Hex(std::span<const unsigned char> b) { return HexStr(b); }

std::optional<PoolControl> ReadControl(const std::string& hex)
{
    const std::vector<unsigned char> bytes = ParseHex(hex);
    std::optional<PoolControl> control = QSAVE::recovery::DecodePoolControl(bytes);
    if (!control) {
        std::fprintf(stderr, "error: the control structure does not decode\n");
        return std::nullopt;
    }
    std::string error;
    if (!QSAVE::recovery::ValidatePoolControl(*control, error)) {
        std::fprintf(stderr, "error: %s\n", error.c_str());
        return std::nullopt;
    }
    return control;
}

int Derive(int argc, char** argv)
{
    if (argc < 5) return Usage();
    const std::vector<unsigned char> seed = ParseHex(argv[2]);
    const std::optional<uint8_t> role = Role(argv[3]);
    if (!role || seed.size() < 16) return Usage();
    const uint32_t index = static_cast<uint32_t>(std::strtoul(argv[4], nullptr, 10));
    const uint8_t network = argc > 5 ? static_cast<uint8_t>(std::strtoul(argv[5], nullptr, 10)) : 3;
    const uint16_t account = argc > 6 ? static_cast<uint16_t>(std::strtoul(argv[6], nullptr, 10)) : 0;
    const char* ps_env = std::getenv("QSAVE_PARAM_SET");
    const char* pb_env = std::getenv("QSAVE_PROFILE_BYTE");
    const auto ps = static_cast<slhdsa::ParamSet>(ps_env ? std::strtoul(ps_env, nullptr, 10) : 20);
    const uint8_t profile_byte = pb_env ? static_cast<uint8_t>(std::strtoul(pb_env, nullptr, 0)) : 0x03;
    PoolHolderKey key;
    if (!DerivePoolHolderKey(seed, ps, profile_byte, network, *role, account, index, key)) {
        std::fprintf(stderr, "error: derivation failed\n");
        return 1;
    }
    std::string entry = Hex(key.classical.public_key) + Hex(key.pq_key_hash);
    std::printf("{\n");
    std::printf("  \"role\": \"%s\",\n  \"index\": %u,\n", argv[3], index);
    std::printf("  \"parameter_set\": %u,\n  \"profile_byte\": %u,\n", static_cast<unsigned>(ps), static_cast<unsigned>(profile_byte));
    std::printf("  \"classical_private_key\": \"%s\",\n", Hex(key.classical.private_key).c_str());
    std::printf("  \"classical_public_key\": \"%s\",\n", Hex(key.classical.public_key).c_str());
    std::printf("  \"pq_public_key\": \"%s\",\n", Hex(key.pq.pk).c_str());
    std::printf("  \"pq_key_hash\": \"%s\",\n", Hex(key.pq_key_hash).c_str());
    std::printf("  \"profile_entry\": \"%s\"\n}\n", entry.c_str());
    return 0;
}

int Sign(int argc, char** argv)
{
    if (argc < 7) return Usage();
    const std::vector<unsigned char> seed = ParseHex(argv[2]);
    const std::optional<uint8_t> role = Role(argv[3]);
    if (!role || seed.size() < 16) return Usage();
    const uint32_t index = static_cast<uint32_t>(std::strtoul(argv[4], nullptr, 10));
    const std::optional<PoolControl> control = ReadControl(argv[5]);
    if (!control) return 1;
    const std::vector<unsigned char> message_bytes = ParseHex(argv[6]);
    if (message_bytes.size() != 32) {
        std::fprintf(stderr, "error: the message must be 32 bytes\n");
        return 1;
    }
    const uint8_t network = argc > 7 ? static_cast<uint8_t>(std::strtoul(argv[7], nullptr, 10)) : 3;
    const uint16_t account = argc > 8 ? static_cast<uint16_t>(std::strtoul(argv[8], nullptr, 10)) : 0;
    const QSAVE::registered::RegistryEntry& entry = control->pq_entry;
    PoolHolderKey key;
    if (!DerivePoolHolderKey(seed, static_cast<slhdsa::ParamSet>(entry.parameter_set), entry.authority_profile, network, *role, account, index, key)) {
        std::fprintf(stderr, "error: derivation failed\n");
        return 1;
    }
    // The key must be one the control structure names, in the role stated.
    bool named = false;
    uint256 hash;
    std::copy(key.pq_key_hash.begin(), key.pq_key_hash.end(), hash.begin());
    if (*role == 1) {
        for (const auto& m : control->veto_holders) named = named || m.pq_key_hash == hash;
    } else {
        for (const auto& g : control->groups) {
            for (const auto& m : g.members) named = named || m.pq_key_hash == hash;
        }
    }
    if (!named) {
        std::fprintf(stderr, "error: this seed's key is not named in the control structure in that role\n");
        return 1;
    }
    uint256 message;
    std::memcpy(message.begin(), message_bytes.data(), 32);
    uint256 authorization_message;
    if (!QSAVE::registered::AuthorizationMessage(entry, message, authorization_message)) {
        std::fprintf(stderr, "error: unknown message layout\n");
        return 1;
    }
    std::vector<unsigned char> signature;
    if (!slhdsa::Sign(static_cast<slhdsa::ParamSet>(entry.parameter_set), key.pq.sk,
                      std::span<const unsigned char>{authorization_message.begin(), 32}, entry.context, {}, signature)) {
        std::fprintf(stderr, "error: signing failed\n");
        return 1;
    }
    std::printf("{\n  \"pq_public_key\": \"%s\",\n  \"pq_key_hash\": \"%s\",\n  \"signature\": \"%s\"\n}\n",
                Hex(key.pq.pk).c_str(), Hex(key.pq_key_hash).c_str(), Hex(signature).c_str());
    return 0;
}

int ControlHash(int argc, char** argv)
{
    if (argc < 3) return Usage();
    const std::optional<PoolControl> control = ReadControl(argv[2]);
    if (!control) return 1;
    const uint256 hash = QSAVE::recovery::PoolControlHash(*control);
    std::printf("{\n  \"pool_control_hash\": \"%s\",\n  \"groups\": %zu,\n  \"levels\": %zu,\n  \"veto_holders\": %zu,\n  \"veto_fix\": %u,\n  \"parameter_set\": %u\n}\n",
                Hex(std::span<const unsigned char>{hash.begin(), 32}).c_str(), control->groups.size(), control->levels.size(),
                control->veto_holders.size(), static_cast<unsigned>(control->veto_fix), static_cast<unsigned>(control->pq_entry.parameter_set));
    return 0;
}

// ---- The multisignature second factor. One
// signer of an "m <keys> n OP_CHECKMULTISIG" policy: its classical key, its
// registration record for a policy script, and its part of a spend's factor.
//   ms-key  <seed-hex> <family> <index>
//   ms-reg  <seed-hex> <family> <index> <position> <policy-script-hex> [format]
//   ms-sign <seed-hex> <family> <index> <position> <policy-script-hex> <factor-id-hex> <factor-version> <message-hex> [format]
// family: 16 bare, 17 P2SH, 18 P2WSH. Network 3 (regtest), account 0,
// change 0, SLH-DSA-SHA2-128s and profile byte 0x03: TEST CHOICES.
int MultisigSigner(int argc, char** argv, const std::string& cmd)
{
    using namespace wallet::qsave::qd5;
    if (argc < 5) return Usage();
    const std::vector<unsigned char> seed = ParseHex(argv[2]);
    const uint8_t family = static_cast<uint8_t>(std::strtoul(argv[3], nullptr, 10));
    const uint32_t index = static_cast<uint32_t>(std::strtoul(argv[4], nullptr, 10));
    if (seed.size() < 16) return Usage();
    SignerKey key;
    if (!DeriveSignerKey(seed, /*network=*/3, family, /*account=*/0, /*change=*/0, index, key)) {
        std::fprintf(stderr, "key derivation failed\n");
        return 1;
    }
    if (cmd == "ms-key") {
        std::printf("{\n  \"classical_public_key\": \"%s\",\n  \"classical_private_key\": \"%s\"\n}\n",
                    HexStr(key.public_key).c_str(), HexStr(key.private_key).c_str());
        return 0;
    }
    const bool sign = cmd == "ms-sign";
    if (argc < (sign ? 10 : 7)) return Usage();
    const uint8_t position = static_cast<uint8_t>(std::strtoul(argv[5], nullptr, 10));
    const std::vector<unsigned char> policy = ParseHex(argv[6]);
    const int format_arg = sign ? 10 : 7;
    const uint8_t format = argc > format_arg ? static_cast<uint8_t>(std::strtoul(argv[format_arg], nullptr, 0)) : 0x41;
    const slhdsa::ParamSet ps = slhdsa::ParamSet::SHA2_128S;
    const MultisigSignerRequest req{ps, PROFILE_S_SUGGESTED_AUTHORITY_PROFILE, format, /*network=*/3, family, /*account=*/0, /*change=*/0, index, position};
    Registration reg;
    if (!BuildMultisigSignerRegistration(seed, req, policy, reg)) {
        std::fprintf(stderr, "registration failed (is this signer's key at that position of the policy script?)\n");
        return 1;
    }
    if (!sign) {
        std::printf("{\n  \"record\": \"%s\",\n  \"commitment_root\": \"%s\",\n  \"script_pub_key\": \"%s\",\n  \"pq_public_key\": \"%s\"\n}\n",
                    HexStr(reg.record).c_str(), HexStr(reg.leaf_hash).c_str(), HexStr(reg.script_pub_key).c_str(), HexStr(reg.key.pk).c_str());
        return 0;
    }
    const std::vector<unsigned char> factor_id = ParseHex(argv[7]);
    const uint64_t factor_version = std::strtoull(argv[8], nullptr, 10);
    const std::vector<unsigned char> message = ParseHex(argv[9]);
    if (message.size() != 32) return Usage();
    const Hash32 am = AuthorizationMessage(factor_id, factor_version, message);
    std::vector<unsigned char> sig;
    if (!SignAuthorization(ps, reg.key.sk, am, {}, sig)) {
        std::fprintf(stderr, "signing failed\n");
        return 1;
    }
    // This signer's entry of the factor: record, blind, signer proof, Profile S key, signature.
    const std::vector<unsigned char> single = QSAVE::registered::EncodeFactor(reg.record, reg.commitment_blind, reg.bip322_full_signature, reg.key.pk, sig);
    std::printf("{\n  \"single_factor\": \"%s\",\n  \"signature_bytes\": %zu\n}\n", HexStr(single).c_str(), sig.size());
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc < 2) return Usage();
    const ECC_Context ecc_context{};
    const std::string cmd{argv[1]};
    if (cmd == "derive") return Derive(argc, argv);
    if (cmd == "sign-release" || cmd == "sign-veto") {
        if (cmd == "sign-veto" && argc > 3 && std::string{argv[3]} != "veto") return Usage();
        return Sign(argc, argv);
    }
    if (cmd == "control-hash") return ControlHash(argc, argv);
    if (cmd == "ms-key" || cmd == "ms-reg" || cmd == "ms-sign") return MultisigSigner(argc, argv, cmd);
    return Usage();
}
