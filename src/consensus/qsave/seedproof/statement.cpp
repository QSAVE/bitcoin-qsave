// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE seed-derivation second factor — native statement core. See statement.h
// for the role of this file. Every function mirrors the locked Rust reference
// line-for-line where it matters; the conformance
// lock is the fixtures/seedproof_vectors fixture, generated and self-verified
// by that reference.

#include <consensus/qsave/seedproof/statement.h>

#include <consensus/qsave/stark/field.h>
#include <consensus/qsave/stark/stark_common.h>

#include <crypto/hmac_sha512.h>
#include <hash.h>
#include <support/cleanse.h>

#include <secp256k1.h>

#include <array>
#include <cstring>

namespace QSAVE::seedproof {

namespace {

// ---------------------------------------------------------------------
// secp256k1 context. secp256k1_ec_pubkey_create requires a full context
// (not secp256k1_context_static). Created once; this module runs on the
// prover/test side of the seam, so lazy creation is acceptable.
// ---------------------------------------------------------------------
const secp256k1_context* SeedProofSecpContext()
{
    static secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return ctx;
}

// ---------------------------------------------------------------------
// Clause 1 — HKDF-SHA512 (RFC 5869), mirroring reference derive.rs
// ---------------------------------------------------------------------

constexpr const char* ROOT_SALT = "QD4/v1/root";
constexpr const char* AUTHORITY_INFO = "QD4/v1/authority-secret";

//! HKDF-Extract-SHA512(salt, ikm) -> 64-byte PRK.
void HkdfExtract(std::span<const unsigned char> salt, std::span<const unsigned char> ikm,
                 unsigned char prk64[64])
{
    CHMAC_SHA512{salt.data(), salt.size()}.Write(ikm.data(), ikm.size()).Finalize(prk64);
}

//! HKDF-Expand-SHA512(prk, info, len). Full RFC 5869 loop (the reference
//! implements it for any length even though QD4 uses only 32 bytes).
void HkdfExpand(std::span<const unsigned char> prk, std::span<const unsigned char> info,
                unsigned char* out, size_t len)
{
    unsigned char t[64];
    size_t t_len = 0;
    size_t written = 0;
    unsigned char counter = 1;
    while (written < len) {
        CHMAC_SHA512 mac{prk.data(), prk.size()};
        if (t_len > 0) mac.Write(t, t_len);
        mac.Write(info.data(), info.size());
        mac.Write(&counter, 1);
        mac.Finalize(t);
        t_len = 64;
        const size_t take = std::min<size_t>(64, len - written);
        std::memcpy(out + written, t, take);
        written += take;
        ++counter;
    }
    memory_cleanse(t, sizeof(t));
}

// ---------------------------------------------------------------------
// Clause 2 helpers
// ---------------------------------------------------------------------

void Hash160Bytes(std::span<const unsigned char> data, unsigned char out20[20])
{
    CHash160().Write(data).Finalize(std::span<unsigned char>{out20, 20});
}

constexpr uint32_t HARDENED_BIT = 0x80000000u;

} // namespace

void DeriveAuthoritySecret(std::span<const unsigned char> wallet_seed,
                           std::span<const unsigned char> leaf_context,
                           unsigned char out32[32])
{
    unsigned char prk[64];
    HkdfExtract({reinterpret_cast<const unsigned char*>(ROOT_SALT), std::strlen(ROOT_SALT)},
                wallet_seed, prk);
    std::vector<unsigned char> info;
    info.reserve(std::strlen(AUTHORITY_INFO) + leaf_context.size());
    info.insert(info.end(), AUTHORITY_INFO, AUTHORITY_INFO + std::strlen(AUTHORITY_INFO));
    info.insert(info.end(), leaf_context.begin(), leaf_context.end());
    HkdfExpand(prk, info, out32, 32);
    memory_cleanse(prk, sizeof(prk));
}

void AuthorityCommitment(const unsigned char secret32[32], unsigned char cx32[32])
{
    using stark::Fp;
    // COMMIT is standard Poseidon with INJECTIVE packing (it replaces the
    // earlier constant-free TraceHash). The 32-byte secret packs as 8
    // BIG-ENDIAN 32-bit limbs (SHA-word order): limb[i] = S[4i]<<24 | S[4i+1]<<16
    // | S[4i+2]<<8 | S[4i+3]. Each limb is < 2^32 < p, so the byte->field map is
    // injective by construction,
    // WITHOUT a range gadget and with no divergence from the AIR. These are the
    // eight sponge rate inputs (lanes 0..7); the capacity stays zero.
    std::array<Fp, 8> input{};
    for (int i = 0; i < 8; ++i) {
        const uint32_t v = (static_cast<uint32_t>(secret32[4 * i]) << 24) |
                           (static_cast<uint32_t>(secret32[4 * i + 1]) << 16) |
                           (static_cast<uint32_t>(secret32[4 * i + 2]) << 8) |
                           static_cast<uint32_t>(secret32[4 * i + 3]);
        input[i] = Fp(static_cast<uint64_t>(v));
    }
    // Standard round-constant Poseidon sponge (poseidon.h PoseidonHash — rate 8 /
    // capacity 4, 30 rounds = 4 full/22 partial/4 full, round constants on every
    // lane each round, length-domain-sep state[11] += 8). Replaces the
    // constant-free 15-round TraceHash (zero fixed point + homogeneity).
    // Byte-locked to the reference/fixture (commitment.rs authority_commitment,
    // seedproof_vectors commitment_parity).
    const std::array<Fp, 4> out = stark::PoseidonHash(input.data(), 8);
    for (int i = 0; i < 4; ++i) out[i].Serialize(cx32 + i * 8);
    memory_cleanse(input.data(), input.size() * sizeof(Fp));
}

bool CompressedPubKey(const unsigned char private_key[32], unsigned char out33[33])
{
    const secp256k1_context* ctx = SeedProofSecpContext();
    secp256k1_pubkey pubkey;
    if (!secp256k1_ec_pubkey_create(ctx, &pubkey, private_key)) return false;
    size_t len = 33;
    if (!secp256k1_ec_pubkey_serialize(ctx, out33, &len, &pubkey, SECP256K1_EC_COMPRESSED)) return false;
    return len == 33;
}

bool DeriveBip32Path(std::span<const unsigned char> seed,
                     std::span<const PathElement> path,
                     Bip32Node& out)
{
    const secp256k1_context* ctx = SeedProofSecpContext();

    // Master node: HMAC-SHA512("Bitcoin seed", seed); I_L = key, I_R = chain.
    unsigned char i64[64];
    static const unsigned char kMasterKey[] = {'B', 'i', 't', 'c', 'o', 'i', 'n', ' ',
                                               's', 'e', 'e', 'd'};
    CHMAC_SHA512{kMasterKey, sizeof(kMasterKey)}.Write(seed.data(), seed.size()).Finalize(i64);
    std::memcpy(out.private_key, i64, 32);
    std::memcpy(out.chain_code, i64 + 32, 32);
    memory_cleanse(i64, sizeof(i64));
    // Master key must be a valid non-zero scalar < n (reference InvalidMaster).
    if (!secp256k1_ec_seckey_verify(ctx, out.private_key)) {
        memory_cleanse(&out, sizeof(out));
        return false;
    }

    for (const PathElement& elem : path) {
        const uint32_t index = elem.hardened ? (HARDENED_BIT + elem.index) : elem.index;
        unsigned char index_be[4] = {
            static_cast<unsigned char>(index >> 24), static_cast<unsigned char>(index >> 16),
            static_cast<unsigned char>(index >> 8), static_cast<unsigned char>(index)};

        CHMAC_SHA512 mac{out.chain_code, 32};
        unsigned char pub33[33];
        if (elem.hardened) {
            const unsigned char zero = 0x00;
            mac.Write(&zero, 1);
            mac.Write(out.private_key, 32);
        } else {
            if (!CompressedPubKey(out.private_key, pub33)) {
                memory_cleanse(&out, sizeof(out));
                return false;
            }
            mac.Write(pub33, 33);
        }
        mac.Write(index_be, 4);
        mac.Finalize(i64);

        // child = (parse256(I_L) + parent) mod n; the BIP32 invalid-child rule
        // (I_L >= n or child == 0) is exactly tweak_add's failure condition.
        unsigned char child[32];
        std::memcpy(child, out.private_key, 32);
        if (!secp256k1_ec_seckey_tweak_add(ctx, child, i64)) {
            memory_cleanse(child, sizeof(child));
            memory_cleanse(i64, sizeof(i64));
            memory_cleanse(&out, sizeof(out));
            return false;
        }
        std::memcpy(out.private_key, child, 32);
        std::memcpy(out.chain_code, i64 + 32, 32);
        memory_cleanse(child, sizeof(child));
        memory_cleanse(i64, sizeof(i64));
    }
    return true;
}

std::optional<std::vector<unsigned char>> ScriptPubKeyForPrivate(
    SourceFamily family, const unsigned char private_key[32])
{
    const secp256k1_context* ctx = SeedProofSecpContext();

    if (family == SourceFamily::P2TR_KEY_PATH) {
        // BIP341/BIP86: tweak the EVEN-Y lift of the x-only internal key.
        unsigned char pub33[33];
        if (!CompressedPubKey(private_key, pub33)) return std::nullopt;
        unsigned char internal_x[32];
        std::memcpy(internal_x, pub33 + 1, 32); // drop the parity byte

        // BIP86: no script tree — tweak message is just the internal x-only key.
        HashWriter tw{TaggedHash("TapTweak")};
        tw.write(std::span<const std::byte>{reinterpret_cast<const std::byte*>(internal_x), 32});
        const uint256 t = tw.GetSHA256();

        // Reconstruct P as 0x02||x so its y is even, then Q = P + t*G.
        unsigned char even[33];
        even[0] = 0x02;
        std::memcpy(even + 1, internal_x, 32);
        secp256k1_pubkey p_even;
        if (!secp256k1_ec_pubkey_parse(ctx, &p_even, even, 33)) return std::nullopt;
        // t >= n is astronomically improbable and invalid per BIP341: fail closed.
        if (!secp256k1_ec_pubkey_tweak_add(ctx, &p_even, t.begin())) return std::nullopt;
        unsigned char q33[33];
        size_t len = 33;
        if (!secp256k1_ec_pubkey_serialize(ctx, q33, &len, &p_even, SECP256K1_EC_COMPRESSED)) {
            return std::nullopt;
        }
        std::vector<unsigned char> spk;
        spk.reserve(34);
        spk.push_back(0x51); // OP_1
        spk.push_back(0x20); // push 32
        spk.insert(spk.end(), q33 + 1, q33 + 33); // x-only output key
        return spk;
    }

    unsigned char pub33[33];
    if (!CompressedPubKey(private_key, pub33)) return std::nullopt;
    unsigned char h20[20];
    Hash160Bytes({pub33, 33}, h20);

    std::vector<unsigned char> spk;
    switch (family) {
    case SourceFamily::P2PKH:
        // OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
        spk = {0x76, 0xa9, 0x14};
        spk.insert(spk.end(), h20, h20 + 20);
        spk.push_back(0x88);
        spk.push_back(0xac);
        return spk;
    case SourceFamily::P2WPKH:
        // OP_0 <20>
        spk = {0x00, 0x14};
        spk.insert(spk.end(), h20, h20 + 20);
        return spk;
    case SourceFamily::P2SH_P2WPKH: {
        // OP_HASH160 <hash160(redeem)> OP_EQUAL, redeem = OP_0 <20>
        std::vector<unsigned char> redeem{0x00, 0x14};
        redeem.insert(redeem.end(), h20, h20 + 20);
        unsigned char rh[20];
        Hash160Bytes(redeem, rh);
        spk = {0xa9, 0x14};
        spk.insert(spk.end(), rh, rh + 20);
        spk.push_back(0x87);
        return spk;
    }
    case SourceFamily::P2TR_KEY_PATH:
        break; // handled above
    }
    return std::nullopt;
}

std::optional<SourceFamily> ClassifySpkFamily(std::span<const unsigned char> spk)
{
    if (spk.size() == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 &&
        spk[23] == 0x88 && spk[24] == 0xac) {
        return SourceFamily::P2PKH;
    }
    if (spk.size() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87) {
        return SourceFamily::P2SH_P2WPKH;
    }
    if (spk.size() == 22 && spk[0] == 0x00 && spk[1] == 0x14) {
        return SourceFamily::P2WPKH;
    }
    if (spk.size() == 34 && spk[0] == 0x51 && spk[1] == 0x20) {
        return SourceFamily::P2TR_KEY_PATH;
    }
    return std::nullopt;
}

StatementError VerifyStatementNative(const PublicJournal& pubj, const PrivateWitness& wit)
{
    if (wit.wallet_seed.size() < 16) {
        return StatementError::SEED_TOO_SHORT;
    }

    // Clause 1: Cx is the commitment of the seed-derived authority secret.
    unsigned char secret[32];
    DeriveAuthoritySecret(wit.wallet_seed, wit.leaf_context, secret);
    unsigned char cx[32];
    AuthorityCommitment(secret, cx);
    memory_cleanse(secret, sizeof(secret));
    if (pubj.cx.size() != 32 || std::memcmp(cx, pubj.cx.data(), 32) != 0) {
        return StatementError::COMMITMENT_MISMATCH;
    }

    // Clause 2: the SAME seed derives the key controlling the spent script.
    Bip32Node node;
    if (!DeriveBip32Path(wit.wallet_seed, wit.path, node)) {
        return StatementError::BIP32_INVALID_CHILD;
    }
    const std::optional<std::vector<unsigned char>> constructed =
        ScriptPubKeyForPrivate(pubj.source_family, node.private_key);
    memory_cleanse(&node, sizeof(node));
    if (!constructed) {
        return StatementError::UNSUPPORTED_FAMILY;
    }
    if (constructed->size() != pubj.spent_script_pub_key.size() ||
        std::memcmp(constructed->data(), pubj.spent_script_pub_key.data(), constructed->size()) != 0) {
        return StatementError::SCRIPT_MISMATCH;
    }

    // Clause 3: a well-formed, non-zero PPIH must be bound (the proof system
    // binds the value; an all-zero PPIH is "unset" and must be rejected).
    bool nonzero = false;
    for (unsigned char b : pubj.ppih) {
        if (b != 0) { nonzero = true; break; }
    }
    if (pubj.ppih.size() != 32 || !nonzero) {
        return StatementError::PPIH_UNBOUND;
    }

    return StatementError::OK;
}

} // namespace QSAVE::seedproof
