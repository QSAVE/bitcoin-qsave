// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

#include <test/util/qsave_route1_double.h>

#include <crypto/sha256.h>

#include <algorithm>
#include <string>

namespace qsave_test {
using namespace QSAVE::recovery;

namespace {

uint256 TH(const std::string& tag, const std::vector<unsigned char>& msg)
{
    uint256 tag_hash;
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size())
        .Finalize(tag_hash.begin());
    uint256 out;
    CSHA256()
        .Write(tag_hash.begin(), 32)
        .Write(tag_hash.begin(), 32)
        .Write(msg.data(), msg.size())
        .Finalize(out.begin());
    return out;
}

// --- minimal deterministic CBOR (RFC 8949), matching gen_qd4_vector.py ---
void CborUint(std::vector<unsigned char>& out, uint64_t n, uint8_t major)
{
    const uint8_t m = major << 5;
    if (n < 24) {
        out.push_back(m | static_cast<uint8_t>(n));
    } else if (n < 0x100) {
        out.push_back(m | 24);
        out.push_back(static_cast<uint8_t>(n));
    } else if (n < 0x10000) {
        out.push_back(m | 25);
        out.push_back((n >> 8) & 0xff);
        out.push_back(n & 0xff);
    } else if (n < 0x100000000ULL) {
        out.push_back(m | 26);
        for (int i = 3; i >= 0; --i) out.push_back((n >> (8 * i)) & 0xff);
    } else {
        out.push_back(m | 27);
        for (int i = 7; i >= 0; --i) out.push_back((n >> (8 * i)) & 0xff);
    }
}

void CborBytes(std::vector<unsigned char>& out, const std::vector<unsigned char>& b)
{
    CborUint(out, b.size(), 2);
    out.insert(out.end(), b.begin(), b.end());
}

void CborKeyU256(std::vector<unsigned char>& out, uint64_t key, const uint256& v)
{
    CborUint(out, key, 0);
    CborBytes(out, std::vector<unsigned char>(v.begin(), v.end()));
}

//! Embedded regtest mock POK secret (the public stand-in described in
//! the header).
uint256 MockQd4Secret()
{
    return TH("QSAVE/recovery/mock/qd4-secret/v1", {});
}

uint256 MockPok(const uint256& authority_commitment, const uint256& use_authorization_message)
{
    std::vector<unsigned char> pre;
    const uint256 secret = MockQd4Secret();
    pre.insert(pre.end(), secret.begin(), secret.end());
    pre.insert(pre.end(), authority_commitment.begin(), authority_commitment.end());
    pre.insert(pre.end(), use_authorization_message.begin(), use_authorization_message.end());
    return TH("QSAVE/recovery/mock/qd4-pok/v1", pre);
}

constexpr size_t ARTIFACT_LEN = 128;

} // namespace

uint256 Route1Nonce(const uint256& release_message)
{
    std::vector<unsigned char> pre(release_message.begin(), release_message.end());
    pre.push_back(0x00); // action = recovery
    return TH("QSAVE/recovery/qd4-nonce/v1", pre);
}

uint256 Route1UseAuthorizationMessage(const uint256& qd4_record_hash,
                                      const uint256& asset_hash,
                                      const std::vector<unsigned char>& destination_spk,
                                      const uint256& nonce,
                                      const uint256& policy_id)
{
    // use context, deterministic CBOR (uint-keyed map, ascending keys).
    std::vector<unsigned char> cbor;
    CborUint(cbor, 6, 5); // map of 6 pairs
    CborUint(cbor, 0, 0);
    CborUint(cbor, 0, 0); // action = 0 (recovery)
    CborKeyU256(cbor, 1, qd4_record_hash);
    CborKeyU256(cbor, 2, asset_hash);
    CborUint(cbor, 3, 0);
    CborBytes(cbor, destination_spk);
    CborKeyU256(cbor, 4, nonce);
    CborKeyU256(cbor, 5, policy_id);
    return TH("QD4/v1/use-authorization", cbor);
}

bool Route1Double::CheckStructure(const RecoveryProofInputs& inputs) const
{
    return inputs.interface_version == RECOVERY_PROOF_INTERFACE_VERSION &&
           inputs.items.size() == 1 && inputs.proof.size() == ARTIFACT_LEN;
}

bool Route1Double::Verify(const RecoveryProofInputs& inputs) const
{
    if (!CheckStructure(inputs)) return false;
    const std::span<const unsigned char> artifact = inputs.proof;
    const RecoveryProofItem& item = inputs.items[0];
    uint256 authority_commitment, asset_hash, qd4_record_hash, pok;
    std::copy(artifact.begin() + 0, artifact.begin() + 32, authority_commitment.begin());
    std::copy(artifact.begin() + 32, artifact.begin() + 64, asset_hash.begin());
    std::copy(artifact.begin() + 64, artifact.begin() + 96, qd4_record_hash.begin());
    std::copy(artifact.begin() + 96, artifact.begin() + 128, pok.begin());

    const uint256 nonce = Route1Nonce(inputs.message);
    const uint256 msg = Route1UseAuthorizationMessage(
        qd4_record_hash, asset_hash, item.destination_spk, nonce, inputs.recovery_policy_id);
    return pok == MockPok(authority_commitment, msg);
}

std::vector<unsigned char> BuildRoute1DoubleArtifact(const uint256& authority_commitment,
                                                   const uint256& asset_hash,
                                                   const uint256& qd4_record_hash,
                                                   const uint256& release_message,
                                                   const std::vector<unsigned char>& destination_spk,
                                                   const uint256& policy_id)
{
    const uint256 nonce = Route1Nonce(release_message);
    const uint256 msg = Route1UseAuthorizationMessage(
        qd4_record_hash, asset_hash, destination_spk, nonce, policy_id);
    const uint256 pok = MockPok(authority_commitment, msg);
    std::vector<unsigned char> out;
    for (const uint256* v : {&authority_commitment, &asset_hash, &qd4_record_hash, &pok}) {
        out.insert(out.end(), v->begin(), v->end());
    }
    return out;
}

} // namespace qsave_test
