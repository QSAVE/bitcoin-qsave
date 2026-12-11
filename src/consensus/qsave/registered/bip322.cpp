// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/registered/bip322.h>

#include <hash.h>
#include <pubkey.h>
#include <script/script.h>
#include <streams.h>
#include <uint256.h>

#include <cstring>
#include <exception>
#include <vector>

namespace QSAVE::registered {

bool IsP2WPKHScript(std::span<const unsigned char> spk)
{
    return spk.size() == 22 && spk[0] == 0x00 && spk[1] == 0x14;
}

CMutableTransaction Bip322ToSpend(std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message)
{
    HashWriter hw = TaggedHash("BIP0322-signed-message");
    hw << message;
    const uint256 message_hash = hw.GetSHA256();
    CMutableTransaction tx;
    tx.version = 0;
    tx.nLockTime = 0;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(Txid::FromUint256(uint256::ZERO), 0xFFFFFFFF);
    tx.vin[0].nSequence = 0;
    tx.vin[0].scriptSig = CScript() << OP_0 << ToByteVector(message_hash);
    tx.vout.resize(1);
    tx.vout[0].nValue = 0;
    tx.vout[0].scriptPubKey = CScript(script_pub_key.begin(), script_pub_key.end());
    return tx;
}

CMutableTransaction Bip322ToSign(const CMutableTransaction& to_spend)
{
    CMutableTransaction tx;
    tx.version = 0;
    tx.nLockTime = 0;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(to_spend.GetHash(), 0);
    tx.vin[0].nSequence = 0;
    tx.vout.resize(1);
    tx.vout[0].nValue = 0;
    tx.vout[0].scriptPubKey = CScript() << OP_RETURN;
    return tx;
}

bool ScriptMatchesFamily(uint8_t source_family, std::span<const unsigned char> spk)
{
    switch (source_family) {
    case 0x00: // P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
        return spk.size() == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 0x14 && spk[23] == 0x88 && spk[24] == 0xac;
    case 0x01: // P2SH: OP_HASH160 <20> OP_EQUAL
        return spk.size() == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87;
    case 0x02: // P2WPKH: OP_0 <20>
        return IsP2WPKHScript(spk);
    case 0x03: // P2TR: OP_1 <32>
        return spk.size() == 34 && spk[0] == 0x51 && spk[1] == 0x20;
    default:
        return false;
    }
}

namespace {

//! An ECDSA signature element as a source proof carries it: DER bytes and one
//! sighash byte, which must be SIGHASH_ALL (BIP322, required rules). The DER
//! itself is checked by the script interpreter under the fixed flags.
bool IsSighashAllElement(std::span<const unsigned char> sig)
{
    return sig.size() >= 9 && sig.size() <= 73 && sig.back() == SIGHASH_ALL;
}

} // namespace

bool VerifyBip322Full(uint8_t source_family, std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message,
                      std::span<const unsigned char> full_signature, Bip322Fields fields)
{
    if (!ScriptMatchesFamily(source_family, script_pub_key)) return false;
    CMutableTransaction to_sign;
    try {
        DataStream ss{full_signature};
        ss >> TX_WITH_WITNESS(to_sign);
        if (!ss.empty()) return false; // trailing bytes
    } catch (const std::exception&) {
        return false;
    }
    // Canonical encoding: re-serializing must give back the same bytes.
    {
        DataStream again;
        again << TX_WITH_WITNESS(to_sign);
        if (again.size() != full_signature.size() || std::memcmp(again.data(), full_signature.data(), again.size()) != 0) return false;
    }
    const CMutableTransaction to_spend = Bip322ToSpend(script_pub_key, message);
    const CMutableTransaction want = Bip322ToSign(to_spend);
    switch (fields) {
    case Bip322Fields::DEFAULTS:
        if (to_sign.version != 0 || to_sign.nLockTime != 0 || to_sign.vin.size() != 1 || to_sign.vin[0].nSequence != 0) return false;
        break;
    case Bip322Fields::AS_PUBLISHED:
        if (to_sign.version != 0 && to_sign.version != 2) return false;
        break;
    default:
        return false;
    }
    if (to_sign.vin.size() != 1 || to_sign.vout.size() != 1) return false;
    if (to_sign.vin[0].prevout != want.vin[0].prevout) return false;
    if (to_sign.vout[0].nValue != 0 || to_sign.vout[0].scriptPubKey != want.vout[0].scriptPubKey) return false;

    // The exact shape of the satisfaction for the family. Nothing else is a proof.
    const CScript& script_sig = to_sign.vin[0].scriptSig;
    const auto& stack = to_sign.vin[0].scriptWitness.stack;
    switch (source_family) {
    case 0x00: { // scriptSig: one direct push of the signature, one direct push of a 33-byte key; no witness
        if (!stack.empty() || script_sig.empty()) return false;
        const size_t sig_len = script_sig[0];
        if (sig_len < 9 || sig_len > 73) return false;
        if (script_sig.size() != 1 + sig_len + 1 + CPubKey::COMPRESSED_SIZE) return false;
        if (script_sig[1 + sig_len] != CPubKey::COMPRESSED_SIZE) return false;
        if (!IsSighashAllElement(std::span<const unsigned char>{script_sig.data() + 1, sig_len})) return false;
        break;
    }
    case 0x01: // scriptSig: one direct push of the 22-byte P2WPKH program; witness: signature, 33-byte key
        if (script_sig.size() != 23 || script_sig[0] != 0x16 || script_sig[1] != 0x00 || script_sig[2] != 0x14) return false;
        if (stack.size() != 2 || stack[1].size() != CPubKey::COMPRESSED_SIZE || !IsSighashAllElement(stack[0])) return false;
        break;
    case 0x02: // empty scriptSig; witness: signature, 33-byte key
        if (!script_sig.empty()) return false;
        if (stack.size() != 2 || stack[1].size() != CPubKey::COMPRESSED_SIZE || !IsSighashAllElement(stack[0])) return false;
        break;
    case 0x03: // key path only: empty scriptSig; witness: one BIP340 signature, SIGHASH_DEFAULT (64 bytes) or SIGHASH_ALL (65)
        if (!script_sig.empty() || stack.size() != 1) return false;
        if (stack[0].size() != 64 && !(stack[0].size() == 65 && stack[0].back() == SIGHASH_ALL)) return false;
        break;
    default:
        return false;
    }

    const CTransaction tx{to_sign};
    const CScript spk(script_pub_key.begin(), script_pub_key.end());
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{CTxOut{to_spend.vout[0]}}, /*force=*/true);
    ScriptError err;
    return VerifyScript(tx.vin[0].scriptSig, spk, &tx.vin[0].scriptWitness, BIP322_PROOF_SCRIPT_FLAGS,
                        GenericTransactionSignatureChecker<CTransaction>(&tx, 0, /*amount=*/0, txdata, MissingDataBehavior::FAIL), &err);
}

bool VerifyBip322FullP2WPKH(std::span<const unsigned char> script_pub_key, std::span<const unsigned char> message,
                            std::span<const unsigned char> full_signature)
{
    return VerifyBip322Full(0x02, script_pub_key, message, full_signature, Bip322Fields::DEFAULTS);
}

} // namespace QSAVE::registered
