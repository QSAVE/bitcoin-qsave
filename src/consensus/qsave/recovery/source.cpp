// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/qsave/recovery/source.h>

#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/scripttype.h>
#include <script/script.h>

#include <algorithm>

namespace QSAVE {
namespace recovery {

namespace {

void AppendU8(std::vector<unsigned char>& out, uint8_t v) { out.push_back(v); }
void AppendU32(std::vector<unsigned char>& out, uint32_t v)
{
    for (int i = 0; i < 4; ++i) out.push_back((v >> (8 * i)) & 0xff);
}
void AppendI64(std::vector<unsigned char>& out, int64_t v)
{
    const auto u = static_cast<uint64_t>(v);
    for (int i = 0; i < 8; ++i) out.push_back((u >> (8 * i)) & 0xff);
}
void AppendVec(std::vector<unsigned char>& out, const std::vector<unsigned char>& v)
{
    AppendU32(out, static_cast<uint32_t>(v.size()));
    out.insert(out.end(), v.begin(), v.end());
}

//! Last data push of a scriptSig (the revealed P2SH redeem script), or empty
//! when the scriptSig is not push-only / has no push (the caller then falls
//! back to OPAQUE binding — never an exemption).
std::vector<unsigned char> LastScriptSigPush(const CScript& script_sig)
{
    std::vector<unsigned char> last;
    CScript::const_iterator it = script_sig.begin();
    opcodetype op;
    std::vector<unsigned char> data;
    while (it < script_sig.end()) {
        if (!script_sig.GetOp(it, op, data)) return {};
        if (op > OP_16) return {};
        last = data;
    }
    return last;
}

//! Taproot witness stack with any annex removed (BIP341: a final element
//! starting 0x50 in a stack of >= 2 elements is the annex).
std::vector<std::vector<unsigned char>> StackWithoutAnnex(const CTxIn& txin)
{
    std::vector<std::vector<unsigned char>> stack = txin.scriptWitness.stack;
    if (stack.size() >= 2 && !stack.back().empty() && stack.back()[0] == 0x50) {
        stack.pop_back();
    }
    return stack;
}

//! Canonical opaque spend-shape binding: scriptSig bytes, a 0x00 separator,
//! then each witness element, every part u32le-length-prefixed. Binds the
//! exact executed spend for paths the extractor does not model.
std::vector<unsigned char> OpaquePath(const CTxIn& txin)
{
    std::vector<unsigned char> out;
    AppendVec(out, std::vector<unsigned char>(txin.scriptSig.begin(), txin.scriptSig.end()));
    AppendU8(out, 0x00);
    AppendU32(out, static_cast<uint32_t>(txin.scriptWitness.stack.size()));
    for (const std::vector<unsigned char>& elem : txin.scriptWitness.stack) {
        AppendVec(out, elem);
    }
    return out;
}

} // namespace

RecoveryInputClass ClassifyRecoveryInput(const QSAVERecoveryProfile& rec,
                                         const CTxOut& prevout,
                                         const CTxIn& txin)
{
    // Native only when the EXECUTED path matches an active registry entry
    // The outer output alone never decides, and an empty registry makes
    // nothing native.
    if (MatchesNativeExecutedPath(rec.native_registry, prevout, txin)) {
        return RecoveryInputClass::POST_QUANTUM_NATIVE;
    }
    if (ClassifyPrevout(prevout, txin) == PrevoutScriptType::PROVABLY_UNSPENDABLE) {
        return RecoveryInputClass::PROVABLY_UNSPENDABLE;
    }
    // An exact pay-to-anchor scriptPubKey and nothing else. A
    // script that only resembles it (another program, another witness
    // version, the same bytes inside P2SH) falls through to the default.
    if (prevout.scriptPubKey.IsPayToAnchor()) {
        return RecoveryInputClass::KEYLESS_ANCHOR;
    }
    // Universal default: bare, unknown, non-standard, future witness versions,
    // matured coinbase — everything is two-factor-required, never exempt.
    return RecoveryInputClass::UNMIGRATED_TWO_FACTOR_REQUIRED;
}

SourceDescriptor BuildSourceDescriptor(const QSAVERecoveryProfile& rec,
                                       uint32_t input_index,
                                       const CTxIn& txin,
                                       const CTxOut& prevout,
                                       bool coinbase)
{
    SourceDescriptor sd;
    sd.input_index = input_index;
    sd.outpoint = txin.prevout;
    sd.amount = prevout.nValue;
    sd.script_pub_key.assign(prevout.scriptPubKey.begin(), prevout.scriptPubKey.end());
    sd.coinbase = coinbase;
    sd.base_type = ClassifyPrevout(prevout, txin);
    sd.classification = ClassifyRecoveryInput(rec, prevout, txin);

    switch (sd.base_type) {
    case PrevoutScriptType::P2PK:
    case PrevoutScriptType::P2PKH:
    case PrevoutScriptType::P2WPKH:
    case PrevoutScriptType::BARE_MULTISIG:
    case PrevoutScriptType::BARE_SCRIPT:
    case PrevoutScriptType::PROVABLY_UNSPENDABLE:
        // The spk itself is the whole executed path.
        sd.executed_path_kind = ExecutedPathKind::MARKER;
        sd.executed_path.clear();
        break;
    case PrevoutScriptType::P2SH_LEGACY_SCRIPT:
    case PrevoutScriptType::P2SH_P2WPKH:
    case PrevoutScriptType::P2SH_P2WSH: {
        const std::vector<unsigned char> redeem = LastScriptSigPush(txin.scriptSig);
        if (!redeem.empty()) {
            sd.executed_path_kind = ExecutedPathKind::EXTRACTED;
            sd.executed_path = redeem;
        } else {
            sd.executed_path_kind = ExecutedPathKind::OPAQUE;
            sd.executed_path = OpaquePath(txin);
        }
        break;
    }
    case PrevoutScriptType::P2WSH: {
        const auto& stack = txin.scriptWitness.stack;
        if (!stack.empty()) {
            sd.executed_path_kind = ExecutedPathKind::EXTRACTED;
            sd.executed_path = stack.back();
        } else {
            sd.executed_path_kind = ExecutedPathKind::OPAQUE;
            sd.executed_path = OpaquePath(txin);
        }
        break;
    }
    case PrevoutScriptType::P2TR: {
        const std::vector<std::vector<unsigned char>> stack = StackWithoutAnnex(txin);
        if (stack.size() >= 2) {
            // Script path: the leaf script is the second-to-last element
            // (control block is last).
            sd.executed_path_kind = ExecutedPathKind::EXTRACTED;
            sd.executed_path = stack[stack.size() - 2];
        } else {
            // Key path: the spk (taproot output key) is the executed path.
            sd.executed_path_kind = ExecutedPathKind::MARKER;
            sd.executed_path.clear();
        }
        break;
    }
    case PrevoutScriptType::UNKNOWN_NONSTANDARD:
        // A bare script that matches no template. Its scriptPubKey is the whole lock, as for
        // P2PK, P2PKH and bare multisig, so it has the marker path. The
        // scriptSig is not in the descriptor: the entry record commits to the
        // descriptor and sits in the outputs, so a scriptSig whose signature
        // signs the outputs (SIGHASH_ALL) could never be the one the record
        // names. Nothing is left unbound by this. A bare script is spent
        // with no witness (a witness there is SCRIPT_ERR_WITNESS_UNEXPECTED),
        // and the scriptSig is inside the entry transaction's txid, which
        // names the recovery output.
        // An input of this class that does carry a witness cannot be valid;
        // it keeps the opaque binding rather than be described as something
        // it is not.
        if (txin.scriptWitness.IsNull()) {
            sd.executed_path_kind = ExecutedPathKind::MARKER;
            sd.executed_path.clear();
        } else {
            sd.executed_path_kind = ExecutedPathKind::OPAQUE;
            sd.executed_path = OpaquePath(txin);
        }
        break;
    case PrevoutScriptType::UNKNOWN_STANDARD:
        // A witness program this node does not know (a future version, a
        // nested one). Its witness is outside the txid, so the descriptor
        // is what binds the spend that ran: opaque, as before.
        sd.executed_path_kind = ExecutedPathKind::OPAQUE;
        sd.executed_path = OpaquePath(txin);
        break;
    }
    return sd;
}

bool DecodeSourceDescriptor(const std::vector<unsigned char>& in, size_t& pos, SourceDescriptor& out)
{
    const auto read_u32 = [&](uint32_t& v) {
        if (in.size() - pos < 4) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(in[pos + i]) << (8 * i);
        pos += 4;
        return true;
    };
    const auto read_i64 = [&](int64_t& v) {
        if (in.size() - pos < 8) return false;
        uint64_t u = 0;
        for (int i = 0; i < 8; ++i) u |= static_cast<uint64_t>(in[pos + i]) << (8 * i);
        v = static_cast<int64_t>(u);
        pos += 8;
        return true;
    };
    const auto read_u8 = [&](uint8_t& v) {
        if (in.size() - pos < 1) return false;
        v = in[pos++];
        return true;
    };
    const auto read_vec = [&](std::vector<unsigned char>& v, uint32_t max_len) {
        uint32_t len = 0;
        if (!read_u32(len) || len > max_len || in.size() - pos < len) return false;
        v.assign(in.begin() + pos, in.begin() + pos + len);
        pos += len;
        return true;
    };

    if (pos > in.size()) return false;
    if (!read_u32(out.input_index)) return false;
    if (in.size() - pos < 32) return false;
    uint256 txid;
    std::copy(in.begin() + pos, in.begin() + pos + 32, txid.begin());
    pos += 32;
    uint32_t vout_n = 0;
    if (!read_u32(vout_n)) return false;
    out.outpoint = COutPoint{Txid::FromUint256(txid), vout_n};
    if (!read_i64(out.amount) || out.amount < 0) return false;
    uint8_t coinbase = 0, base = 0, cls = 0, kind = 0;
    if (!read_u8(coinbase) || coinbase > 1) return false;
    out.coinbase = coinbase == 1;
    if (!read_u8(base) || base > static_cast<uint8_t>(PrevoutScriptType::P2SH_P2WSH)) return false;
    out.base_type = static_cast<PrevoutScriptType>(base);
    if (!read_u8(cls) || cls > static_cast<uint8_t>(RecoveryInputClass::PROVABLY_UNSPENDABLE)) return false;
    out.classification = static_cast<RecoveryInputClass>(cls);
    if (!read_u8(kind) || kind > static_cast<uint8_t>(ExecutedPathKind::OPAQUE)) return false;
    out.executed_path_kind = static_cast<ExecutedPathKind>(kind);
    if (!read_vec(out.script_pub_key, 10000)) return false;
    if (!read_vec(out.executed_path, 100000)) return false;
    return true;
}

std::vector<unsigned char> EncodeSourceDescriptor(const SourceDescriptor& sd)
{
    std::vector<unsigned char> out;
    AppendU32(out, sd.input_index);
    const uint256& txid = sd.outpoint.hash.ToUint256();
    out.insert(out.end(), txid.begin(), txid.end());
    AppendU32(out, sd.outpoint.n);
    AppendI64(out, sd.amount);
    AppendU8(out, sd.coinbase ? 1 : 0);
    AppendU8(out, static_cast<uint8_t>(sd.base_type));
    AppendU8(out, static_cast<uint8_t>(sd.classification));
    AppendU8(out, static_cast<uint8_t>(sd.executed_path_kind));
    AppendVec(out, sd.script_pub_key);
    AppendVec(out, sd.executed_path);
    return out;
}

} // namespace recovery
} // namespace QSAVE
