// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/qsave/enumerate.h>

#include <consensus/qsave/scripttype.h>
#include <consensus/qsave/verify.h> // UniversalScopeScriptTypes
#include <script/signingprovider.h>
#include <script/solver.h>
#include <uint256.h>
#include <wallet/wallet.h>

#include <algorithm>
#include <memory>
#include <vector>

namespace wallet::qsave {

std::vector<QSAVEUnregisteredUtxo> EnumerateQSAVEUnregistered(const CWallet& wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    const std::vector<QSAVE::PrevoutScriptType>& in_scope = QSAVE::UniversalScopeScriptTypes();

    std::vector<QSAVEUnregisteredUtxo> rows;
    for (const auto& [outpoint, txo] : wallet.GetTXOs()) {
        const CWalletTx& wtx = txo.GetWalletTx();
        const CTxOut& txout = txo.GetTxOut();
        if (wallet.IsSpent(outpoint)) continue;
        const int depth = wallet.GetTxDepthInMainChain(wtx);
        if (depth < 0) continue; // conflicted
        if (wallet.IsTxImmatureCoinBase(wtx)) continue;

        // QSAVE::ClassifyPrevout tells the nested P2SH forms apart by the
        // redeem script in the spending scriptSig. There is no spending input
        // here, so give it one that carries the redeem script the wallet
        // knows. Where the wallet does not know it the type is not known.
        CTxIn synthetic_txin;
        bool unknown_redeem_script{false};
        std::vector<std::vector<unsigned char>> sols;
        if (Solver(txout.scriptPubKey, sols) == TxoutType::SCRIPTHASH) {
            CScript redeem_script;
            const std::unique_ptr<SigningProvider> provider = wallet.GetSolvingProvider(txout.scriptPubKey);
            if (provider && provider->GetCScript(CScriptID(uint160(sols[0])), redeem_script)) {
                synthetic_txin.scriptSig << std::vector<unsigned char>(redeem_script.begin(), redeem_script.end());
            } else {
                unknown_redeem_script = true;
            }
        }
        const QSAVE::PrevoutScriptType type = unknown_redeem_script
            ? QSAVE::PrevoutScriptType::UNKNOWN_NONSTANDARD
            : QSAVE::ClassifyPrevout(txout, synthetic_txin);
        if (std::find(in_scope.begin(), in_scope.end(), type) == in_scope.end()) continue;

        QSAVEUnregisteredUtxo row;
        row.outpoint = outpoint;
        row.amount = txout.nValue;
        row.script_pub_key = txout.scriptPubKey;
        row.script_type = type;
        row.depth = depth;
        rows.push_back(std::move(row));
    }

    std::sort(rows.begin(), rows.end(), [](const QSAVEUnregisteredUtxo& a, const QSAVEUnregisteredUtxo& b) {
        return a.outpoint < b.outpoint;
    });
    return rows;
}

const char* QSAVEScriptTypeName(QSAVE::PrevoutScriptType type)
{
    // Keep these strings identical to PrevoutScriptTypeName (src/rpc/qsave.cpp).
    switch (type) {
    case QSAVE::PrevoutScriptType::P2PK: return "P2PK";
    case QSAVE::PrevoutScriptType::P2PKH: return "P2PKH";
    case QSAVE::PrevoutScriptType::P2SH_LEGACY_SCRIPT: return "P2SH_LEGACY_SCRIPT";
    case QSAVE::PrevoutScriptType::P2WPKH: return "P2WPKH";
    case QSAVE::PrevoutScriptType::P2WSH: return "P2WSH";
    case QSAVE::PrevoutScriptType::P2TR: return "P2TR";
    case QSAVE::PrevoutScriptType::BARE_MULTISIG: return "BARE_MULTISIG";
    case QSAVE::PrevoutScriptType::BARE_SCRIPT: return "BARE_SCRIPT";
    case QSAVE::PrevoutScriptType::PROVABLY_UNSPENDABLE: return "PROVABLY_UNSPENDABLE";
    case QSAVE::PrevoutScriptType::UNKNOWN_STANDARD: return "UNKNOWN_STANDARD";
    case QSAVE::PrevoutScriptType::UNKNOWN_NONSTANDARD: return "UNKNOWN_NONSTANDARD";
    case QSAVE::PrevoutScriptType::P2SH_P2WPKH: return "P2SH_P2WPKH";
    case QSAVE::PrevoutScriptType::P2SH_P2WSH: return "P2SH_P2WSH";
    }
    return "UNKNOWN";
}

} // namespace wallet::qsave
