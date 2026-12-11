// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: list the wallet's unspent outputs that have no second factor
// registered, for the RPC listqsavevulnerable. This wallet registers no second
// factor and holds no registration, so it cannot say of any output that it has
// one: every unspent output it owns of a script type the QSAVE rule covers is
// listed. Each row identifies the output and names its QSAVE script type.
// Non-consensus, bitcoin_wallet only.

#ifndef BITCOIN_WALLET_QSAVE_ENUMERATE_H
#define BITCOIN_WALLET_QSAVE_ENUMERATE_H

#include <consensus/amount.h>
#include <consensus/qsave/bundle.h> // QSAVE::PrevoutScriptType
#include <primitives/transaction.h> // COutPoint
#include <script/script.h>
#include <sync.h>
#include <wallet/wallet.h>

#include <vector>

namespace wallet::qsave {

//! One unspent wallet output with no second factor registered.
struct QSAVEUnregisteredUtxo {
    COutPoint outpoint;
    CAmount amount{0};
    CScript script_pub_key;
    //! The node's QSAVE script type of the output (QSAVE::ClassifyPrevout).
    QSAVE::PrevoutScriptType script_type{QSAVE::PrevoutScriptType::UNKNOWN_NONSTANDARD};
    //! Depth of the funding transaction in the active chain (0 = unconfirmed).
    int depth{0};
};

//! Every unspent, non-conflicted wallet output whose QSAVE script type is in
//! the rule's scope (QSAVE::UniversalScopeScriptTypes), immature coinbase
//! outputs excluded. Rows are sorted ascending by outpoint. A P2SH output is
//! classified with the redeem script the wallet knows; where the wallet does
//! not know it the type is UNKNOWN_NONSTANDARD.
std::vector<QSAVEUnregisteredUtxo> EnumerateQSAVEUnregistered(const CWallet& wallet)
    EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet);

//! Name of a QSAVE script type. The strings are those of PrevoutScriptTypeName
//! in src/rpc/qsave.cpp (the node RPCs), which the wallet library cannot link.
const char* QSAVEScriptTypeName(QSAVE::PrevoutScriptType type);

} // namespace wallet::qsave

#endif // BITCOIN_WALLET_QSAVE_ENUMERATE_H
