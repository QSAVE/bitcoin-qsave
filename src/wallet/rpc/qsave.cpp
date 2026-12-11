// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the wallet's two read-only QSAVE RPCs. This wallet registers no second
// factor and holds no registration. listqsavevulnerable lists the wallet's
// unspent outputs of the script types the QSAVE rule covers; getqsavewalletinfo
// reports what the wallet knows of the node's QSAVE state. Neither RPC writes
// to the wallet or builds a transaction.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <addresstype.h>
#include <consensus/amount.h>
#include <consensus/qsave/profile.h>
#include <core_io.h>        // ValueFromAmount
#include <key_io.h>         // EncodeDestination
#include <policy/feerate.h> // CURRENCY_UNIT
#include <rpc/protocol.h>
#include <rpc/util.h>
#include <script/script.h>
#include <util/strencodings.h> // HexStr
#include <wallet/qsave/enumerate.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>

#include <univalue.h>

#include <memory>
#include <optional>
#include <vector>

namespace wallet {

RPCMethod getqsavewalletinfo()
{
    return RPCMethod{
        "getqsavewalletinfo",
        "Return what this wallet knows of the node's QSAVE state.\n"
        "This wallet registers no second factor and holds no registrations.\n"
        "The heights and the activation state of the rule are reported by getqsaveinfo.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "qsave_profile_loaded", "True if a QSAVE profile is loaded for this wallet's chain"},
                {RPCResult::Type::BOOL, "mandatory_active_next_block", "True if the node reports that the QSAVE mandatory stage applies to the block after its tip. False where no profile is loaded or the node's chain state is not reachable from the wallet"},
                {RPCResult::Type::NUM, "last_block_height", "The height of the last block the wallet has processed"},
            }
        },
        RPCExamples{
            HelpExampleCli("getqsavewalletinfo", "")
            + HelpExampleRpc("getqsavewalletinfo", "")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const std::optional<QSAVE::QSAVEProductionProfile> profile = pwallet->GetActiveQSAVEProfile();
            const bool profile_loaded{profile.has_value() && profile->loaded};
            // The stage comes from the node's one stage gate, never from the
            // profile heights (interfaces/chain.h).
            const bool mandatory{profile_loaded && pwallet->HaveChain() &&
                                 pwallet->chain().qsaveMandatoryActiveForNextBlock().value_or(false)};

            LOCK(pwallet->cs_wallet);
            UniValue obj(UniValue::VOBJ);
            obj.pushKV("qsave_profile_loaded", profile_loaded);
            obj.pushKV("mandatory_active_next_block", mandatory);
            obj.pushKV("last_block_height", pwallet->GetLastBlockHeight());
            return obj;
        },
    };
}

RPCMethod listqsavevulnerable()
{
    return RPCMethod{
        "listqsavevulnerable",
        "List this wallet's unspent outputs that have no second factor registered.\n"
        "This wallet holds no registrations: every unspent output it owns of a script type\n"
        "the QSAVE rule covers is listed. Outputs of conflicted transactions and immature\n"
        "coinbase outputs are left out. Each row identifies one output and names its QSAVE\n"
        "script type as the node classifies it. A P2SH output is classified with the redeem\n"
        "script the wallet knows; where the wallet does not know it the type is\n"
        "UNKNOWN_NONSTANDARD. Rows are sorted by outpoint.\n",
        {
            {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "Also report each row's scriptPubKey hex"},
            {"minconf", RPCArg::Type::NUM, RPCArg::Default{1}, "Only include outputs with at least this many confirmations"},
        },
        RPCResult{
            RPCResult::Type::ARR, "", "",
            {
                {RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR_HEX, "txid", "The transaction id of the output"},
                    {RPCResult::Type::NUM, "vout", "The output index"},
                    {RPCResult::Type::STR_AMOUNT, "amount", "The output value in " + CURRENCY_UNIT},
                    {RPCResult::Type::NUM, "confirmations", "The number of confirmations of the output"},
                    {RPCResult::Type::STR, "address", /*optional=*/true, "The address of the output (present only when the output script has one)"},
                    {RPCResult::Type::STR, "script_type", "The QSAVE script type of the output (e.g. P2PKH, P2WPKH, P2SH_P2WPKH, P2WSH, P2TR, UNKNOWN_STANDARD)"},
                    {RPCResult::Type::STR, "factor_path", /*optional=*/true, "What the verifiers of the node's profile take of this output's script class (present when a profile is loaded): \"single_key\" (a second factor can be registered or proved for it), \"multisig_only\" (only if its script is an m-of-n multisignature script), or \"none\". The answer is for the script class and says nothing of this output or this wallet: it does not say that the wallet holds a 64-byte seed or a registration for the output, that a P2PKH output's key is compressed, or that a P2TR output is a key path with no script tree; an output of a listed class can still have no owner route"},
                    {RPCResult::Type::BOOL, "recovery_only", /*optional=*/true, "True when factor_path is \"none\" (P2PK, bare multisig, bare script, an unknown witness version, a script the wallet cannot classify): from the enforcement height a spend of this output can only go to protective recovery"},
                    {RPCResult::Type::STR_HEX, "script_pub_key", /*optional=*/true, "The output script, hex (present only with verbose=true)"},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("listqsavevulnerable", "")
            + HelpExampleRpc("listqsavevulnerable", "")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            const std::shared_ptr<const CWallet> pwallet = GetWalletForJSONRPCRequest(request);
            if (!pwallet) return UniValue::VNULL;

            const bool verbose{request.params[0].isNull() ? false : request.params[0].get_bool()};
            const int minconf{request.params[1].isNull() ? 1 : request.params[1].getInt<int>()};
            if (minconf < 0) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "minconf must be non-negative");
            }

            // Make sure the results are valid at least up to the most recent block
            // the user could have gotten from another RPC command prior to now.
            pwallet->BlockUntilSyncedToCurrentChain();

            LOCK(pwallet->cs_wallet);

            // What the verifiers of the node's profile take of each class
            // (profile.h DeclaredFactorPath). No profile: the two fields are left out.
            const std::optional<QSAVE::QSAVEProductionProfile> profile = pwallet->GetActiveQSAVEProfile();

            UniValue result(UniValue::VARR);
            for (const wallet::qsave::QSAVEUnregisteredUtxo& row : wallet::qsave::EnumerateQSAVEUnregistered(*pwallet)) {
                if (row.depth < minconf) continue;

                UniValue entry(UniValue::VOBJ);
                entry.pushKV("txid", row.outpoint.hash.GetHex());
                entry.pushKV("vout", (int)row.outpoint.n);
                entry.pushKV("amount", ValueFromAmount(row.amount));
                entry.pushKV("confirmations", row.depth);
                CTxDestination dest;
                if (ExtractDestination(row.script_pub_key, dest)) {
                    entry.pushKV("address", EncodeDestination(dest));
                }
                entry.pushKV("script_type", wallet::qsave::QSAVEScriptTypeName(row.script_type));
                if (profile.has_value() && profile->loaded) {
                    const QSAVE::FactorPathKind kind = QSAVE::DeclaredFactorPath(*profile, row.script_type);
                    entry.pushKV("factor_path", kind == QSAVE::FactorPathKind::SINGLE_KEY ? "single_key"
                                              : kind == QSAVE::FactorPathKind::MULTISIG_ONLY ? "multisig_only" : "none");
                    entry.pushKV("recovery_only", kind == QSAVE::FactorPathKind::NONE);
                }
                if (verbose) {
                    entry.pushKV("script_pub_key", HexStr(row.script_pub_key));
                }
                result.push_back(std::move(entry));
            }
            return result;
        },
    };
}

} // namespace wallet
