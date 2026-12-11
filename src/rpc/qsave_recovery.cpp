// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: a deterministic regtest test-builder RPC.
// createqsaverecovery
// builds a protective-redirection ENTRY transaction that sweeps one source
// output to a recognized recovery output, under the profile this node
// enforces. It is a REGTEST-only producer helper and composes the same
// consensus library constructions the validators check.

#include <chainparams.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/redirect.h>
#include <consensus/qsave/recovery/release.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/qsave/recovery/template.h>
#include <core_io.h>
#include <primitives/transaction.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/script.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <validation.h>

#include <optional>
#include <vector>

namespace {

const QSAVE::QSAVEProductionProfile& EnsureLoadedRecoveryProfile(const JSONRPCRequest& request,
                                                                 std::optional<QSAVE::QSAVEProductionProfile>& holder)
{
    if (EnsureAnyChainman(request.context).GetParams().GetChainType() != ChainType::REGTEST) {
        throw JSONRPCError(RPC_MISC_ERROR, "QSAVE recovery RPCs are regtest-only producer helpers");
    }
    // The profile this node enforces (the same load getqsaveinfo reports), so
    // that the record built here names the profile validation checks it
    // against.
    holder = QSAVE::LoadQSAVEProfile(EnsureAnyChainman(request.context).GetParams());
    if (!holder.has_value() || !holder->loaded || !holder->recovery.has_value()) {
        throw JSONRPCError(RPC_MISC_ERROR, "no QSAVE profile with a recovery extension is loaded");
    }
    return *holder;
}

std::vector<unsigned char> RequireHex(const UniValue& v, const std::string& name)
{
    return ParseHexV(v, name);
}

static RPCMethod createqsaverecovery()
{
    return RPCMethod{
        "createqsaverecovery",
        "Build a protective-redirection ENTRY transaction (regtest-only) that sweeps one\n"
        "source output to a recognized protective-recovery output under the profile this node enforces.\n"
        "One input and one recovery output. (A factorless transfer to recovery may also sweep several\n"
        "outputs, each to its own recovery output; this helper builds the form of one.)\n",
        {
            {"txid", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Source outpoint txid"},
            {"vout", RPCArg::Type::NUM, RPCArg::Optional::NO, "Source outpoint index"},
            {"amount_sats", RPCArg::Type::NUM, RPCArg::Optional::NO, "Source output value in satoshis"},
            {"script_pub_key", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Source scriptPubKey (hex)"},
            {"fee_sats", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "Recovery fee in satoshis (default 1000)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "",
                  {
                      {RPCResult::Type::STR_HEX, "hex", "The unsigned redirection transaction"},
                      {RPCResult::Type::STR_HEX, "recovery_scriptpubkey", "The recovery output scriptPubKey"},
                      {RPCResult::Type::STR_HEX, "recovery_id", "The recovery identifier"},
                      {RPCResult::Type::STR_HEX, "recovery_nonce", "The entry nonce (needed to release)"},
                  }},
        RPCExamples{HelpExampleCli("createqsaverecovery", "\"<txid>\" 0 50000 \"76a914...88ac\"")},
        [](const RPCMethod&, const JSONRPCRequest& request) -> UniValue {
            using namespace QSAVE::recovery;
            std::optional<QSAVE::QSAVEProductionProfile> holder;
            const QSAVE::QSAVEProductionProfile& profile = EnsureLoadedRecoveryProfile(request, holder);
            const QSAVERecoveryProfile& rec = *profile.recovery;

            const uint256 txid = uint256(RequireHex(request.params[0], "txid"));
            const int vout = request.params[1].getInt<int>();
            const int64_t amount = request.params[2].getInt<int64_t>();
            const std::vector<unsigned char> spk_bytes = RequireHex(request.params[3], "script_pub_key");
            const int64_t fee = request.params[4].isNull() ? 1000 : request.params[4].getInt<int64_t>();

            CTxIn in;
            in.prevout = COutPoint{Txid::FromUint256(txid), static_cast<uint32_t>(vout)};
            const CTxOut prevout{amount, CScript(spk_bytes.begin(), spk_bytes.end())};
            const SourceDescriptor sd = BuildSourceDescriptor(rec, 0, in, prevout, false);

            RecoveryRecord record;
            record.network_id = profile.network_id;
            record.activation_id = profile.activation_id;
            record.conditional_profile_hash = rec.conditional_profile_hash;
            record.automatic_factor_registry_hash = rec.automatic_factor_registry_hash;
            record.post_quantum_native_registry_hash = rec.post_quantum_native_registry_hash;
            record.recovery_profile_id = rec.recovery_profile_id;
            record.recovery_profile_hash = rec.recovery_profile_hash;
            record.recovery_policy_id = rec.recovery_policy_id;
            record.recovery_nonce = uint256(RequireHex(
                request.params[0], "txid")); // deterministic per source; any 32-byte value works
            record.source_set_hash = SourceSetHash({sd});
            record.source_classification_hash = SourceClassificationHash({sd});
            record.recovery_id = ComputeRecoveryId(record);

            const CScript witness = BuildRecoveryWitnessScript(EntryMetadataFromRecord(record), rec);
            const CScript recovery_spk = RecoveryScriptPubKey(witness);
            CMutableTransaction mtx;
            mtx.vin.push_back(in);
            mtx.vout.emplace_back(amount - fee, recovery_spk);
            record.recovery_outputs_hash = RecoveryOutputsHash(CTransaction{mtx}, {0});
            record.record_hash = ComputeRecordHash(record);
            for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, RecordKind::ENTRY,
                                                             EncodeEntryRecord(record), 400)) {
                mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
            }

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("hex", EncodeHexTx(CTransaction{mtx}));
            obj.pushKV("recovery_scriptpubkey", HexStr(recovery_spk));
            obj.pushKV("recovery_id", record.recovery_id.GetHex());
            obj.pushKV("recovery_nonce", record.recovery_nonce.GetHex());
            return obj;
        },
    };
}

} // namespace

void RegisterQSAVERecoveryRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"rawtransactions", &createqsaverecovery},
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
