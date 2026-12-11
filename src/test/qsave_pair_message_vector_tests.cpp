// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: the node's message construction against the test vectors of
// src/test/data/qsave_pair_message_vectors.json.
//
// The file is made and checked by contrib/qsave/gen_pair_message_vectors.py,
// which uses the Python standard library alone and shares no code with the
// node. This suite is the other half: for every vector it builds the
// transaction from the field-by-field inputs, runs message.cpp (the per-input
// spend message under the paired carrier) or recovery/release.cpp (the owner's
// release message), and compares every hash with the file. For the two
// vectors that carry one it makes the SLH-DSA-SHA2-128s key from the fixed
// test seeds, signs deterministically, and requires the file's bytes.

#include <consensus/qsave/bundle.h>
#include <consensus/qsave/message.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/recovery/release.h>
#include <consensus/qsave/registered/registry.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>
#include <hash.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <streams.h>
#include <test/data/qsave_pair_message_vectors.json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <iostream>
#include <set>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

Bytes Hex(const UniValue& v) { return ParseHex(v.get_str()); }

//! A 32-byte value given as the bytes that are hashed, in order.
uint256 Raw32(const UniValue& v)
{
    const Bytes b = Hex(v);
    BOOST_REQUIRE_EQUAL(b.size(), 32U);
    uint256 out;
    std::memcpy(out.begin(), b.data(), 32);
    return out;
}

std::string RawHex(const uint256& v) { return HexStr(std::span<const unsigned char>{v.begin(), 32}); }

uint256 Tagged(const std::string& tag, const Bytes& msg)
{
    uint256 t, out;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(t.begin());
    CSHA256().Write(t.begin(), 32).Write(t.begin(), 32).Write(msg.data(), msg.size()).Finalize(out.begin());
    return out;
}

struct BuiltTx {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
};

BuiltTx Build(const UniValue& t)
{
    BuiltTx b;
    b.tx.version = t["version"].getInt<uint32_t>();
    b.tx.nLockTime = t["lock_time"].getInt<uint32_t>();
    for (const UniValue& in : t["inputs"].getValues()) {
        CTxIn txin;
        const auto txid = Txid::FromHex(in["txid"].get_str());
        BOOST_REQUIRE(txid.has_value());
        txin.prevout = COutPoint{*txid, in["vout"].getInt<uint32_t>()};
        txin.nSequence = in["sequence"].getInt<uint32_t>();
        const Bytes sig = Hex(in["script_sig"]);
        txin.scriptSig = CScript(sig.begin(), sig.end());
        for (const UniValue& w : in["witness"].getValues()) txin.scriptWitness.stack.push_back(Hex(w));
        b.tx.vin.push_back(txin);
        const Bytes spk = Hex(in["spent_script_pub_key"]);
        b.spent.emplace_back(in["spent_amount"].getInt<int64_t>(), CScript(spk.begin(), spk.end()));
    }
    for (const UniValue& out : t["outputs"].getValues()) {
        const Bytes spk = Hex(out["script_pub_key"]);
        b.tx.vout.emplace_back(out["amount"].getInt<int64_t>(), CScript(spk.begin(), spk.end()));
    }
    return b;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(qsave_pair_message_vector_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(node_message_construction_matches_the_vectors)
{
    UniValue doc;
    BOOST_REQUIRE(doc.read(json_tests::qsave_pair_message_vectors));
    const UniValue& ids = doc["identifiers"];
    const uint256 network_id = Raw32(ids["network_id"]);
    const uint256 activation_id = Raw32(ids["activation_id"]);
    const uint256 consensus_domain = Raw32(ids["consensus_domain"]);
    const Bytes spend_magic = Hex(ids["spend_magic"]);
    BOOST_REQUIRE_EQUAL(spend_magic.size(), QSAVE::QSAVE_SPEND_MAGIC_BYTES);

    // The pair's carrier script follows from the identifiers.
    const Bytes program = QSAVE::ComputePairCarrierProgram(network_id, activation_id, Raw32(ids["carrier_format_id"]));
    const CScript carrier = CScript() << CScript::EncodeOP_N(ids["pair_witness_version"].getInt<int>()) << program;
    BOOST_CHECK_EQUAL(HexStr(carrier), ids["pair_carrier_script"].get_str());

    const std::vector<UniValue>& vectors = doc["vectors"].getValues();
    BOOST_REQUIRE_GE(vectors.size(), 12U);
    std::set<std::string> names, messages;
    size_t n_spend = 0, n_release = 0, n_signed = 0, n_messages = 0;

    for (const UniValue& vec : vectors) {
        const std::string name = vec["name"].get_str();
        BOOST_TEST_CONTEXT("vector " << name)
        {
            BOOST_CHECK(names.insert(name).second);
            const UniValue& want = vec["expected"];
            const BuiltTx b = Build(vec["transaction"]);
            const CTransaction tx{b.tx};
            // The transaction the fields describe is the one the file serializes.
            DataStream ser;
            ser << TX_WITH_WITNESS(tx);
            BOOST_CHECK_EQUAL(HexStr(ser), want["raw_transaction"].get_str());
            BOOST_CHECK_EQUAL(tx.GetHash().GetHex(), want["txid"].get_str());
            BOOST_CHECK(b.tx.vout.back().scriptPubKey == carrier && b.tx.vout.back().nValue == 0);

            uint256 signed_message;
            if (vec["kind"].get_str() == "spend") {
                ++n_spend;
                const UniValue& bundle = vec["bundle"];
                const uint16_t bundle_version = bundle["bundle_version"].getInt<uint16_t>();
                const uint16_t proof_system_id = bundle["proof_system_id"].getInt<uint16_t>();
                const auto mode = static_cast<QSAVE::AggregationMode>(bundle["aggregation_mode"].getInt<uint8_t>());
                const QSAVE::QSAVETransactionView view = QSAVE::BuildQSAVETransactionView(
                    tx, proof_system_id, activation_id, QSAVE::QSAVEBindingHeader{}, QSAVE::QSAVETransportHeader{}, spend_magic);
                const QSAVE::QSAVESharedTxHashes shared =
                    QSAVE::ComputeQSAVESharedTxHashes(view, tx, b.spent, QSAVE::SpendTxidBinding::BOUND);
                const UniValue& hashes = want["hashes"];
                BOOST_CHECK_EQUAL(RawHex(shared.qsave_tx_view_hash), hashes["tx_view_hash"].get_str());
                BOOST_CHECK_EQUAL(RawHex(shared.hash_prevouts), hashes["hash_prevouts"].get_str());
                BOOST_CHECK_EQUAL(RawHex(shared.hash_amounts), hashes["hash_amounts"].get_str());
                BOOST_CHECK_EQUAL(RawHex(shared.hash_scriptpubkeys), hashes["hash_scriptpubkeys"].get_str());
                BOOST_CHECK_EQUAL(RawHex(shared.hash_sequences), hashes["hash_sequences"].get_str());
                BOOST_CHECK_EQUAL(RawHex(shared.hash_non_qsave_outputs), hashes["hash_outputs"].get_str());
                BOOST_REQUIRE(shared.spend_txid.has_value());
                BOOST_CHECK_EQUAL(RawHex(*shared.spend_txid), hashes["spend_txid"].get_str());

                std::vector<QSAVE::QSAVEClaim> claims;
                for (const UniValue& c : vec["claims"].getValues()) {
                    QSAVE::QSAVEClaim claim;
                    claim.input_index = c["input_index"].getInt<uint32_t>();
                    BOOST_REQUIRE_LT(claim.input_index, b.tx.vin.size());
                    claim.prevout = b.tx.vin[claim.input_index].prevout;
                    claim.prevout_script_type = static_cast<QSAVE::PrevoutScriptType>(c["prevout_script_type"].getInt<uint8_t>());
                    claim.auth_mode = static_cast<QSAVE::AuthMode>(c["auth_mode"].getInt<uint8_t>());
                    claim.commitment_id = Raw32(c["commitment_id"]);
                    claim.policy_id = Raw32(c["policy_id"]);
                    claim.proof_descriptor_index = c["proof_descriptor_index"].getInt<uint32_t>();
                    claim.aggregate_claim_index = c["aggregate_claim_index"].getInt<uint32_t>();
                    claim.claim_metadata_hash = Raw32(c["claim_metadata_hash"]);
                    claims.push_back(claim);
                }
                const std::vector<uint256> got = QSAVE::ComputeQSAVEMessages(
                    view, tx, b.spent, claims, consensus_domain, network_id, activation_id, bundle_version, proof_system_id,
                    mode, QSAVE::SpendTxidBinding::BOUND);
                const std::vector<uint256> unbound = QSAVE::ComputeQSAVEMessages(
                    view, tx, b.spent, claims, consensus_domain, network_id, activation_id, bundle_version, proof_system_id,
                    mode, QSAVE::SpendTxidBinding::NOT_BOUND);
                const std::vector<UniValue>& want_messages = want["messages"].getValues();
                BOOST_REQUIRE_EQUAL(got.size(), want_messages.size());
                for (size_t i = 0; i < got.size(); ++i) {
                    BOOST_CHECK_EQUAL(RawHex(got[i]), want_messages[i]["message"].get_str());
                    // The file's serialized message is the preimage of that hash.
                    BOOST_CHECK(Tagged("QSAVE/v1/spend", Hex(want_messages[i]["serialized_message"])) == got[i]);
                    // Without the transaction identifier it is another message.
                    BOOST_CHECK(unbound[i] != got[i]);
                    BOOST_CHECK(messages.insert(RawHex(got[i])).second);
                    ++n_messages;
                }
                signed_message = got[0];
            } else {
                ++n_release;
                const UniValue& rel = vec["release"];
                const uint32_t n_plain = rel["n_plain_outputs"].getInt<uint32_t>();
                const uint32_t in = rel["release_input"].getInt<uint32_t>();
                const uint32_t out = rel["destination_output"].getInt<uint32_t>();
                BOOST_REQUIRE(in < b.tx.vin.size() && out < b.tx.vout.size());
                const uint256 digest = QSAVE::recovery::ComputeReleaseTxDigest(tx, b.spent, n_plain, Raw32(rel["record_binding"]));
                BOOST_CHECK_EQUAL(RawHex(digest), want["release_tx_digest"].get_str());
                BOOST_CHECK(Tagged("PQRECOVERY/release-tx-digest/v1", Hex(want["serialized_digest"])) == digest);
                QSAVE::recovery::RecoveryScriptMetadata meta;
                meta.recovery_id = Raw32(rel["recovery_id"]);
                meta.source_set_hash = Raw32(rel["source_set_hash"]);
                const CScript& dest = b.tx.vout[out].scriptPubKey;
                const uint256 message = QSAVE::recovery::ComputeReleaseMessage(
                    network_id, activation_id, meta, b.tx.vin[in].prevout.hash.ToUint256(), b.tx.vin[in].prevout.n,
                    Bytes(dest.begin(), dest.end()), b.tx.vout[out].nValue, digest);
                BOOST_CHECK_EQUAL(RawHex(message), want["message"].get_str());
                BOOST_CHECK(Tagged("PQRECOVERY/release-message/v2", Hex(want["serialized_message"])) == message);
                BOOST_CHECK(messages.insert(RawHex(message)).second);
                ++n_messages;
                signed_message = message;
            }

            if (vec.exists("signature")) {
                ++n_signed;
                const UniValue& s = vec["signature"];
                BOOST_CHECK_EQUAL(s["parameter_set"].get_str(), "SLH-DSA-SHA2-128s");
                QSAVE::registered::RegistryEntry entry;
                entry.message_layout = QSAVE::registered::MessageLayout::QD4_AUTHORIZATION;
                entry.factor_id = Hex(s["factor_id"]);
                entry.factor_version = s["factor_version"].getInt<uint32_t>();
                entry.context = Hex(s["context"]);
                uint256 am;
                BOOST_REQUIRE(QSAVE::registered::AuthorizationMessage(entry, signed_message, am));
                BOOST_CHECK_EQUAL(RawHex(am), want["authorization_message"].get_str());
                BOOST_CHECK(Tagged("QD4/v1/authorization", Hex(want["authorization_cbor"])) == am);

                const auto ps = slhdsa::ParamSet::SHA2_128S;
                slhdsa::SecretKey sk;
                Bytes pk, sig;
                BOOST_REQUIRE(slhdsa::KeyGenInternal(ps, Hex(s["sk_seed"]), Hex(s["sk_prf"]), Hex(s["pk_seed"]), sk, pk));
                const std::span<const unsigned char> am_span{am.begin(), 32};
                // The deterministic variant: no added randomness.
                BOOST_REQUIRE(slhdsa::Sign(ps, sk, am_span, entry.context, {}, sig));
                if (s["signature"].get_str().empty()) {
                    // A file made without its signatures: print them for
                    // gen_pair_message_vectors.py --set-signature.
                    std::cout << "QSAVE_VECTOR_SIGNATURE " << name << " " << HexStr(pk) << " " << HexStr(sig) << std::endl;
                    BOOST_ERROR("vector " << name << " has no signature in the file");
                    continue;
                }
                BOOST_CHECK_EQUAL(HexStr(pk), s["public_key"].get_str());
                BOOST_CHECK_EQUAL(sig.size(), 7856U);
                BOOST_CHECK(HexStr(sig) == s["signature"].get_str());
                const Bytes file_sig = Hex(s["signature"]);
                BOOST_CHECK(slhdsa::Verify(ps, Hex(s["public_key"]), am_span, entry.context, file_sig));
                // Not over the bare message, and not with a bit changed.
                BOOST_CHECK(!slhdsa::Verify(ps, pk, std::span<const unsigned char>{signed_message.begin(), 32}, entry.context, file_sig));
                Bytes bad = file_sig;
                bad[bad.size() / 2] ^= 0x01;
                BOOST_CHECK(!slhdsa::Verify(ps, pk, am_span, entry.context, bad));
            }
        }
    }
    BOOST_CHECK_GE(n_spend, 10U);
    BOOST_CHECK_GE(n_release, 1U);
    BOOST_CHECK_EQUAL(n_signed, 2U);
    BOOST_CHECK_EQUAL(messages.size(), n_messages);
    for (const char* required : {"p2wpkh", "p2pkh", "p2sh_p2wpkh", "p2tr_key_path", "p2wsh_2_of_3_multisig",
                                 "many_coins_to_recovery_fee_only_input", "owner_release"}) {
        BOOST_CHECK_MESSAGE(names.count(required) == 1, "no vector named " << required);
    }
}

BOOST_AUTO_TEST_SUITE_END()
