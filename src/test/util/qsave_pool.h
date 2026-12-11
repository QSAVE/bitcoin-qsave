// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE: test helpers for the recovery pool's control structure. TEST VALUES
// ONLY. Every secret here is derived from a public string; nothing in this
// file is a key anyone should hold a coin under.
//
// Holders are named (role, index). The classical key of a holder is the
// recipe of contrib/qsave-recovery/gen_profile_pins.py derive_group_key:
//   scalar = TH("QSAVE/recovery/test-key/<role>/v1", u32le(index) || u32le(attempt))
// so roles "recovery-pool" and "supervisor-pool", indexes 0 to 4, are the ten
// keys pinned in the regtest profile. The Profile S key of a holder is
//   SK.seed, SK.prf, PK.seed = the first n bytes of
//   TH("QSAVE/recovery/test-pq-key/<role>/v1", u32le(index) || byte(part)), part = 0, 1, 2
// through slh_keygen_internal. SLH-DSA-SHA2-128s and profile byte 0x03 are
// TEST CHOICES; the parameter set is not decided.

#ifndef BITCOIN_TEST_UTIL_QSAVE_POOL_H
#define BITCOIN_TEST_UTIL_QSAVE_POOL_H

#include <coins.h>
#include <consensus/qsave/deployment.h>
#include <consensus/qsave/errors.h>
#include <consensus/qsave/pair.h>
#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/pool.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/record.h>
#include <consensus/qsave/recovery/release.h>
#include <consensus/qsave/recovery/source.h>
#include <consensus/qsave/recovery/template.h>
#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <consensus/qsave/verifier_iface.h>
#include <consensus/qsave/verify.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <crypto/slhdsa.h>
#include <crypto/slhdsa_sign.h>
#include <key.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/qsave_recovery_doubles.h>
#include <uint256.h>

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace qsave_pool_test {

using Bytes = std::vector<unsigned char>;
using namespace QSAVE;
using namespace QSAVE::recovery;

inline uint256 TH(const std::string& tag, const Bytes& msg)
{
    uint256 t, out;
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(t.begin());
    CSHA256().Write(t.begin(), 32).Write(t.begin(), 32).Write(msg.data(), msg.size()).Finalize(out.begin());
    return out;
}

struct Holder {
    std::string role;
    uint32_t index{0};
};

inline CKey ClassicalKey(const Holder& h)
{
    for (uint32_t attempt = 0;; ++attempt) {
        Bytes pre;
        for (int i = 0; i < 4; ++i) pre.push_back((h.index >> (8 * i)) & 0xff);
        for (int i = 0; i < 4; ++i) pre.push_back((attempt >> (8 * i)) & 0xff);
        const uint256 scalar = TH("QSAVE/recovery/test-key/" + h.role + "/v1", pre);
        CKey key;
        key.Set(scalar.begin(), scalar.end(), /*fCompressedIn=*/true);
        if (key.IsValid()) return key;
    }
}

struct PqKey {
    slhdsa::SecretKey sk;
    Bytes pk;
    uint256 hash;
};

inline constexpr slhdsa::ParamSet TEST_PARAM_SET = slhdsa::ParamSet::SHA2_128S; // a test choice
inline constexpr uint8_t TEST_PROFILE_BYTE = 0x03;                              // a test choice

//! Memoized: key generation is the slow part.
inline const PqKey& PqKeyFor(const Holder& h)
{
    static std::map<std::pair<std::string, uint32_t>, PqKey> cache;
    const auto it = cache.find({h.role, h.index});
    if (it != cache.end()) return it->second;
    const size_t n = slhdsa::GetParams(TEST_PARAM_SET)->n;
    Bytes seeds[3];
    for (uint8_t part = 0; part < 3; ++part) {
        Bytes pre;
        for (int i = 0; i < 4; ++i) pre.push_back((h.index >> (8 * i)) & 0xff);
        pre.push_back(part);
        const uint256 s = TH("QSAVE/recovery/test-pq-key/" + h.role + "/v1", pre);
        seeds[part].assign(s.begin(), s.begin() + n);
    }
    PqKey k;
    const bool ok = slhdsa::KeyGenInternal(TEST_PARAM_SET, seeds[0], seeds[1], seeds[2], k.sk, k.pk);
    assert(ok);
    const auto hash = seedproof::qd4recon::ComputeAuthorityHash(TEST_PROFILE_BYTE, k.pk);
    std::copy(hash.begin(), hash.end(), k.hash.begin());
    return cache.emplace(std::make_pair(h.role, h.index), std::move(k)).first->second;
}

inline PoolMember Member(const Holder& h)
{
    PoolMember m;
    m.classical = ClassicalKey(h).GetPubKey();
    m.pq_key_hash = PqKeyFor(h).hash;
    return m;
}

//! A control structure and who holds each seat.
struct TestPool {
    PoolControl control;
    std::vector<std::vector<Holder>> groups;
    std::vector<Holder> veto;
};

inline void AddGroup(TestPool& pool, uint8_t threshold, const std::string& role, uint32_t first, uint32_t count)
{
    PoolGroup g;
    g.threshold = threshold;
    std::vector<Holder> holders;
    for (uint32_t i = first; i < first + count; ++i) {
        holders.push_back(Holder{role, i});
        g.members.push_back(Member(holders.back()));
    }
    pool.control.groups.push_back(std::move(g));
    pool.groups.push_back(std::move(holders));
}

inline void AddVetoHolders(TestPool& pool, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) {
        pool.veto.push_back(Holder{"veto", i});
        pool.control.veto_holders.push_back(Member(pool.veto.back()));
    }
}

inline TestPool BasePool()
{
    TestPool pool;
    pool.control = RegtestDefaultPoolControl(); // for its Profile S entry
    pool.control.groups.clear();
    pool.control.levels.clear();
    return pool;
}

//! (iii) The protective-recovery draft: two groups of five, three from each,
//! both required. One level, no delay, no veto holder. The regtest default.
inline TestPool DraftStructure()
{
    TestPool pool = BasePool();
    AddGroup(pool, 3, "recovery-pool", 0, 5);
    AddGroup(pool, 3, "supervisor-pool", 0, 5);
    pool.control.levels.push_back(PoolLevel{{0, 1}, 0});
    return pool;
}

//! (i) and (ii) The design note: a primary group and a backup group, each m of
//! n, a short delay for the primary and a long one for the backup, and veto
//! holders.
inline TestPool PrimaryBackup(uint8_t m, uint32_t n, uint32_t delay_primary, uint32_t delay_backup, uint32_t n_veto)
{
    TestPool pool = BasePool();
    AddGroup(pool, m, "recovery-pool", 0, n);
    AddGroup(pool, m, "supervisor-pool", 0, n);
    pool.control.levels.push_back(PoolLevel{{0}, delay_primary});
    pool.control.levels.push_back(PoolLevel{{1}, delay_backup});
    AddVetoHolders(pool, n_veto);
    return pool;
}

inline QSAVEProductionProfile ProfileFor(const TestPool& pool, int optional_height = 1, int mandatory_height = 100, bool pair_carrier = false)
{
    std::string error;
    qsave_test::ProfileOptions options;
    options.control = &pool.control;
    options.pair_carrier = pair_carrier;
    std::optional<QSAVEProductionProfile> p = qsave_test::BuildRecoveryProfile(optional_height, mandatory_height, options, &error);
    if (!p.has_value()) throw std::runtime_error("test pool profile does not validate: " + error);
    return *p;
}

//! A coin held in recovery (kind RECOVERY) entered from one P2PKH source.
struct HeldCoin {
    COutPoint outpoint;
    CTxOut txout;
    uint32_t height{150};
    RecoveryScriptMetadata meta;
    CScript witness_script;
    SourceDescriptor source;
    uint256 nonce;
};

inline HeldCoin MakeHeldCoin(const QSAVEProductionProfile& profile, uint8_t salt, CAmount amount = 100000, uint32_t height = 150)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    HeldCoin coin;
    coin.outpoint = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(0x80 ^ salt)}), 0};
    coin.height = height;
    coin.nonce = uint256{salt};
    coin.source.outpoint = COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(0x40 ^ salt)}), 0};
    coin.source.amount = amount;
    const CScript spk = CScript() << OP_DUP << OP_HASH160 << Bytes(20, 0x11) << OP_EQUALVERIFY << OP_CHECKSIG;
    coin.source.script_pub_key.assign(spk.begin(), spk.end());
    coin.source.base_type = PrevoutScriptType::P2PKH;
    coin.source.executed_path_kind = ExecutedPathKind::MARKER;

    RecoveryRecord probe;
    probe.network_id = profile.network_id;
    probe.activation_id = profile.activation_id;
    probe.recovery_profile_id = rec.recovery_profile_id;
    probe.recovery_policy_id = rec.recovery_policy_id;
    probe.conditional_profile_hash = rec.conditional_profile_hash;
    probe.source_set_hash = SourceSetHash({coin.source});
    probe.source_classification_hash = SourceClassificationHash({coin.source});
    probe.recovery_nonce = coin.nonce;
    coin.meta.network_id = probe.network_id;
    coin.meta.activation_id = probe.activation_id;
    coin.meta.recovery_profile_id = probe.recovery_profile_id;
    coin.meta.recovery_policy_id = probe.recovery_policy_id;
    coin.meta.recovery_id = ComputeRecoveryId(probe);
    coin.meta.source_set_hash = probe.source_set_hash;
    coin.witness_script = BuildRecoveryWitnessScript(coin.meta, rec);
    coin.txout = CTxOut{amount, RecoveryScriptPubKey(coin.witness_script)};
    return coin;
}

//! Any template output as a spendable coin (a pending or reserve output made
//! by an earlier transaction).
struct TemplateCoin {
    COutPoint outpoint;
    CTxOut txout;
    uint32_t height{0};
    RecoveryScriptMetadata meta;
    CScript witness_script;
};

inline TemplateCoin CoinFromOutput(const QSAVEProductionProfile& profile, const CMutableTransaction& tx, uint32_t vout,
                                   const RecoveryScriptMetadata& meta, uint32_t height)
{
    TemplateCoin c;
    c.outpoint = COutPoint{tx.GetHash(), vout};
    c.txout = tx.vout[vout];
    c.height = height;
    c.meta = meta;
    c.witness_script = BuildRecoveryWitnessScript(meta, *profile.recovery);
    return c;
}

inline Bytes ScriptBytes(const CScript& s) { return Bytes(s.begin(), s.end()); }

inline Bytes ClassicalSig(const CKey& key, const CScript& witness_script, const CMutableTransaction& tx, unsigned int n_in,
                          CAmount amount, int hash_type = SIGHASH_ALL)
{
    const uint256 h = SignatureHash(witness_script, tx, n_in, hash_type, amount, SigVersion::WITNESS_V0);
    Bytes sig;
    const bool ok = key.Sign(h, sig);
    assert(ok);
    sig.push_back(static_cast<unsigned char>(hash_type));
    return sig;
}

inline PoolAuthSignature PqSign(const PoolControl& control, const Holder& who, PoolSigner seat, const uint256& message)
{
    uint256 am;
    const bool layout_ok = registered::AuthorizationMessage(control.pq_entry, message, am);
    assert(layout_ok);
    const PqKey& key = PqKeyFor(who);
    PoolAuthSignature s;
    s.signer = seat;
    s.public_key = key.pk;
    const bool ok = slhdsa::Sign(static_cast<slhdsa::ParamSet>(control.pq_entry.parameter_set), key.sk,
                                 std::span<const unsigned char>{am.begin(), 32}, control.pq_entry.context, {}, s.signature);
    assert(ok);
    return s;
}

// ---- The paired proof transaction (PROVISIONAL: the carrier is not yet fixed and may change).
// Under a profile whose carrier is the pair, the records that hold signatures
// travel as the witness of a proof transaction. The builders below collect
// them here while a transaction is built, add the reserved carrier output
// before the classical signatures are made, and file the proof transaction
// under the finished transaction's id. RunPool finds it there.
inline bool& PairBuilding() { static bool on{false}; return on; }
inline std::vector<RecoveryCarrierPayload>& WitnessBuffer() { static std::vector<RecoveryCarrierPayload> b; return b; }
inline std::map<Txid, CMutableTransaction>& PairProofs() { static std::map<Txid, CMutableTransaction> m; return m; }

inline void BeginPairBuild(const QSAVEProductionProfile& profile)
{
    PairBuilding() = profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX;
    WitnessBuffer().clear();
}
//! Before the classical signatures: the reserved carrier output, last.
inline void AddPairCarrierOutput(const QSAVEProductionProfile& profile, CMutableTransaction& tx)
{
    if (PairBuilding() && !WitnessBuffer().empty()) tx.vout.emplace_back(0, profile.pair->carrier_script);
}
//! The proof transaction for `tx` carrying `records` (ascending kind).
inline CMutableTransaction MakePairProof(const QSAVEProductionProfile& profile, const CMutableTransaction& tx, std::vector<RecoveryCarrierPayload> records)
{
    std::sort(records.begin(), records.end(), [](const auto& a, const auto& b) { return a.kind < b.kind; });
    return BuildPairProofTx(tx.GetHash(), static_cast<uint32_t>(tx.vout.size() - 1), *profile.pair,
                            BuildPairRecordWitness(profile.recovery->recovery_magic, records));
}
//! After everything: file the proof transaction under the transaction's id.
inline void RegisterPairProof(const QSAVEProductionProfile& profile, const CMutableTransaction& tx)
{
    if (PairBuilding() && !WitnessBuffer().empty()) PairProofs()[tx.GetHash()] = MakePairProof(profile, tx, WitnessBuffer());
    PairBuilding() = false;
}

inline void AppendCarriers(CMutableTransaction& tx, const QSAVERecoveryProfile& rec, RecordKind kind, const Bytes& payload,
                           size_t chunk = RECOVERY_CARRIER_CHUNK_PAYLOAD_BYTES)
{
    if (PairBuilding() && IsWitnessCarriedRecord(kind, payload.size())) {
        WitnessBuffer().push_back(RecoveryCarrierPayload{kind, payload});
        return;
    }
    for (const auto& s : BuildRecoveryCarrierScripts(rec.recovery_magic, kind, payload, chunk)) {
        tx.vout.emplace_back(0, CScript(s.begin(), s.end()));
    }
}

//! A seat: member `member` of the level's k-th group.
using Seats = std::vector<std::vector<uint8_t>>;

struct ReleaseSpec {
    uint8_t level{0};
    uint8_t evidence_class{3}; // 90% provisional, 10% reserve, 18 blocks
    CAmount claimant_amount{89000};
    CAmount destination_amount{-1}; // -1: equal to claimant_amount (no delay) or claimant_amount - 500
    CAmount reserve_amount{10000};
    CScript destination{CScript() << OP_0 << Bytes(20, 0x99)};
    Bytes disclose;
    //! Not empty: a version 4 certificate with this destination list (amount,
    //! script), in this order; `destination` and `disclose` are then unused
    //! and destination_amount defaults to the sum of the list.
    std::vector<std::pair<CAmount, CScript>> destinations;
    uint256 claim_hash{uint256{0x5c}};
    CertKind cert_kind{CertKind::CLAIM};
    Disposition disposition{Disposition::NONE};
    //! Who signs classically and who signs with Profile S, per group of the
    //! level. Empty: the first `threshold` members of each group.
    Seats classical;
    Seats pq;
    //! Sign classically with these holders in place of the seats' own (a key
    //! not in the profile), keyed by (group position in level, seat position).
    std::map<std::pair<size_t, size_t>, Holder> classical_impostor;
    //! Sign Profile S with these holders in place of the seats' own.
    std::map<std::pair<size_t, size_t>, Holder> pq_impostor;
    bool omit_auth{false};
    bool omit_cert{false};
    bool omit_reserve_output{false};
    //! What vout[0] is: default as the rules require.
    std::optional<CScript> first_output_override;
    //! Changes to the transaction after the Profile S signatures are made and
    //! before the classical ones (the classical signatures stay valid).
    std::function<void(CMutableTransaction&)> after_pq;
    //! Changes after everything.
    std::function<void(CMutableTransaction&)> after_all;
    //! Use these Profile S signatures (made for another transaction).
    std::optional<PoolAuth> reuse_auth;
    //! Captured veto: the veto holders left out of the pending output,
    //! and the removal certificates presented.
    uint16_t excluded_veto{0};
    std::vector<RemovalCertificate> removals;
    //! Inputs after the recovery input that pay only the fee
    //! (outpoint and the output it spends). Their factors are the caller's.
    std::vector<std::pair<COutPoint, CTxOut>> fee_only;
};

//! A removal certificate for veto holder `holder`, signed by the veto holders
//! `signers`. `profile_hash` defaults to the profile's own.
inline RemovalCertificate MakeRemoval(const QSAVEProductionProfile& profile, const TestPool& pool, uint8_t holder,
                                      uint32_t not_after_height, const std::vector<uint8_t>& signers,
                                      const uint256* profile_hash = nullptr)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    RemovalCertificate c;
    c.holder = holder;
    c.not_after_height = not_after_height;
    const uint256 key_hash = holder < rec.control.veto_holders.size() ? rec.control.veto_holders[holder].pq_key_hash : uint256{};
    const uint256 message = ComputeRemovalMessage(profile.network_id, profile.activation_id,
                                                  profile_hash ? *profile_hash : rec.recovery_profile_hash, holder, key_hash, not_after_height);
    for (uint8_t signer : signers) {
        c.signatures.push_back(PqSign(rec.control, pool.veto[signer], PoolSigner{POOL_ROLE_VETO, signer}, message));
    }
    return c;
}

struct BuiltRelease {
    CMutableTransaction tx;
    ClaimCertificate cert;
    PoolAuth auth;
    uint256 cert_hash;
    RecoveryScriptMetadata first_output_meta; //!< the pending output's metadata when the level has a delay
    RecoveryScriptMetadata reserve_meta;
    bool has_pending{false};
    bool has_reserve{false};
};

//! Build a release on evidence of `coin` (a held output: kind RECOVERY or RESERVE).
template <typename CoinT>
BuiltRelease BuildRelease(const QSAVEProductionProfile& profile, const TestPool& pool, const CoinT& coin,
                          const std::vector<SourceDescriptor>& sources, const uint256& nonce, ReleaseSpec spec)
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const PoolControl& control = rec.control;
    BuiltRelease out;
    const PoolLevel level = spec.level < control.levels.size() ? control.levels[spec.level] : PoolLevel{};
    const bool delayed = level.delay_blocks > 0;
    const bool list = !spec.destinations.empty();
    std::vector<CTxOut> list_outputs;
    CAmount list_sum = 0;
    for (const auto& [amount, script] : spec.destinations) {
        list_outputs.emplace_back(amount, script);
        list_sum += amount;
    }
    if (spec.destination_amount < 0) {
        spec.destination_amount = list ? list_sum : delayed ? spec.claimant_amount - 500 : spec.claimant_amount;
    }
    const bool reserve_wanted = spec.cert_kind == CertKind::CLAIM || spec.disposition == Disposition::CONTINUED_RESERVE;
    // With a delay the reserve is inside the pending output; the reserve
    // OUTPUT is made by the completing transaction.
    out.has_reserve = !spec.omit_reserve_output && reserve_wanted && !delayed;

    BeginPairBuild(profile);
    CMutableTransaction& tx = out.tx;
    tx.version = 2;
    CTxIn in;
    in.prevout = coin.outpoint;
    tx.vin.push_back(in);
    std::vector<CTxOut> spent_all{coin.txout};
    for (const auto& [outpoint, txout] : spec.fee_only) {
        CTxIn extra;
        extra.prevout = outpoint;
        tx.vin.push_back(extra);
        spent_all.push_back(txout);
    }

    uint256 dest_hash;
    CSHA256().Write(spec.destination.data(), spec.destination.size()).Finalize(dest_hash.begin());
    if (list) dest_hash = ComputeDestinationListHash(list_outputs);
    out.first_output_meta = PendingMetadata(coin.meta, spec.level, dest_hash, spec.destination_amount, spec.claim_hash, spec.excluded_veto,
                                            spec.reserve_amount, spec.evidence_class, list);
    out.has_pending = delayed;
    CScript first = delayed ? RecoveryScriptPubKey(BuildRecoveryWitnessScript(out.first_output_meta, rec)) : spec.destination;
    if (spec.first_output_override) first = *spec.first_output_override;
    if (list && !delayed) {
        // Paid at once: one output for each destination, in the list's order.
        for (const CTxOut& o : list_outputs) tx.vout.push_back(o);
        if (spec.first_output_override) tx.vout[0].scriptPubKey = first;
    } else {
        tx.vout.emplace_back(spec.claimant_amount + (delayed ? spec.reserve_amount : 0), first);
    }
    out.reserve_meta = ReserveMetadata(coin.meta, spec.evidence_class, spec.claim_hash);
    if (out.has_reserve) {
        tx.vout.emplace_back(spec.reserve_amount, RecoveryScriptPubKey(BuildRecoveryWitnessScript(out.reserve_meta, rec)));
    }
    const uint32_t n_plain = static_cast<uint32_t>(tx.vout.size());

    ClaimCertificate& cert = out.cert;
    cert.cert_kind = spec.cert_kind;
    cert.disposition = spec.disposition;
    cert.level = spec.level;
    cert.evidence_class = spec.evidence_class;
    cert.claim_hash = spec.claim_hash;
    cert.claimant_amount = spec.claimant_amount;
    cert.destination_amount = spec.destination_amount;
    cert.reserve_amount = spec.reserve_amount;
    cert.recovery_nonce = nonce;
    cert.sources = sources;
    if (list) {
        cert.certificate_version = CLAIM_CERT_VERSION_LIST;
        for (const auto& [amount, script] : spec.destinations) {
            cert.destinations.push_back(ClaimDestination{amount, ScriptBytes(script), {}});
        }
    } else {
        cert.claimant_script = ScriptBytes(spec.destination);
        cert.claimant_witness_script = spec.disclose;
    }
    cert.excluded_veto = spec.excluded_veto;
    if (!spec.omit_cert) AppendCarriers(tx, rec, RecordKind::CLAIM_CERT, EncodeClaimCertificate(cert));

    // Profile S first: over the certificate hash, which binds the transaction
    // without its signatures and without the authorization record.
    const uint256 binding = ClaimCertificateBinding(cert);
    const uint256 digest = ComputeReleaseTxDigest(CTransaction{tx}, spent_all, n_plain, binding);
    out.cert_hash = ComputeCertificateHash(
        profile.network_id, profile.activation_id, rec.recovery_profile_hash, coin.meta,
        coin.outpoint.hash.ToUint256(), coin.outpoint.n, binding, ScriptBytes(tx.vout[0].scriptPubKey), tx.vout[0].nValue,
        out.has_reserve ? ScriptBytes(tx.vout[n_plain - 1].scriptPubKey) : Bytes{}, spec.reserve_amount, digest);

    const auto default_seats = [&]() {
        Seats s;
        for (uint8_t g : level.groups) {
            std::vector<uint8_t> members;
            for (uint8_t i = 0; i < control.groups[g].threshold; ++i) members.push_back(i);
            s.push_back(members);
        }
        return s;
    };
    if (spec.classical.empty()) spec.classical = default_seats();
    if (spec.pq.empty()) spec.pq = spec.classical;

    out.auth.purpose = PoolPurpose::RELEASE;
    if (spec.reuse_auth) {
        out.auth = *spec.reuse_auth;
    } else {
        for (size_t k = 0; k < spec.pq.size() && k < level.groups.size(); ++k) {
            for (size_t i = 0; i < spec.pq[k].size(); ++i) {
                const uint8_t member = spec.pq[k][i];
                Holder who = pool.groups[level.groups[k]][member];
                const auto imp = spec.pq_impostor.find({k, i});
                if (imp != spec.pq_impostor.end()) who = imp->second;
                out.auth.signatures.push_back(PqSign(control, who, PoolSigner{level.groups[k], member}, out.cert_hash));
            }
        }
    }
    if (!spec.omit_auth) AppendCarriers(tx, rec, RecordKind::POOL_AUTH, EncodePoolAuth(out.auth));
    if (!spec.removals.empty()) AppendCarriers(tx, rec, RecordKind::REMOVAL, EncodeRemovals(spec.removals));
    AddPairCarrierOutput(profile, tx);
    if (spec.after_pq) spec.after_pq(tx);

    // Classical signatures last, over the finished transaction.
    std::vector<std::vector<Bytes>> sigs(spec.classical.size());
    for (size_t k = 0; k < spec.classical.size() && k < level.groups.size(); ++k) {
        for (size_t i = 0; i < spec.classical[k].size(); ++i) {
            Holder who = pool.groups[level.groups[k]][spec.classical[k][i]];
            const auto imp = spec.classical_impostor.find({k, i});
            if (imp != spec.classical_impostor.end()) who = imp->second;
            sigs[k].push_back(ClassicalSig(ClassicalKey(who), coin.witness_script, tx, 0, coin.txout.nValue));
        }
    }
    std::vector<Bytes> stack = BuildGovernanceWitnessPrefix(control, spec.level, sigs);
    stack.emplace_back();                               // the governance selector
    stack.push_back(ScriptBytes(coin.witness_script));
    tx.vin[0].scriptWitness.stack = stack;
    if (spec.after_all) spec.after_all(tx);
    RegisterPairProof(profile, tx);
    return out;
}

inline BuiltRelease BuildRelease(const QSAVEProductionProfile& profile, const TestPool& pool, const HeldCoin& coin, ReleaseSpec spec = {})
{
    return BuildRelease(profile, pool, coin, {coin.source}, coin.nonce, std::move(spec));
}

struct VetoSpec {
    uint8_t holder{0};
    //! Option B: the second holder (above the first). Its classical signature
    //! follows the first's in the witness and its Profile S signature in the
    //! authorization.
    std::optional<uint8_t> holder2;
    std::optional<Holder> classical_signer2; // default: the second holder's own key
    std::optional<Holder> pq_signer2;        // default: the second holder's own key
    bool omit_second_classical{false};
    bool omit_second_pq{false};
    uint8_t action{1};            // 1 veto, 2 confirmation
    CAmount fee_per_input{300};
    std::optional<Holder> classical_signer; // default: the holder's own key
    std::optional<Holder> pq_signer;        // default: the holder's own key
    std::optional<uint8_t> pq_seat;         // default: the holder
    bool omit_auth{false};
    bool omit_record{false};
    //! Output script for input i; default: where the rules say it must go.
    std::function<std::optional<CScript>(size_t)> output_override;
    std::function<void(CMutableTransaction&)> after_pq;
    std::function<void(CMutableTransaction&)> after_all;
};

struct BuiltVeto {
    CMutableTransaction tx;
    std::vector<RecoveryScriptMetadata> output_meta;
};

inline BuiltVeto BuildVeto(const QSAVEProductionProfile& profile, const TestPool& pool, const std::vector<TemplateCoin>& coins, VetoSpec spec = {})
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    const PoolControl& control = rec.control;
    BuiltVeto out;
    BeginPairBuild(profile);
    CMutableTransaction& tx = out.tx;
    tx.version = 2;
    std::vector<CTxOut> spent;
    for (size_t i = 0; i < coins.size(); ++i) {
        CTxIn in;
        in.prevout = coins[i].outpoint;
        tx.vin.push_back(in);
        spent.push_back(coins[i].txout);
        RecoveryScriptMetadata target;
        if (spec.action == 1 && control.LapseUnlessConfirmed()) {
            target = coins[i].meta;
            target.kind = TemplateKind::VETOED;
            target.state.pending_height = coins[i].height;
            target.state.veto_holder = spec.holder;
            target.state.destination_amount -= spec.fee_per_input; // the veto's fee comes out of the destination's amount
        } else {
            target = OriginMetadata(coins[i].meta);
        }
        out.output_meta.push_back(target);
        CScript spk = RecoveryScriptPubKey(BuildRecoveryWitnessScript(target, rec));
        if (spec.output_override) {
            if (const auto o = spec.output_override(i)) spk = *o;
        }
        tx.vout.emplace_back(coins[i].txout.nValue - spec.fee_per_input, spk);
    }
    const uint32_t n = static_cast<uint32_t>(coins.size());
    VetoRecord record;
    record.action = spec.action;
    record.holder = spec.holder;
    if (spec.holder2) record.holder2 = *spec.holder2;
    if (!spec.omit_record) AppendCarriers(tx, rec, RecordKind::VETO, EncodeVetoRecord(record));
    const PoolPurpose purpose = spec.action == 2 ? PoolPurpose::VETO_CONFIRM : PoolPurpose::VETO;
    const uint256 digest = ComputeReleaseTxDigest(CTransaction{tx}, spent, n, VetoRecordBinding(record));
    const uint256 message = ComputeVetoMessage(profile.network_id, profile.activation_id, rec.recovery_profile_hash, purpose, spec.holder, digest);
    const Holder own = spec.holder < pool.veto.size() ? pool.veto[spec.holder] : Holder{"nobody", spec.holder};
    PoolAuth auth;
    auth.purpose = purpose;
    auth.signatures.push_back(PqSign(control, spec.pq_signer.value_or(own),
                                     PoolSigner{POOL_ROLE_VETO, spec.pq_seat.value_or(spec.holder)}, message));
    const Holder own2 = spec.holder2 && *spec.holder2 < pool.veto.size() ? pool.veto[*spec.holder2] : Holder{"nobody", 0};
    if (spec.holder2 && !spec.omit_second_pq) {
        auth.signatures.push_back(PqSign(control, spec.pq_signer2.value_or(own2), PoolSigner{POOL_ROLE_VETO, *spec.holder2}, message));
    }
    if (!spec.omit_auth) AppendCarriers(tx, rec, RecordKind::POOL_AUTH, EncodePoolAuth(auth));
    AddPairCarrierOutput(profile, tx);
    if (spec.after_pq) spec.after_pq(tx);
    const CKey key = ClassicalKey(spec.classical_signer.value_or(own));
    for (size_t i = 0; i < coins.size(); ++i) {
        std::vector<Bytes> stack{Bytes{}, ClassicalSig(key, coins[i].witness_script, tx, i, coins[i].txout.nValue)};
        if (spec.holder2 && !spec.omit_second_classical) {
            stack.push_back(ClassicalSig(ClassicalKey(spec.classical_signer2.value_or(own2)), coins[i].witness_script, tx, i, coins[i].txout.nValue));
        }
        stack.push_back(Bytes{});
        stack.push_back(ScriptBytes(coins[i].witness_script));
        tx.vin[i].scriptWitness.stack = std::move(stack);
    }
    if (spec.after_all) spec.after_all(tx);
    RegisterPairProof(profile, tx);
    return out;
}

//! The completion of pending outputs: anyone can build it.
inline CMutableTransaction BuildCompletion(const std::vector<TemplateCoin>& coins, const std::vector<CScript>& destinations)
{
    CMutableTransaction tx;
    tx.version = 2;
    for (size_t i = 0; i < coins.size(); ++i) {
        CTxIn in;
        in.prevout = coins[i].outpoint;
        in.scriptWitness.stack = {Bytes{0x01}, ScriptBytes(coins[i].witness_script)};
        tx.vin.push_back(in);
        tx.vout.emplace_back(coins[i].meta.state.destination_amount, destinations[i]);
    }
    return tx;
}

//! The completion as the rules require it when the pending outputs hold a
//! reserve: after each destination output, the RESERVE output of its instance.
inline CMutableTransaction BuildCompletion(const QSAVEProductionProfile& profile, const std::vector<TemplateCoin>& coins,
                                           const std::vector<CScript>& destinations)
{
    CMutableTransaction tx;
    tx.version = 2;
    for (size_t i = 0; i < coins.size(); ++i) {
        CTxIn in;
        in.prevout = coins[i].outpoint;
        in.scriptWitness.stack = {Bytes{0x01}, ScriptBytes(coins[i].witness_script)};
        tx.vin.push_back(in);
        const TemplateState& st = coins[i].meta.state;
        tx.vout.emplace_back(st.destination_amount, destinations[i]);
        if (st.reserve_amount != 0) {
            tx.vout.emplace_back(st.reserve_amount, RecoveryScriptPubKey(BuildRecoveryWitnessScript(
                                                        ReserveMetadata(coins[i].meta, st.reserve_class, st.claim_hash), *profile.recovery)));
        }
    }
    return tx;
}

//! The completion of ONE pending or vetoed output whose release pays a
//! destination list: the destinations in the list's order (`amounts` are what
//! each receives; after a veto that lapsed the last is less that veto's fee),
//! then the RESERVE output of the instance.
inline CMutableTransaction BuildListCompletion(const QSAVEProductionProfile& profile, const TemplateCoin& coin,
                                               const std::vector<std::pair<CAmount, CScript>>& destinations)
{
    CMutableTransaction tx;
    tx.version = 2;
    CTxIn in;
    in.prevout = coin.outpoint;
    in.scriptWitness.stack = {Bytes{0x01}, ScriptBytes(coin.witness_script)};
    tx.vin.push_back(in);
    for (const auto& [amount, script] : destinations) tx.vout.emplace_back(amount, script);
    const TemplateState& st = coin.meta.state;
    if (st.reserve_amount != 0) {
        tx.vout.emplace_back(st.reserve_amount, RecoveryScriptPubKey(BuildRecoveryWitnessScript(
                                                    ReserveMetadata(coin.meta, st.reserve_class, st.claim_hash), *profile.recovery)));
    }
    return tx;
}

//! The owner's own release of a template output (route 2, the unit-test route
//! double of test/util/qsave_recovery_doubles.h in place of the owner's
//! factor). Used here only to show which outputs the owner's path can and
//! cannot take.
template <typename CoinT>
CMutableTransaction BuildOwnerRelease(const QSAVEProductionProfile& profile, const CoinT& coin,
                                      const std::vector<SourceDescriptor>& sources, const uint256& nonce,
                                      const CScript& destination, CAmount fee = 500, bool bad_artifact = false,
                                      const std::vector<std::pair<COutPoint, CTxOut>>& fee_only = {})
{
    const QSAVERecoveryProfile& rec = *profile.recovery;
    CMutableTransaction tx;
    tx.version = 2;
    CTxIn in;
    in.prevout = coin.outpoint;
    in.scriptWitness.stack = {Bytes{0x01}, ScriptBytes(coin.witness_script)};
    tx.vin.push_back(in);
    // Inputs after the recovery input that pay only the fee.
    std::vector<CTxOut> spent_all{coin.txout};
    for (const auto& [outpoint, txout] : fee_only) {
        CTxIn extra;
        extra.prevout = outpoint;
        tx.vin.push_back(extra);
        spent_all.push_back(txout);
    }
    const CAmount value = coin.txout.nValue - fee;
    tx.vout.emplace_back(value, destination);
    ReleaseRecord release;
    release.route_number = 2;
    ReleaseItem item;
    item.recovery_nonce = nonce;
    item.sources = sources;
    release.items.push_back(item);
    const uint256 digest = ComputeReleaseTxDigest(CTransaction{tx}, spent_all, 1, ReleaseRecordBinding(release));
    const uint256 msg = ComputeReleaseMessage(profile.network_id, profile.activation_id, coin.meta,
                                              coin.outpoint.hash.ToUint256(), coin.outpoint.n, ScriptBytes(destination), value, digest);
    release.route_artifact = qsave_test::BuildRoute2DoubleArtifact(uint256{0xC0}, msg);
    if (bad_artifact) release.route_artifact[63] ^= 0x01;
    BeginPairBuild(profile);
    if (PairBuilding()) {
        // The factor as witness data; the record in the outputs has none.
        AppendCarriers(tx, rec, RecordKind::RELEASE_ARTIFACT, release.route_artifact);
        release.route_artifact.clear();
    }
    AppendCarriers(tx, rec, RecordKind::RELEASE, EncodeReleaseRecord(release));
    AddPairCarrierOutput(profile, tx);
    RegisterPairProof(profile, tx);
    return tx;
}

struct SpentCoin {
    COutPoint outpoint;
    CTxOut txout;
    uint32_t height;
};
template <typename C>
SpentCoin Spent(const C& c) { return SpentCoin{c.outpoint, c.txout, c.height}; }

//! Whether every input's script is satisfied by the old rules alone (the
//! classical lock). Run with the flags a block is checked under.
inline bool ScriptsAccept(const CMutableTransaction& mtx, const std::vector<SpentCoin>& coins)
{
    const CTransaction tx{mtx};
    std::vector<CTxOut> spent;
    for (const SpentCoin& c : coins) spent.push_back(c.txout);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, true);
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        ScriptError err;
        if (!VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, &tx.vin[i].scriptWitness,
                          SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_NULLDUMMY |
                              SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_TAPROOT,
                          GenericTransactionSignatureChecker<CTransaction>(&tx, i, spent[i].nValue, txdata, MissingDataBehavior::FAIL), &err)) {
            return false;
        }
    }
    return true;
}

//! The pool state the test "chain" has (pool_state.h), over an empty store.
//! RunPool reads it; ConnectPool applies a valid transaction's effects at a
//! height, as ConnectTip does for a block; DisconnectPoolHeight undoes one.
inline PoolState& TestPoolState()
{
    static EmptyPoolStateStore store;
    static PoolState state{store};
    return state;
}
inline void ResetPoolState()
{
    // The store holds nothing, so the pending changes are the whole state.
    TestPoolState().ClearPending();
}
inline void DisconnectPoolHeight(int height) { TestPoolState().DisconnectBlock(height); }
inline bool& NoPoolState()
{
    static bool none{false}; // set to run Phase A as a caller with no chain state
    return none;
}
inline PoolBlockEffects& LastEffects()
{
    static PoolBlockEffects fx;
    return fx;
}

//! Phase A then Phase B, in the mandatory window. Returns the reject reason,
//! or "" when the transaction is valid under the QSAVE rules.
inline std::string RunPool(const QSAVEProductionProfile& profile, const CMutableTransaction& mtx,
                           const std::vector<SpentCoin>& coins, int height, std::string* debug = nullptr)
{
    LastEffects() = {};
    CCoinsViewCache view{&CoinsViewEmpty::Get()};
    for (const SpentCoin& c : coins) view.AddCoin(c.outpoint, Coin{c.txout, static_cast<int>(c.height), false}, false);
    const CTransaction tx{mtx};
    DeploymentState dep;
    dep.optional_active = true;
    dep.mandatory_active = true;
    TxValidationState state;
    std::optional<PendingVerify> job;
    int64_t cost = 0;
    // Under the paired carrier: the proof transaction filed for this transaction, if any.
    std::optional<CTransaction> proof;
    if (profile.carrier_kind == CarrierKind::PAIRED_PROOF_TX) {
        const auto it = PairProofs().find(tx.GetHash());
        if (it != PairProofs().end()) proof.emplace(it->second);
    }
    ChainContext chain;
    chain.pool_state = &TestPoolState();
    if (!CheckQSAVEStructureAndCost(tx, view, height, dep, profile, state, job, cost, proof ? &*proof : nullptr, NoPoolState() ? nullptr : &chain)) {
        if (debug) *debug = state.GetDebugMessage();
        return state.GetRejectReason();
    }
    if (job.has_value()) {
        TxValidationState b_state;
        if (!VerifyQSAVEProofs(*job, tx, profile, GetGlobalQSAVEVerifierRegistry(), b_state)) {
            if (debug) *debug = b_state.GetDebugMessage();
            return b_state.GetRejectReason();
        }
        if (job->recovery_items) LastEffects() = job->recovery_items->effects;
    }
    return "";
}

//! RunPool, and if the transaction is valid, its effects on the pool state
//! applied at `height` (a block holding just this transaction connects).
inline std::string ConnectPool(const QSAVEProductionProfile& profile, const CMutableTransaction& mtx,
                               const std::vector<SpentCoin>& coins, int height, std::string* debug = nullptr)
{
    const std::string reason = RunPool(profile, mtx, coins, height, debug);
    if (reason.empty()) TestPoolState().ConnectBlock(LastEffects(), height);
    return reason;
}

} // namespace qsave_pool_test

#endif // BITCOIN_TEST_UTIL_QSAVE_POOL_H
