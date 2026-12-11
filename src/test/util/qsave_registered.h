// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
// TEST CODE: linked into test binaries only, and into no node library.

// QSAVE: test helpers for the registered route. Test values only.

#ifndef BITCOIN_TEST_UTIL_QSAVE_REGISTERED_H
#define BITCOIN_TEST_UTIL_QSAVE_REGISTERED_H

#include <consensus/qsave/registered/registry.h>
#include <consensus/qsave/seedproof/qd4_reconstruct.h>
#include <crypto/slhdsa.h>
#include <script/script.h>

#include <string_view>
#include <vector>

namespace qsave_registered_test {

//! A Profile S entry for a parameter set, with the suggested
//! profile byte 0x03 unless another is given.
inline QSAVE::registered::RegistryEntry MakeEntry(slhdsa::ParamSet ps, uint8_t authority_profile = 0x03,
                                                  uint8_t record_formats = QSAVE::registered::FORMAT_BIT_SINGLE | QSAVE::registered::FORMAT_BIT_CHECKABLE)
{
    using namespace QSAVE::registered;
    const slhdsa::Params& p = *slhdsa::GetParams(ps);
    RegistryEntry e;
    e.entry_version = ENTRY_VERSION;
    e.authority_profile = authority_profile;
    e.kind = FactorKind::SIGNATURE_AUTHORITY;
    e.parameter_set = static_cast<uint8_t>(ps);
    e.verifier = VerifierId::SLH_DSA_PURE;
    e.message_layout = MessageLayout::QD4_AUTHORIZATION;
    e.status = EntryStatus::OPTIONAL;
    e.record_formats = record_formats;
    e.source_profiles = {0x01};
    constexpr std::string_view id{"QD4-SIG-SLHDSA-v1"};
    e.factor_id.assign(id.begin(), id.end());
    e.factor_version = 1;
    e.public_key_bytes = static_cast<uint16_t>(p.pk_bytes);
    e.signature_bytes = static_cast<uint32_t>(p.sig_bytes);
    e.verify_cost = WorstCaseVerifyCompressions(e.parameter_set, 32, 0);
    return e;
}

//! A regtest registry with one entry.
inline QSAVE::registered::Registry MakeRegistry(slhdsa::ParamSet ps, int cutoff_height,
                                                QSAVE::registered::CutoffRule rule = QSAVE::registered::CutoffRule::INCLUSIVE,
                                                uint8_t record_formats = QSAVE::registered::FORMAT_BIT_SINGLE | QSAVE::registered::FORMAT_BIT_CHECKABLE)
{
    using namespace QSAVE::registered;
    Registry r;
    r.version = REGISTRY_VERSION;
    r.network_id = 3;
    r.watermark_cutoff_height = cutoff_height;
    r.cutoff_rule = rule;
    r.successor_rule = SuccessorRule::NONE;
    r.duplicate_rule = DuplicateRule::EACH_ACCEPTED;
    r.release_rule = ReleaseRule::SINGLE_SOURCE;
    r.min_cutoff_to_enforcement_gap = 6;
    r.entries.push_back(MakeEntry(ps, 0x03, record_formats));
    r.hash = RegistryHash(EncodeRegistry(r));
    return r;
}

//! A structurally valid QD4 record with arbitrary contents (the commitment
//! root, scan tag and address tag are filler derived from `salt`). It opens to
//! nothing; it is for tests of the index, which checks structure only.
inline std::vector<unsigned char> MakeFillerRecord(uint8_t format_id, uint8_t salt, uint8_t network_id = 3,
                                                   uint8_t authority_profile = 0x03, uint8_t source_profile = 0x01)
{
    std::vector<unsigned char> r{'Q', 'D', '4', 0x01, format_id, network_id, authority_profile, source_profile,
                                 0x02, 0, 0, 0, 0, 0, salt, 0}; // locator: P2WPKH, index = salt, revision 0
    for (int i = 0; i < 32; ++i) r.push_back(static_cast<unsigned char>(salt ^ (i * 7 + 1)));
    for (int i = 0; i < 16; ++i) r.push_back(static_cast<unsigned char>(salt + i));
    const auto c = QSAVE::seedproof::qd4recon::TaggedHash("QD4/v1/checksum", r);
    r.insert(r.end(), c.begin(), c.begin() + 4);
    if (format_id == 0x43) {
        for (int i = 0; i < 12; ++i) r.push_back(static_cast<unsigned char>(0xc0 + (salt % 4))); // few distinct tags on purpose
    }
    return r;
}

//! The output script that carries a record: OP_RETURN and one minimal push.
inline CScript RecordScript(const std::vector<unsigned char>& record)
{
    return CScript() << OP_RETURN << record;
}

} // namespace qsave_registered_test

#endif // BITCOIN_TEST_UTIL_QSAVE_REGISTERED_H
