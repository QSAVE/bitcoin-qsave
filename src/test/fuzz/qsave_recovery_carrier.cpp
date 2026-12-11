// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: carrier extraction totality + chunk round-trip.
// Arbitrary OP_RETURN shapes never
// crash the extractor, and every payload the builder chunks reassembles to
// the identical bytes.

#include <consensus/qsave/recovery/record.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>

#include <cassert>
#include <vector>

FUZZ_TARGET(qsave_recovery_carrier)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());
    const std::vector<unsigned char> magic(16, 0xAB);

    // Half the corpus exercises extraction over arbitrary OP_RETURN pushes;
    // the other half exercises the builder->extractor round-trip.
    if (provider.ConsumeBool()) {
        CMutableTransaction mtx;
        mtx.vin.emplace_back();
        const int n_outputs = provider.ConsumeIntegralInRange<int>(0, 12);
        for (int i = 0; i < n_outputs; ++i) {
            const std::vector<uint8_t> raw = provider.ConsumeBytes<uint8_t>(
                provider.ConsumeIntegralInRange<size_t>(0, 400));
            CScript spk;
            if (provider.ConsumeBool()) {
                spk << OP_RETURN << std::vector<unsigned char>(raw.begin(), raw.end());
            } else {
                spk = CScript(raw.begin(), raw.end());
            }
            mtx.vout.emplace_back(0, spk);
        }
        const CTransaction tx{mtx};
        std::vector<QSAVE::recovery::RecoveryCarrierPayload> found;
        std::vector<uint32_t> vouts;
        const char* reason = nullptr;
        (void)QSAVE::recovery::ExtractRecoveryCarriers(tx, magic, found, vouts, reason);
    } else {
        const std::vector<uint8_t> raw = provider.ConsumeBytes<uint8_t>(
            provider.ConsumeIntegralInRange<size_t>(1, 700));
        if (raw.empty()) return;
        const std::vector<unsigned char> payload(raw.begin(), raw.end());
        const size_t chunk = provider.ConsumeIntegralInRange<size_t>(1, 800);
        const auto scripts = QSAVE::recovery::BuildRecoveryCarrierScripts(
            magic, QSAVE::recovery::RecordKind::ENTRY, payload, chunk);
        if (scripts.empty()) return; // needs > 8 chunks: builder refuses
        CMutableTransaction mtx;
        mtx.vin.emplace_back();
        for (const auto& s : scripts) mtx.vout.emplace_back(0, CScript(s.begin(), s.end()));
        const CTransaction tx{mtx};
        std::vector<QSAVE::recovery::RecoveryCarrierPayload> found;
        std::vector<uint32_t> vouts;
        const char* reason = nullptr;
        const bool ok = QSAVE::recovery::ExtractRecoveryCarriers(tx, magic, found, vouts, reason);
        assert(ok);
        assert(found.size() == 1);
        assert(found[0].payload == payload);
    }
}
