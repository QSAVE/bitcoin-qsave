// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: ENTRY-record decoder totality + fixpoint.
// The decoder runs
// on attacker-supplied carrier payloads in the consensus path: it must never
// crash or out-of-bounds read, and decode∘encode must be the identity on
// every accepted input.

#include <consensus/qsave/recovery/record.h>
#include <test/fuzz/fuzz.h>

#include <cassert>
#include <vector>

FUZZ_TARGET(qsave_recovery_record)
{
    const std::vector<unsigned char> payload(buffer.begin(), buffer.end());
    const auto decoded = QSAVE::recovery::DecodeEntryRecord(payload);
    if (decoded.has_value()) {
        // Fixpoint: re-encoding an accepted record reproduces the input
        // byte-for-byte (record_hash is recomputed, so acceptance already
        // proved the trailing hash matched).
        assert(QSAVE::recovery::EncodeEntryRecord(*decoded) == payload);
        // The recovery identifier recomputes deterministically.
        (void)QSAVE::recovery::ComputeRecoveryId(*decoded);
    }
}
