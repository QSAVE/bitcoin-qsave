// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE protective recovery: template recognition totality.
// Recognition runs
// on attacker-revealed witness scripts: it must never crash, and anything it
// accepts must rebuild byte-identically (parse => canonical instance).

#include <consensus/qsave/profile.h>
#include <consensus/qsave/recovery/profile.h>
#include <consensus/qsave/recovery/template.h>
#include <test/fuzz/fuzz.h>
#include <test/util/qsave_recovery_doubles.h>

#include <cassert>
#include <limits>
#include <vector>

FUZZ_TARGET(qsave_recovery_template)
{
    // The test registry in force for the life of the process: the profile's
    // proof system is the registered lane.
    static const qsave_test::RecoveryDoublesScope doubles;
    static const std::optional<QSAVE::QSAVEProductionProfile> profile =
        qsave_test::BuildRecoveryProfile(1, std::numeric_limits<int>::max());
    assert(profile.has_value() && profile->recovery.has_value());

    const std::vector<unsigned char> script(buffer.begin(), buffer.end());
    const auto parsed = QSAVE::recovery::ParseRecoveryWitnessScript(script, *profile->recovery);
    if (parsed.has_value()) {
        const CScript rebuilt =
            QSAVE::recovery::BuildRecoveryWitnessScript(*parsed, *profile->recovery);
        assert(std::vector<unsigned char>(rebuilt.begin(), rebuilt.end()) == script);
    }
}
