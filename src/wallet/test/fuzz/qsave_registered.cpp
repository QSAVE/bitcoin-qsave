// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: fuzz targets for the registered route: the record parser and anchor
// index, the registry loader, and the factor decoder with the whole spend
// verifier. The bodies and their invariants are in qsave_registered_harness.h.

#include <test/fuzz/fuzz.h>
#include <wallet/test/fuzz/qsave_registered_harness.h>

namespace {
void InitWorld() { (void)qsave_registered_fuzz::GetWorld(); }
} // namespace

FUZZ_TARGET(qsave_registered_record, .init = InitWorld) { qsave_registered_fuzz::Record(buffer); }
FUZZ_TARGET(qsave_registered_registry, .init = InitWorld) { qsave_registered_fuzz::RegistryLoader(buffer); }
FUZZ_TARGET(qsave_registered_factor, .init = InitWorld) { qsave_registered_fuzz::Factor(buffer); }
