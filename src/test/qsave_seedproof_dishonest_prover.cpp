// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// TEST-ONLY. Re-compiles the unified seed proof engine and statement with
// QSAVE_SEEDPROOF_DISHONEST_PROVER set. Under that macro the two sources emit
// ONLY the dishonest-prover entry points declared in
// qsave_seedproof_dishonest_prover.h; their public functions are left out, so
// the production prover and verifier still come from the node library and
// there are no duplicate symbols. This file is the only place the macro is
// defined, and it is part of test_bitcoin alone.

#define QSAVE_SEEDPROOF_DISHONEST_PROVER 1

#include <test/qsave_seedproof_dishonest_prover.h>

#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

// NOLINTBEGIN(bugprone-suspicious-include)
#include <consensus/qsave/seedproof/unified_stark_engine.cpp>
#include <consensus/qsave/seedproof/unified_seed_stark.cpp>
// NOLINTEND(bugprone-suspicious-include)
