# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

add_library(test_util STATIC EXCLUDE_FROM_ALL
  blockfilter.cpp
  coins.cpp
  coverage.cpp
  json.cpp
  logging.cpp
  mining.cpp
  net.cpp
  qsave_recovery_doubles.cpp
  qsave_route1_double.cpp
  # QSAVE: the staged-proof segment files. The
  # unified verifier does not use them; they are compiled here, for their own
  # unit suites, and into no library of the node.
  qsave_a4c2_verifier.cpp
  qsave_a4d_chain_verifier.cpp
  qsave_ckd_air.cpp
  qsave_commit_air.cpp
  qsave_cseed.cpp
  qsave_cseed_air.cpp
  qsave_hkdf_air.cpp
  qsave_leaf_binding.cpp
  qsave_qd4_verifier.cpp
  qsave_seed_stark.cpp
  qsave_seedproof_scaffold.cpp
  random.cpp
  script.cpp
  setup_common.cpp
  time.cpp
  transaction_utils.cpp
  txmempool.cpp
  validation.cpp
  $<$<BOOL:${ENABLE_WALLET}>:${PROJECT_SOURCE_DIR}/src/wallet/test/util.cpp>
)

target_link_libraries(test_util
  PRIVATE
    core_interface
    Boost::headers
    $<$<BOOL:${ENABLE_WALLET}>:SQLite3::SQLite3>
  PUBLIC
    univalue
)
