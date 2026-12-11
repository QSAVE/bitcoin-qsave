# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

# Do not use generator expressions in test sources because the
# SOURCES property is processed to gather test suite macros.
add_executable(test_bitcoin
  main.cpp
  addrman_tests.cpp
  allocator_tests.cpp
  amount_tests.cpp
  argsman_tests.cpp
  arith_uint256_tests.cpp
  banman_tests.cpp
  base32_tests.cpp
  base58_tests.cpp
  base64_tests.cpp
  bech32_tests.cpp
  bip32_tests.cpp
  bip324_tests.cpp
  blockchain_tests.cpp
  blockencodings_tests.cpp
  blockfilter_index_tests.cpp
  blockfilter_tests.cpp
  blockmanager_tests.cpp
  bloom_tests.cpp
  bswap_tests.cpp
  btcsignals_tests.cpp
  caches_tests.cpp
  chain_tests.cpp
  chainstate_write_tests.cpp
  checkqueue_tests.cpp
  cluster_linearize_tests.cpp
  coins_tests.cpp
  coinscachepair_tests.cpp
  coinstatsindex_tests.cpp
  coinsviewoverlay_tests.cpp
  common_url_tests.cpp
  compress_tests.cpp
  crypto_tests.cpp
  cuckoocache_tests.cpp
  dbwrapper_tests.cpp
  denialofservice_tests.cpp
  descriptor_tests.cpp
  disconnected_transactions.cpp
  feefrac_tests.cpp
  feerounder_tests.cpp
  flatfile_tests.cpp
  fs_tests.cpp
  getarg_tests.cpp
  hash_tests.cpp
  headers_sync_chainwork_tests.cpp
  httpserver_tests.cpp
  i2p_tests.cpp
  interfaces_tests.cpp
  key_io_tests.cpp
  key_tests.cpp
  logging_tests.cpp
  mempool_tests.cpp
  merkle_tests.cpp
  merkleblock_tests.cpp
  miner_tests.cpp
  miniminer_tests.cpp
  miniscript_tests.cpp
  minisketch_tests.cpp
  mock_process.cpp
  multisig_tests.cpp
  bip328_tests.cpp
  net_peer_connection_tests.cpp
  net_peer_eviction_tests.cpp
  net_tests.cpp
  netbase_tests.cpp
  node_init_tests.cpp
  node_warnings_tests.cpp
  orphanage_tests.cpp
  pcp_tests.cpp
  peerman_tests.cpp
  pmt_tests.cpp
  policyestimator_tests.cpp
  pool_tests.cpp
  pow_tests.cpp
  prevector_tests.cpp
  private_broadcast_tests.cpp
  psbt_tests.cpp
  raii_event_tests.cpp
  random_tests.cpp
  rbf_tests.cpp
  rest_tests.cpp
  result_tests.cpp
  reverselock_tests.cpp
  rpc_tests.cpp
  sanity_tests.cpp
  scheduler_tests.cpp
  script_assets_tests.cpp
  script_p2sh_tests.cpp
  script_parse_tests.cpp
  script_segwit_tests.cpp
  script_standard_tests.cpp
  script_tests.cpp
  scriptnum_tests.cpp
  serfloat_tests.cpp
  serialize_tests.cpp
  settings_tests.cpp
  sighash_tests.cpp
  sigopcount_tests.cpp
  skiplist_tests.cpp
  sock_tests.cpp
  span_tests.cpp
  streams_tests.cpp
  sync_tests.cpp
  system_ram_tests.cpp
  system_tests.cpp
  testnet4_miner_tests.cpp
  threadpool_tests.cpp
  timeoffsets_tests.cpp
  torcontrol_tests.cpp
  transaction_tests.cpp
  translation_tests.cpp
  txdownload_tests.cpp
  txgraph_tests.cpp
  txindex_tests.cpp
  txospenderindex_tests.cpp
  txpackage_tests.cpp
  txreconciliation_tests.cpp
  txrequest_tests.cpp
  txvalidation_tests.cpp
  txvalidationcache_tests.cpp
  uint256_tests.cpp
  util_check_tests.cpp
  util_expected_tests.cpp
  util_string_tests.cpp
  util_tests.cpp
  util_threadnames_tests.cpp
  util_trace_tests.cpp
  validation_block_tests.cpp
  validation_chainstate_tests.cpp
  validation_chainstatemanager_tests.cpp
  validation_flush_tests.cpp
  validation_tests.cpp
  validationinterface_tests.cpp
  versionbits_tests.cpp
  # QSAVE: unit tests for the consensus QSAVE module
  qsave_activation_tests.cpp
  qsave_bundle_tests.cpp
  qsave_carrier_tests.cpp
  qsave_consensus_tests.cpp
  qsave_cost_tests.cpp
  qsave_crosscheck_tests.cpp
  qsave_universal_classifier_tests.cpp
  qsave_deployment_profile_tests.cpp
  qsave_message_tests.cpp
  qsave_p2p_service_tests.cpp
  qsave_policy_relay_tests.cpp
  qsave_poseidon_tests.cpp
  qsave_profile_tests.cpp
  qsave_scripttype_tests.cpp
  qsave_commit_air_tests.cpp
  qsave_hkdf_air_tests.cpp
  qsave_ckd_air_tests.cpp
  qsave_secp_air_tests.cpp
  qsave_ec_complete_air_tests.cpp
  qsave_a4c2_verifier_tests.cpp
  qsave_a4d_chain_verifier_tests.cpp
  qsave_ripemd160_air_tests.cpp
  qsave_leaf_binding_tests.cpp
  qsave_unified_seed_stark_tests.cpp
  qsave_fp3_tests.cpp
  qsave_seedproof_dishonest_prover.cpp
  qsave_seedproof_dishonest_tests.cpp
  qsave_qd4_verifier_tests.cpp
  qsave_qd4_reconstruct_tests.cpp
  qsave_cseed_tests.cpp
  qsave_sha_air_tests.cpp
  qsave_seedproof_stark_tests.cpp
  qsave_seedproof_statement_tests.cpp
  qsave_stark_tests.cpp
  # QSAVE protective recovery
  qsave_recovery_record_tests.cpp
  qsave_recovery_source_tests.cpp
  qsave_recovery_template_tests.cpp
  qsave_pair_carrier_tests.cpp
  qsave_recovery_redirect_tests.cpp
  qsave_fee_only_recovery_tests.cpp
  qsave_recovery_release_tests.cpp
  qsave_recovery_routes_tests.cpp
  qsave_recovery_governance_tests.cpp
  qsave_pool_control_tests.cpp
  qsave_pool_switch_tests.cpp
  qsave_pool_split_tests.cpp
  qsave_pair_message_vector_tests.cpp
  qsave_witness_record_tests.cpp
  qsave_release_fee_only_tests.cpp
  qsave_pool_pair_tests.cpp
  qsave_pool_state_tests.cpp
  qsave_recovery_profile_cost_tests.cpp
  # QSAVE registered route (QD5 Profile S): SLH-DSA (FIPS 205)
  qsave_integration_lane_tests.cpp
  qsave_integration_seed_release_tests.cpp
  qsave_registered_anchor_tests.cpp
  qsave_registered_anchor_measure.cpp
  qsave_registered_bip322_tests.cpp
  qsave_registered_registry_tests.cpp
  qsave_registered_startup_tests.cpp
  slhdsa_tests.cpp
)

include(TargetDataSources)
target_json_data_sources(test_bitcoin
  data/base58_encode_decode.json
  data/bip341_wallet_vectors.json
  data/blockfilters.json
  data/key_io_invalid.json
  data/key_io_valid.json
  data/qsave_pair_message_vectors.json
  data/script_tests.json
  data/sighash.json
  data/tx_invalid.json
  data/tx_valid.json
)
set(qsave_p2wpkh_hd_root_json_h ${CMAKE_CURRENT_BINARY_DIR}/data/qsave/p2wpkh_hd_root.json.h)
add_custom_command(
  OUTPUT ${qsave_p2wpkh_hd_root_json_h}
  COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${PROJECT_SOURCE_DIR}/test/data/qsave/p2wpkh_hd_root.json -DHEADER_PATH=${qsave_p2wpkh_hd_root_json_h} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  DEPENDS ${PROJECT_SOURCE_DIR}/test/data/qsave/p2wpkh_hd_root.json ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  VERBATIM
)
target_sources(test_bitcoin PRIVATE ${qsave_p2wpkh_hd_root_json_h})
set(qsave_seedproof_vectors_json_h ${CMAKE_CURRENT_BINARY_DIR}/data/qsave/seedproof_vectors_v1.json.h)
add_custom_command(
  OUTPUT ${qsave_seedproof_vectors_json_h}
  COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${PROJECT_SOURCE_DIR}/test/data/qsave/seedproof_vectors_v1.json -DHEADER_PATH=${qsave_seedproof_vectors_json_h} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  DEPENDS ${PROJECT_SOURCE_DIR}/test/data/qsave/seedproof_vectors_v1.json ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  VERBATIM
)
target_sources(test_bitcoin PRIVATE ${qsave_seedproof_vectors_json_h})
# QSAVE protective recovery vendored fixtures
set(qsave_recovery_seedproof_vectors_json_h ${CMAKE_CURRENT_BINARY_DIR}/data/qsave/recovery/seedproof_vectors.v1.json.h)
add_custom_command(
  OUTPUT ${qsave_recovery_seedproof_vectors_json_h}
  COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${PROJECT_SOURCE_DIR}/test/data/qsave/recovery/seedproof_vectors.v1.json -DHEADER_PATH=${qsave_recovery_seedproof_vectors_json_h} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  DEPENDS ${PROJECT_SOURCE_DIR}/test/data/qsave/recovery/seedproof_vectors.v1.json ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  VERBATIM
)
target_sources(test_bitcoin PRIVATE ${qsave_recovery_seedproof_vectors_json_h})
set(qsave_recovery_qd4_vector_json_h ${CMAKE_CURRENT_BINARY_DIR}/data/qsave/recovery/qd4_regtest_vector.v1.json.h)
add_custom_command(
  OUTPUT ${qsave_recovery_qd4_vector_json_h}
  COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${PROJECT_SOURCE_DIR}/test/data/qsave/recovery/qd4_regtest_vector.v1.json -DHEADER_PATH=${qsave_recovery_qd4_vector_json_h} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  DEPENDS ${PROJECT_SOURCE_DIR}/test/data/qsave/recovery/qd4_regtest_vector.v1.json ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  VERBATIM
)
target_sources(test_bitcoin PRIVATE ${qsave_recovery_qd4_vector_json_h})
set(qsave_recovery_profile_pins_json_h ${CMAKE_CURRENT_BINARY_DIR}/data/qsave/recovery/profile_pins.v1.json.h)
add_custom_command(
  OUTPUT ${qsave_recovery_profile_pins_json_h}
  COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${PROJECT_SOURCE_DIR}/contrib/qsave-recovery/profile_pins.v1.json -DHEADER_PATH=${qsave_recovery_profile_pins_json_h} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  DEPENDS ${PROJECT_SOURCE_DIR}/contrib/qsave-recovery/profile_pins.v1.json ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  VERBATIM
)
target_sources(test_bitcoin PRIVATE ${qsave_recovery_profile_pins_json_h})
set(qsave_slhdsa_acvp_subset_json_h ${CMAKE_CURRENT_BINARY_DIR}/data/qsave/slhdsa_acvp_subset.json.h)
add_custom_command(
  OUTPUT ${qsave_slhdsa_acvp_subset_json_h}
  COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${PROJECT_SOURCE_DIR}/test/data/qsave/slhdsa_acvp_subset.json -DHEADER_PATH=${qsave_slhdsa_acvp_subset_json_h} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  DEPENDS ${PROJECT_SOURCE_DIR}/test/data/qsave/slhdsa_acvp_subset.json ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  VERBATIM
)
target_sources(test_bitcoin PRIVATE ${qsave_slhdsa_acvp_subset_json_h})
set(qsave_qd5_profile_s_vectors_json_h ${CMAKE_CURRENT_BINARY_DIR}/data/qsave/qd5_profile_s_vectors_v1.json.h)
add_custom_command(
  OUTPUT ${qsave_qd5_profile_s_vectors_json_h}
  COMMAND ${CMAKE_COMMAND} -DJSON_SOURCE_PATH=${PROJECT_SOURCE_DIR}/test/data/qsave/qd5_profile_s_vectors_v1.json -DHEADER_PATH=${qsave_qd5_profile_s_vectors_json_h} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  DEPENDS ${PROJECT_SOURCE_DIR}/test/data/qsave/qd5_profile_s_vectors_v1.json ${PROJECT_SOURCE_DIR}/cmake/script/GenerateHeaderFromJson.cmake
  VERBATIM
)
target_sources(test_bitcoin PRIVATE ${qsave_qd5_profile_s_vectors_json_h})
target_raw_data_sources(test_bitcoin NAMESPACE test::data
  data/asmap.raw
)

add_windows_application_manifest(test_bitcoin)

target_link_libraries(test_bitcoin
  core_interface
  test_util
  bitcoin_cli
  bitcoin_node
  bitcoin_consensus
  minisketch
  secp256k1
  Boost::headers
  libevent::extra
  $<TARGET_NAME_IF_EXISTS:USDT::headers>
)

if(ENABLE_WALLET)
  add_subdirectory(${PROJECT_SOURCE_DIR}/src/wallet/test wallet)
  # QSAVE: the end-to-end registered spend. It makes its second factor with the
  # wallet library's registration and signing code.
  target_sources(test_bitcoin PRIVATE qsave_integration_tests.cpp)
endif()

if(ENABLE_IPC)
  add_subdirectory(${PROJECT_SOURCE_DIR}/src/ipc/test ipc)
endif()

function(add_boost_test source_file)
  if(NOT EXISTS ${source_file})
    return()
  endif()

  file(READ "${source_file}" source_file_content)
  string(REGEX
    MATCHALL "(BOOST_FIXTURE_TEST_SUITE|BOOST_AUTO_TEST_SUITE)\\(([A-Za-z0-9_]+)"
    test_suite_macro "${source_file_content}"
  )
  list(TRANSFORM test_suite_macro
    REPLACE "(BOOST_FIXTURE_TEST_SUITE|BOOST_AUTO_TEST_SUITE)\\(" ""
  )
  # The mock_process test suite does not contain unit tests.
  list(REMOVE_ITEM test_suite_macro "mock_process")
  foreach(test_suite_name IN LISTS test_suite_macro)
    add_test(NAME ${test_suite_name}
      COMMAND test_bitcoin --run_test=${test_suite_name} --catch_system_error=no --log_level=test_suite -- -printtoconsole=1
    )
    set_property(TEST ${test_suite_name} PROPERTY
      SKIP_REGULAR_EXPRESSION
        "no test cases matching filter"
        "skipping script_assets_test"
        "skipping total_ram"
    )
  endforeach()
endfunction()

function(add_all_test_targets)
  get_target_property(test_source_dir test_bitcoin SOURCE_DIR)
  get_target_property(test_sources test_bitcoin SOURCES)
  foreach(test_source ${test_sources})
    cmake_path(IS_RELATIVE test_source result)
    if(result)
      cmake_path(APPEND test_source_dir ${test_source} OUTPUT_VARIABLE test_source)
    endif()
    add_boost_test(${test_source})
  endforeach()
endfunction()

add_all_test_targets()

install_binary_component(test_bitcoin INTERNAL)

# QSAVE: standalone runner for the official NIST ACVP SLH-DSA (FIPS 205) vector
# files. Links the crypto library and univalue only. See
# contrib/qsave/slhdsa/fetch_acvp_vectors.sh for how to obtain the vectors.
add_executable(test_slhdsa_acvp slhdsa_acvp_runner.cpp)
target_link_libraries(test_slhdsa_acvp PRIVATE core_interface bitcoin_crypto univalue)

# QSAVE: measurements for the SLH-DSA parameter-set choice of the QD5 signature-authority profile.
add_executable(slhdsa_measure slhdsa_measure.cpp)
target_link_libraries(slhdsa_measure PRIVATE core_interface bitcoin_crypto)

# QSAVE: a command-line tool for a recovery-pool keyholder or veto holder.
# TEST CODE ONLY (it prints secret keys); used by
# test/functional/feature_qsave_pool_walk.py.
if(ENABLE_WALLET)
  add_executable(qsave-keyholder qsave_keyholder_tool.cpp)
  target_link_libraries(qsave-keyholder PRIVATE core_interface bitcoin_wallet bitcoin_common bitcoin_consensus bitcoin_crypto bitcoin_util secp256k1)
endif()

# QSAVE: a coverage-guided mutation driver for the registered-route fuzz harness,
# for machines with no fuzzing engine. Built only when asked for, in a build
# directory whose compiler flags include the sanitizers and
# -fsanitize-coverage=trace-pc-guard (see contrib/qsave/registered/minifuzz.sh).
option(BUILD_QSAVE_MINIFUZZ "Build the registered-route coverage-guided mutation driver" OFF)
if(BUILD_QSAVE_MINIFUZZ AND ENABLE_WALLET)
  add_executable(qsave_registered_minifuzz ../wallet/test/fuzz/qsave_registered_minifuzz.cpp)
  target_link_libraries(qsave_registered_minifuzz PRIVATE core_interface bitcoin_wallet bitcoin_common bitcoin_consensus bitcoin_crypto bitcoin_util secp256k1)
endif()

# QSAVE: the same for the recovery-pool fuzz harness (test/fuzz/qsave_pool_harness.h);
# see contrib/qsave-recovery/pool-minifuzz.sh.
option(BUILD_QSAVE_POOL_MINIFUZZ "Build the recovery-pool coverage-guided mutation driver" OFF)
if(BUILD_QSAVE_POOL_MINIFUZZ AND ENABLE_WALLET)
  # The harness builds its profile with the unit-test doubles (test/util).
  add_executable(qsave_pool_minifuzz fuzz/qsave_pool_minifuzz.cpp util/qsave_recovery_doubles.cpp util/qsave_route1_double.cpp)
  target_link_libraries(qsave_pool_minifuzz PRIVATE core_interface bitcoin_wallet bitcoin_common bitcoin_consensus bitcoin_crypto bitcoin_util secp256k1)
endif()

# QSAVE integration, TEST CODE ONLY: makes registered-route factors and seed
# proofs from the public BIP39 test mnemonic for the functional tests
# (feature_qsave_registered_spend.py, feature_qsave_seedproof_spend.py). Not
# installed. Needs the wallet library for the registration and signing code.
if(ENABLE_WALLET)
  add_executable(test_qsave_factor qsave_factor_tool.cpp)
  target_link_libraries(test_qsave_factor PRIVATE core_interface bitcoin_wallet bitcoin_common bitcoin_consensus bitcoin_crypto bitcoin_util univalue)
  # The second-factor back end of contrib/qsave-wallet (a TEST wallet): the same
  # code with the seed read from a file. Not installed.
  add_executable(qsave-wallet-tool qsave_wallet_tool.cpp)
  target_link_libraries(qsave-wallet-tool PRIVATE core_interface bitcoin_wallet bitcoin_common bitcoin_consensus bitcoin_crypto bitcoin_util univalue)
endif()
