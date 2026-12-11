# Copyright (c) 2024-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

include(GNUInstallDirs)

# TODO: libbitcoinkernel is a work in progress consensus engine
#       library, as more and more modules are decoupled from the
#       consensus engine, this list will shrink to only those
#       which are absolutely necessary.
add_library(bitcoinkernel
  bitcoinkernel.cpp
  chain.cpp
  checks.cpp
  chainparams.cpp
  coinstats.cpp
  context.cpp
  cs_main.cpp
  disconnected_transactions.cpp
  mempool_removal_reason.cpp
  ../arith_uint256.cpp
  ../chain.cpp
  ../coins.cpp
  ../compressor.cpp
  ../consensus/merkle.cpp
  ../consensus/tx_check.cpp
  # QSAVE: mirror consensus-critical QSAVE module into the kernel
  ../consensus/qsave/bundle.cpp
  ../consensus/qsave/carrier.cpp
  ../consensus/qsave/pair.cpp
  ../consensus/qsave/cost.cpp
  ../consensus/qsave/crosscheck.cpp
  ../consensus/qsave/message.cpp
  ../consensus/qsave/profile.cpp
  ../node/qsave_activation.cpp                 # QSAVE: the one stage gate
  ../node/qsave_proof_cache.cpp                # QSAVE integration: cache of valid Phase-B results
  ../consensus/qsave/registered/anchor_index.cpp # QSAVE: registered route anchor index (in-memory side)
  ../consensus/qsave/recovery/routes/seed_release.cpp # QSAVE integration: release by seed proof
  ../consensus/qsave/registered/lane.cpp # QSAVE integration: the registered route as a lane of the spend rule
  ../consensus/qsave/registered/bip322.cpp # QSAVE: registered route BIP322 source-proof verification (consensus flags)
  ../consensus/qsave/registered/record.cpp # QSAVE: registered route QD4 record structure
  ../consensus/qsave/registered/registry.cpp # QSAVE: registered route (QD5 Profile S) registry, loader, fail-closed dispatch
  ../consensus/qsave/registered/spend_verifier.cpp # QSAVE: registered route spend verifier (the QD5 signature-authority profile)
  ../consensus/qsave/registered/multisig_factor.cpp # QSAVE: multisignature second factor (PROPOSED)
  ../consensus/qsave/qsave_args_runtime.cpp    # QSAVE: resolved-args storage/getters (mirror of bitcoin_consensus); LoadQSAVEProfile reads these, must resolve inside the kernel lib
  ../consensus/qsave/scripttype.cpp
  ../consensus/qsave/seedproof/qd4_reconstruct.cpp # QSAVE: QD4 record-layer hashing (tagged hash, CBOR, asset/authority/claim hashes); the registered route's record and spend verifier need it inside the kernel lib
  # QSAVE integration: the
  # profile loader (profile.cpp) names the seed-proof verifiers, so the
  # verifier side of the seed-proof line is part of the kernel. The unified
  # prover lives in the same files as its verifier and comes with them.
  ../consensus/qsave/seedproof/seedproof_adapter.cpp
  ../consensus/qsave/seedproof/statement.cpp
  ../consensus/qsave/seedproof/unified_seed_stark.cpp
  ../consensus/qsave/seedproof/unified_stark_engine.cpp
  ../consensus/qsave/seedproof/ec_complete_air.cpp
  ../consensus/qsave/seedproof/ripemd160_air.cpp
  ../consensus/qsave/seedproof/secp_air.cpp
  ../consensus/qsave/seedproof/sha_air.cpp
  ../consensus/qsave/verifier_iface.cpp
  ../consensus/qsave/deployment.cpp
  ../consensus/qsave/verify.cpp
  # QSAVE protective recovery: the
  # consensus surface mirrored into the kernel. No placeholder or test
  # verifier is compiled here; rpc/qsave_recovery.cpp stays out.
  ../consensus/qsave/recovery/record.cpp
  ../consensus/qsave/recovery/pool.cpp # QSAVE: the recovery pool control structure as profile data (PROVISIONAL; not final)
  ../consensus/qsave/recovery/pool_state.cpp # QSAVE: pool state kept with the UTXO set (not final; behind switches)
  ../consensus/qsave/recovery/source.cpp
  ../consensus/qsave/recovery/template.cpp
  ../consensus/qsave/recovery/redirect.cpp
  ../consensus/qsave/recovery/release.cpp
  ../consensus/qsave/recovery/routes/route_iface.cpp
  ../consensus/tx_verify.cpp
  ../dbwrapper.cpp
  ../deploymentinfo.cpp
  ../deploymentstatus.cpp
  ../flatfile.cpp
  ../hash.cpp
  ../logging.cpp
  ../node/blockstorage.cpp
  ../node/chainstate.cpp
  ../node/utxo_snapshot.cpp
  ../policy/ephemeral_policy.cpp
  ../policy/feerate.cpp
  ../policy/packages.cpp
  ../policy/policy.cpp
  ../policy/rbf.cpp
  ../policy/settings.cpp
  ../policy/truc_policy.cpp
  ../pow.cpp
  ../primitives/block.cpp
  ../primitives/transaction.cpp
  ../pubkey.cpp
  ../random.cpp
  ../randomenv.cpp
  ../script/interpreter.cpp
  ../script/script.cpp
  ../script/script_error.cpp
  ../script/sigcache.cpp
  ../script/solver.cpp
  ../signet.cpp
  ../streams.cpp
  ../sync.cpp
  ../txdb.cpp
  ../txgraph.cpp
  ../txmempool.cpp
  ../uint256.cpp
  ../util/chaintype.cpp
  ../util/check.cpp
  ../util/expected.cpp
  ../util/feefrac.cpp
  ../util/fs.cpp
  ../util/fs_helpers.cpp
  ../util/hasher.cpp
  ../util/moneystr.cpp
  ../util/rbf.cpp
  ../util/signalinterrupt.cpp
  ../util/syserror.cpp
  ../util/threadnames.cpp
  ../util/time.cpp
  ../util/tokenpipe.cpp
  ../validation.cpp
  ../validationinterface.cpp
  ../versionbits.cpp
  $<TARGET_OBJECTS:bitcoin_clientversion>
  $<TARGET_OBJECTS:bitcoin_crypto>
  $<TARGET_OBJECTS:leveldb>
  $<TARGET_OBJECTS:crc32c>
)

# Compiler warnings that apply only to the kernel and its dependencies.
# These can be more strict and/or warnings that only apply to shared
# libs.
add_library(kernel_warn_interface INTERFACE)
if(NOT MSVC)
  try_append_cxx_flags("-Wunique-object-duplication" TARGET kernel_warn_interface SKIP_LINK)
endif()

# Also manually apply the warnings to the kernel's internal dependencies
target_link_libraries(bitcoin_clientversion PRIVATE kernel_warn_interface)
target_link_libraries(bitcoin_crypto PRIVATE kernel_warn_interface)
target_link_libraries(leveldb PRIVATE kernel_warn_interface)
target_link_libraries(crc32c PRIVATE kernel_warn_interface)

target_link_libraries(bitcoinkernel
  PRIVATE
    core_interface
    kernel_warn_interface
    secp256k1_objs
    $<$<PLATFORM_ID:Windows>:bcrypt>
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
    Boost::headers
)

target_include_directories(bitcoinkernel PRIVATE $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/src/leveldb/include>)

# Add a convenience libbitcoinkernel target as a synonym for bitcoinkernel.
add_custom_target(libbitcoinkernel)
add_dependencies(libbitcoinkernel bitcoinkernel)

get_target_property(bitcoinkernel_type bitcoinkernel TYPE)
if(bitcoinkernel_type STREQUAL "STATIC_LIBRARY")
  target_compile_definitions(bitcoinkernel PUBLIC BITCOINKERNEL_STATIC)
endif()

configure_file(${PROJECT_SOURCE_DIR}/libbitcoinkernel.pc.in ${PROJECT_BINARY_DIR}/libbitcoinkernel.pc @ONLY)
install(FILES ${PROJECT_BINARY_DIR}/libbitcoinkernel.pc DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig" COMPONENT libbitcoinkernel)

install(TARGETS bitcoinkernel
  RUNTIME
    DESTINATION ${CMAKE_INSTALL_BINDIR}
    COMPONENT libbitcoinkernel
  LIBRARY
    DESTINATION ${CMAKE_INSTALL_LIBDIR}
    COMPONENT libbitcoinkernel
  ARCHIVE
    DESTINATION ${CMAKE_INSTALL_LIBDIR}
    COMPONENT libbitcoinkernel
)

install(FILES bitcoinkernel.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR} COMPONENT libbitcoinkernel)
