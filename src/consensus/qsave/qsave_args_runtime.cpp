// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: process-wide resolved-args storage and read accessors.
//
// These definitions intentionally live in the *consensus* library (and the
// bitcoinkernel mirror), NOT in the node library, even though the symbols are
// declared in <node/qsave_args.h> under namespace node. The reason is a layering
// constraint: consensus/qsave/profile.cpp::LoadQSAVEProfile reads the resolved
// args via node::GetQSAVEArgs(), and profile.cpp is compiled into both
// libbitcoin_consensus and libbitcoinkernel. If the storage/accessors lived only
// in libbitcoin_node, the consensus/kernel libraries would carry an unresolved
// reference to a node-layer symbol (a lower layer depending on a higher one),
// which breaks the link of bitcoind and the standalone kernel. Defining them in
// the consensus layer keeps that dependency pointing downward: node-layer callers
// (init.cpp SetQSAVEArgs, rpc/qsave.cpp GetQSAVEArgs, net_processing) resolve
// these symbols from the consensus library they already link.
//
// The -qsave* PARSER (node::ParseQSAVEArgs) stays in node/qsave_args.cpp: it needs
// the common-layer ArgsManager and the chain context, neither of which the
// consensus layer may depend on.

#include <node/qsave_args.h>

namespace node {

namespace {
//! Process-wide resolved QSAVE args, published once by SetQSAVEArgs during init.
//! The UNSET default has enabled=true (and mode=AUTO, profile_name="") so that
//! every C++ unit/integration test path — which loads a regtest profile via
//! LoadQSAVEProfile(Params()) WITHOUT going through init.cpp/SetQSAVEArgs — still
//! gets the historical "regtest always loads a profile" behaviour. The
//! LoadQSAVEProfile selector's own chain/profile guard keeps non-regtest chains
//! fail-closed even with enabled=true. A real node ALWAYS publishes the resolved
//! value via SetQSAVEArgs in AppInitMain before the first load, so the running
//! node's enabled flag is governed by -qsave=off|auto|on|required.
QSAVEArgs g_qsave_args{/*mode=*/QSAVEEnableMode::AUTO, /*profile_name=*/"",
                       /*advertise_required=*/false, /*require_peers=*/false,
                       /*enabled=*/true};
} // namespace

void SetQSAVEArgs(const QSAVEArgs& args) { g_qsave_args = args; }
const QSAVEArgs& GetQSAVEArgs() { return g_qsave_args; }
bool GetQSAVERequirePeers() { return g_qsave_args.require_peers; }
bool GetQSAVEAdvertiseRequired() { return g_qsave_args.advertise_required; }

} // namespace node
