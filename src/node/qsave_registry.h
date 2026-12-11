// Copyright (c) 2026 QKey Co.
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// QSAVE: loading the registered-route registry at startup.
//
// A chain has a registry only if one is pinned for it. No registry is pinned
// for mainnet, testnet3, testnet4 or signet, and on those chains the two
// options below are refused: the node does not start. On regtest the operator
// supplies both the artifact and the hash it must have:
//
//   -qsaveregistry=<file>       the registry artifact
//   -qsaveregistryhash=<hex>    the 32-byte registry hash the artifact must have
//
// With neither option there is no registry and the registered route is
// inactive. Anything else that is not exactly right refuses to start: one
// option without the other, a hash that is not 64 hex digits, a file that is
// missing or too large, an artifact whose hash is not the pinned hash, an
// artifact that does not load, an artifact for another network, an
// enforcement height too close to the height at which advance registration
// ends.

#ifndef BITCOIN_NODE_QSAVE_REGISTRY_H
#define BITCOIN_NODE_QSAVE_REGISTRY_H

#include <string>

class ArgsManager;
class CChainParams;

namespace node {

//! The largest artifact file read (a registry of 16 entries is under 2 KiB).
inline constexpr size_t MAX_QSAVE_REGISTRY_FILE_BYTES = 65536;

//! Resolve the registry options for the chain and, if a registry is given and
//! everything checks, put it in force for that chain. Returns false with a
//! message for the operator if the node must not start. Returns true with no
//! registry in force when neither option is set.
bool StartupLoadQSAVERegistry(const ArgsManager& args, const CChainParams& chainparams, std::string& error);

} // namespace node

#endif // BITCOIN_NODE_QSAVE_REGISTRY_H
