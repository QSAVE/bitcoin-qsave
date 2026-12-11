#!/bin/sh
# Copyright (c) 2026 QKey Co.
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# QSAVE development network, local. TEST CODE ONLY.
#
# Starts two nodes of the custom signet with the profile
# signet-qsave-devnet-v02: a miner and a second node that only validates.
# The profile runs the real lanes only (the registered route, the seed proof,
# the paired carrier) and needs a registered-route registry. This script
# writes one (SLH-DSA-SHA2-128s, advance registration ends at height 110: test values) on first start,
# with the test framework's registry encoder.
# Both listen on 127.0.0.1 and nowhere else. Nothing here talks to a server.
#
#   devnet.sh up        start both nodes and mine through activation
#   devnet.sh start     start both nodes, mine nothing
#   devnet.sh mine N    mine N blocks on the miner
#   devnet.sh status    stage and height on both nodes
#   devnet.sh stop      stop both nodes
#
# Environment (all optional):
#   QSAVE_DEVNET_BIN        directory holding bitcoind and bitcoin-cli
#                           (default: build/bin of this checkout)
#   QSAVE_DEVNET_DIR        data directory root (default: ~/.qsave-devnet)
#   QSAVE_DEVNET_CHALLENGE  signet challenge, hex (default: 51, OP_TRUE)
#   QSAVE_DEVNET_PORT       first of four consecutive loopback ports
#                           (default 39330: miner p2p, miner rpc, validator
#                           p2p, validator rpc)
#
# The default challenge is OP_TRUE: any node can mine a block. That is right
# for a network on one machine and wrong for a public one. A public network
# needs a challenge that names the operator's key, blocks signed by
# contrib/signet/miner, and the notes in README.md beside this file.
#
# Mined coins go to the first address of the PUBLIC BIP39 test mnemonic
# (m/84'/1'/0'/0/0), the only seed the test tool accepts.

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
BIN=${QSAVE_DEVNET_BIN:-"$HERE/../../build/bin"}
ROOT=${QSAVE_DEVNET_DIR:-"$HOME/.qsave-devnet"}
CHALLENGE=${QSAVE_DEVNET_CHALLENGE:-51}
PORT=${QSAVE_DEVNET_PORT:-39330}

MINER_P2P=$PORT
MINER_RPC=$((PORT + 1))
VALID_P2P=$((PORT + 2))
VALID_RPC=$((PORT + 3))

# m/84'/1'/0'/0/0 of the public BIP39 test mnemonic (qsave_testtx.py address).
MINE_TO=tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl

# Test values of QSAVEDevnet (src/kernel/chainparams.h).
MANDATORY_HEIGHT=120
MAXTRIES=2000000000

node_args() {
    # $1 datadir, $2 p2p port, $3 rpc port
    printf '%s\n' \
        "-datadir=$1" -chain=signet "-signetchallenge=$CHALLENGE" \
        -qsaveprofile=signet-qsave-devnet-v02 \
        "-qsaveregistry=$ROOT/registry.bin" "-qsaveregistryhash=$(cat "$ROOT/registry.hash")" \
        "-bind=127.0.0.1:$2" "-port=$2" -listenonion=0 -discover=0 -dnsseed=0 -fixedseeds=0 -natpmp=0 \
        -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 "-rpcport=$3" -server=1
}

cli() {
    # $1 miner|validator, rest: the RPC
    which=$1
    shift
    if [ "$which" = miner ]; then
        "$BIN/bitcoin-cli" "-datadir=$ROOT/miner" -chain=signet -rpcconnect=127.0.0.1 "-rpcport=$MINER_RPC" -rpcclienttimeout=600 "$@"
    else
        "$BIN/bitcoin-cli" "-datadir=$ROOT/validator" -chain=signet -rpcconnect=127.0.0.1 "-rpcport=$VALID_RPC" -rpcclienttimeout=600 "$@"
    fi
}

start() {
    mkdir -p "$ROOT/miner" "$ROOT/validator"
    if [ ! -f "$ROOT/registry.bin" ]; then
        python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from test_framework.qsave_registered import SLH_DSA_SHA2_128S, make_registry, write_registry; args = write_registry(sys.argv[2], make_registry(110, network_id=2, parameter_set=SLH_DSA_SHA2_128S, verify_cost=3894)); print([a.split("=", 1)[1] for a in args if a.startswith("-qsaveregistryhash=")][0])' \
            "$HERE/../../test/functional" "$ROOT/registry.bin" > "$ROOT/registry.hash"
    fi
    # shellcheck disable=SC2046
    "$BIN/bitcoind" $(node_args "$ROOT/miner" "$MINER_P2P" "$MINER_RPC") -daemonwait
    # The validator dials the miner on loopback and accepts no inbound peers
    # from anywhere else (it binds loopback too).
    # shellcheck disable=SC2046
    "$BIN/bitcoind" $(node_args "$ROOT/validator" "$VALID_P2P" "$VALID_RPC") "-addnode=127.0.0.1:$MINER_P2P" -daemonwait
    cli miner -rpcwait getblockcount > /dev/null
    cli validator -rpcwait getblockcount > /dev/null
    echo "started: miner rpc 127.0.0.1:$MINER_RPC, validator rpc 127.0.0.1:$VALID_RPC, data in $ROOT"
}

mine() {
    cli miner generatetoaddress "$1" "$MINE_TO" "$MAXTRIES" > /dev/null
}

wait_synced() {
    want=$(cli miner getbestblockhash)
    i=0
    while [ "$(cli validator getbestblockhash)" != "$want" ]; do
        i=$((i + 1))
        if [ "$i" -gt 120 ]; then
            echo "validator did not reach the miner's tip" >&2
            return 1
        fi
        sleep 1
    done
}

status() {
    for which in miner validator; do
        echo "== $which"
        cli "$which" getblockcount
        cli "$which" getqsaveinfo | grep -E '"(enabled|optional_spend_height|mandatory_height|optional_spend_active|mandatory_active|mode|status|period|threshold|test_doubles)"'
    done
}

case "${1:-}" in
    start)
        start
        ;;
    up)
        start
        height=$(cli miner getblockcount)
        target=$((MANDATORY_HEIGHT + 5))
        if [ "$height" -lt "$target" ]; then
            echo "mining $((target - height)) blocks (signalling, lock-in, optional height 60, mandatory height 120)"
            mine $((target - height))
        fi
        wait_synced
        status
        echo "cookie files: $ROOT/miner/signet/.cookie  $ROOT/validator/signet/.cookie"
        ;;
    mine)
        mine "${2:?number of blocks}"
        wait_synced
        cli miner getblockcount
        ;;
    status)
        status
        ;;
    stop)
        cli validator stop || true
        cli miner stop || true
        ;;
    *)
        sed -n '6,16p' "$0"
        exit 2
        ;;
esac
