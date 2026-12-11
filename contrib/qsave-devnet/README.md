# QSAVE development network

Test code. Nothing here is for mainnet, and nothing here holds or accepts a
real key.

The development network is a custom signet with the QSAVE profile
`signet-qsave-devnet-v02`. It exists so that the activation path and the
transactions of the QSAVE rule can be exercised on a network with more than
one node. All of its values are test values:

| Value | Setting | Where |
|---|---|---|
| Signalling bit | 27 | `src/kernel/chainparams.cpp` |
| Signalling period | 20 blocks | `QSAVEDevnet::SIGNAL_PERIOD`, `src/kernel/chainparams.h` |
| Threshold | 16 of 20 | `QSAVEDevnet::SIGNAL_THRESHOLD` |
| Optional height | 60 | `QSAVEDevnet::OPTIONAL_HEIGHT` |
| Mandatory height | 120 | `QSAVEDevnet::ENFORCEMENT_HEIGHT` |
| Activation mode | signalled | `doc/qsave/activation-design-note.md` |

A node joins it with four arguments on top of `-chain=signet`:

    -signetchallenge=<hex> -qsaveprofile=signet-qsave-devnet-v02 -qsaveregistry=<file> -qsaveregistryhash=<hash>

The profile is refused on the default signet and on every other chain. The
two heights and the mode cannot be overridden from the command line.

The profile has the real verifiers only: the registered route (QD5 Profile S,
from the registry), the seed-derivation proof for P2WPKH, P2PKH,
P2SH-P2WPKH and the Taproot key path, and, for the two release routes out of protective recovery, the
registered route's release verifier and the seed-proof release verifier. Its
carrier is the paired proof transaction. Without a registry the node refuses
to start. `devnet.sh` writes a registry on first start (SLH-DSA-SHA2-128s,
advance registration ends at height 110: test values). The first devnet
profile, `signet-qsave-devnet-v01`, and its switch `-qsavetestdoubles` are
withdrawn; either refuses to start.

## Run it on one machine

Build `bitcoind` and `bitcoin-cli`, then:

    contrib/qsave-devnet/devnet.sh up        # two nodes, mined to height 125
    contrib/qsave-devnet/devnet.sh status
    contrib/qsave-devnet/devnet.sh mine 10
    contrib/qsave-devnet/devnet.sh stop

Both nodes bind 127.0.0.1 only. The default challenge is `51` (`OP_TRUE`), so
any node can mine; that suits one machine and nothing else. Data goes to
`~/.qsave-devnet` unless `QSAVE_DEVNET_DIR` is set. `devnet.sh` deletes
nothing; to start again from height 0, stop the nodes and remove that
directory yourself.

Mined coins go to `m/84'/1'/0'/0/0` of the public BIP39 test mnemonic
("abandon" eleven times, then "about"), which is printed in the BIP39
specification. Anyone can spend them.

## Test transactions

`qsave_testtx.py` builds transactions from that seed against a running node.
It refuses mainnet, and it refuses every other seed.

    T="contrib/qsave-devnet/qsave_testtx.py --cookie-file $HOME/.qsave-devnet/miner/signet/.cookie --rpcport 39331"

    $T address                                  # the test address
    $T redirect --txid <txid> --vout 0          # build and test a redirection
    $T redirect --txid <txid> --vout 0 --broadcast
    $T factor-skeleton --txid <txid> --vout 0 --to-spk <hex> --amount 100000 --fee 1000
    $T factor-skeleton ... --factor-file factor.txt

The coinbase of block `h` is `bitcoin-cli getblock $(bitcoin-cli getblockhash h) 2`,
field `tx[0].txid`, output 0; it can be spent 100 blocks later.

`redirect` builds the protective redirection for an unprotected spend: the
ordinary signature, every satoshi less the fee to the recovery output, and the
entry record. It reads the recovery profile from the node (`getqsaveinfo`,
fields `deployment_profile` and `recovery_template`) and hard-codes nothing.
It refuses unless the node reports the mandatory stage in force for the next
block. On a chain where the rule is not in force a recovery output can be
spent by anyone.

`factor-skeleton` builds the ordinary transaction of a second-factor spend.
With `--factor-file` it attaches the factor through a carrier interface and
adds the ordinary signature. The factor itself is made elsewhere:
`FactorSource` and `FactorCarrier` in the tool are the two interfaces, and
`FileFactorSource` and `OutputScriptCarrier` are test doubles. The file holds
one hex output script per line, already framed by whoever made the factor.
The tool frames nothing and checks nothing about the factor; the node does.

## A public test network: what is still needed

Not built, not deployed. This is the list.

**The network itself**

- A challenge that names the operator's key or keys, not `OP_TRUE`. With
  `OP_TRUE` anyone can mine and anyone can reorganize the chain. The key must
  be generated and held by the operator; it must not be in this repository.
- Blocks signed and mined with `contrib/signet/miner`. It names the rule
  `qsave` in its `getblocktemplate` request; the node treats that rule as
  optional for the client. Mining the development network with a
  keyed challenge was not run in this tree.
- At least one node reachable by others, and a seed address published with
  the challenge. `devnet.sh` binds loopback only and must not be used for
  this.
- A decision on the values. Period 20 and heights 60 and 120 pass in minutes
  on one machine. A public network with ten-minute blocks would want a period
  and heights that give people time to join before lock-in, and a new profile
  name for the new values (a change of values is a new profile).

**A faucet**

- A wallet on a network node that holds mined coins. The Core wallet works on
  signet as usual.
- An HTTP front end with a rate limit per address and per source, and a cap
  per request. No account system is needed.
- It should pay to ordinary addresses (so that users can try an unprotected
  spend and its redirection) and say on the page that coins on this network
  have no value.
- After the mandatory height the faucet's own payments are spends, and its
  coins are unprotected unless it holds a second factor. So the faucet must
  either pay from coinbase outputs through a second-factor spend, or be the
  first user of the second-factor wallet path. This is the real dependency:
  the faucet cannot run past the mandatory height until a wallet that can
  make a second-factor spend exists on the network.

**An explorer**

- An indexer that follows the node (for example an Esplora or mempool-style
  stack pointed at the node's RPC and ZMQ or REST).
- QSAVE fields it should decode and show: the stage (`getqsaveinfo`:
  `activation.status`, `optional_spend_active`, `mandatory_active`), the
  signalling state per period (`getdeploymentinfo`, deployment `qsave`), for
  each transaction whether it carries a second-factor carrier or a recovery
  record, and for each recovery output its recovery id and whether it has
  been released.
- The node has no RPC that decodes a recovery record from a transaction. The
  explorer needs one, or its own decoder from the specification.

## Tests

- `test/functional/feature_qsave_devnet.py`: two nodes through activation.
- `test/functional/tool_qsave_testtx.py`: the tool as a command.
- `src/test/qsave_activation_tests.cpp`, suite `qsave_devnet_tests`.
